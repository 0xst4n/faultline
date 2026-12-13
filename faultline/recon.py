"""Stage 2: Threat Modeling, IRIS Custom Sink Inference, and Explicit Security Invariant Mining."""

from __future__ import annotations

from collections import Counter
import json
import re

from .agent import Runtime, TaskRequest
from .ast_engine import KnowledgeGraph, is_browser_frontend_file, is_doc_file, is_lock_or_manifest_file
from .index import RepoIndex
from .llm import ModelTier
from .models import HelperContract, HelperContractCatalog, InvariantCatalog, ThreatModel


def _extract_dependencies(index: RepoIndex, max_deps: int = 120) -> list[str]:
    """Deterministically extract third-party dependencies from standard manifests for IRIS sink discovery."""
    deps: list[str] = []
    seen: set[str] = set()

    def _add(name: str) -> None:
        n = name.strip()
        if n and n not in seen and len(deps) < max_deps:
            seen.add(n)
            deps.append(n)

    for fe in index.files:
        base = fe.path.rsplit("/", 1)[-1].lower()
        if base == "package.json" and fe.path.count("/") <= 1:
            try:
                data = json.loads(index.read_text(fe.path))
                for k in data.get("dependencies", {}) or {}:
                    _add(k)
            except Exception:
                pass
        elif base == "go.mod" and fe.path.count("/") <= 1:
            for m in re.finditer(r"^\s*([a-zA-Z0-9._-]+/[a-zA-Z0-9._/-]+)\s+v", index.read_text(fe.path), re.M):
                _add(m.group(1))
        elif base in ("requirements.txt", "pyproject.toml") and fe.path.count("/") <= 1:
            txt = index.read_text(fe.path)
            for m in re.finditer(r"""["']?([a-zA-Z0-9][a-zA-Z0-9._-]{1,40})(?:\[.*?\])?\s*(?:[=<>!~]=|>=|<=)""", txt):
                _add(m.group(1))
        elif base == "cargo.toml" and fe.path.count("/") <= 1:
            in_deps = False
            for line in index.read_text(fe.path).splitlines():
                s = line.strip()
                if s.startswith("["):
                    in_deps = s.lower() == "[dependencies]"
                elif in_deps and "=" in s and not s.startswith("#"):
                    _add(s.split("=", 1)[0])

    return deps


def _summarize_dependencies(index: RepoIndex, max_deps: int = 120) -> str:
    deps = _extract_dependencies(index, max_deps=max_deps)
    return ", ".join(deps) if deps else "(no standard manifest detected)"


_IMPORT_SPEC_RE = re.compile(
    r"""(?:require\s*\(\s*["']([^"'\n.][^"'\n]*)["']\s*\)|"""
    r"""from\s+["']([^"'\n.][^"'\n]*)["']|"""
    r"""^\s*(?:from|import)\s+([a-zA-Z_][a-zA-Z0-9_]*)\b|"""
    r"""^\s*(?:[a-zA-Z_]\w*\s+)?"([a-zA-Z0-9._-]+/[a-zA-Z0-9._/-]+)"|"""
    r"""^\s*use\s+([a-zA-Z_][a-zA-Z0-9_]*)::)""",
    re.M,
)


def _summarize_rare_imports(
    index: RepoIndex,
    max_files_per_pkg: int = 4,
    max_entries: int = 100,
) -> str:
    """Map rare third-party dependency imports (used in 1..max_files_per_pkg files) to exact repo files
    so Stage 2 Recon immediately sees where single-file dangerous libraries live in zero tool turns."""
    deps = _extract_dependencies(index)
    if not deps:
        return "(none)"

    # Map normalized match keys -> canonical dependency name
    dep_lookup: dict[str, str] = {}
    for d in deps:
        low = d.lower()
        dep_lookup[low] = d
        dep_lookup[low.replace("-", "_")] = d
        if "/" in low and not low.startswith("@"):
            dep_lookup[low.rsplit("/", 1)[-1]] = d

    pkg_files: dict[str, list[str]] = {}
    for fe in index.files:
        if fe.lang in ("other", "json", "yaml", "toml") or fe.path.lower().endswith((".md", ".txt", ".lock")):
            continue
        text = index.read_text(fe.path)[:30_000]
        seen_in_file: set[str] = set()
        for m in _IMPORT_SPEC_RE.finditer(text):
            raw = next((g for g in m.groups() if g), "")
            if not raw:
                continue
            low = raw.lower()
            canon = dep_lookup.get(low)
            if not canon and "/" in low and not low.startswith("@"):
                canon = dep_lookup.get(low.split("/", 1)[0])
            if not canon and low.startswith("@") and low.count("/") >= 2:
                parts = low.split("/")
                canon = dep_lookup.get(f"{parts[0]}/{parts[1]}")
            if not canon:
                canon = dep_lookup.get(low.replace("-", "_"))
            if canon and canon not in seen_in_file:
                seen_in_file.add(canon)
                pkg_files.setdefault(canon, []).append(fe.path)

    rare = [(pkg, files) for pkg, files in pkg_files.items() if 1 <= len(files) <= max_files_per_pkg]
    rare.sort(key=lambda kv: (len(kv[1]), kv[0]))
    if not rare:
        return "(none)"
    lines = [f"- {pkg} -> {', '.join(files)}" for pkg, files in rare[:max_entries]]
    return "\n".join(lines)


def _summarize_infra_files(index: RepoIndex, max_files: int = 25) -> str:
    """List container, entrypoint, and deployment config files for Recon awareness."""
    hits: list[str] = []
    for fe in index.files:
        low = fe.path.lower()
        base = low.rsplit("/", 1)[-1]
        if (
            "dockerfile" in base
            or "compose" in base
            or "entrypoint" in base
            or base in ("nginx.conf", "caddyfile", "procfile", "supervisord.conf")
            or (low.startswith(("docker/", "deploy/", ".github/workflows/")) and base.endswith((".sh", ".yml", ".yaml", ".conf")))
        ):
            hits.append(fe.path)
            if len(hits) >= max_files:
                break
    return ", ".join(hits) if hits else "(none)"


_NON_PROD_CLIENT_RE = re.compile(
    r"(?i)(?:^|/)(?:__tests__|tests?|spec|specs|fixtures?|mocks?|examples?|stories|storybook|e2e|cypress|playwright|vendor|third_party|node_modules|dist|build)/|\.(?:test|spec|stories)\.[a-z0-9]+$"
)

# Universal W3C / HTML5 browser DOM isolation & rendering boundaries (framework-agnostic)
_CLIENT_BOUNDARY_RE = re.compile(
    r"""(?i)(<iframe\b|\bsrcdoc\s*=|\bdangerouslySetInnerHTML\b|\bv-html\b|\b(?:innerHTML|outerHTML)\s*=|\binsertAdjacentHTML\s*\(|\bdocument\.write\s*\(|\.postMessage\s*\(|addEventListener\s*\(\s*["']message["'])"""
)


def select_client_boundary_files(index: RepoIndex, max_files: int = 20) -> list[tuple[str, list[str]]]:
    """Deterministically locate client/UI/template files crossing W3C DOM isolation or raw-HTML boundaries
    so large monorepos never hide embed/iframe/postMessage/raw-HTML components behind directory truncation."""
    scored: list[tuple[int, str, list[str]]] = []
    for fe in index.files:
        if fe.lang in ("other", "json", "yaml", "toml") or is_doc_file(fe.path) or is_lock_or_manifest_file(fe.path):
            continue
        if _NON_PROD_CLIENT_RE.search(fe.path):
            continue
        low = fe.path.lower()
        is_ui_file = is_browser_frontend_file(fe.path) or low.endswith(
            (".tsx", ".jsx", ".vue", ".svelte", ".html", ".htm", ".erb", ".twig", ".ejs", ".hbs", ".blade.php")
        ) or any(seg in f"/{low}" for seg in ("/client/", "/frontend/", "/web/", "/ui/", "/components/", "/templates/", "/views/", "/editor"))
        if not is_ui_file:
            continue
        text = index.read_text(fe.path)[:35_000]
        raw_hits = _CLIENT_BOUNDARY_RE.findall(text)
        if not raw_hits:
            continue
        kinds = sorted({h.strip().lower().rstrip("=(").strip() for h in raw_hits})
        pri = len(raw_hits) * 2
        if any(k in ("<iframe", "srcdoc", ".postmessage", "dangerouslysetinnerhtml", "v-html") or "message" in k for k in kinds):
            pri += 20
        if "sandbox" in text.lower() and "<iframe" in text.lower():
            pri += 15
        scored.append((pri, fe.path, kinds))
    scored.sort(key=lambda x: (-x[0], x[1]))
    return [(p, ks) for _, p, ks in scored[:max_files]]


def _summarize_client_boundaries(index: RepoIndex, max_files: int = 20) -> str:
    hits = select_client_boundary_files(index, max_files=max_files)
    if not hits:
        return "(none)"
    return "\n".join(f"- {path} [{', '.join(kinds)}]" for path, kinds in hits)


_AUTH_HELPER_NAME_RE = re.compile(
    r"(?i)(?:perm|access|auth|allow|can_|can[A-Z]|check|verify|assert|require|guard|policy|ability|scope|filter|member|role|owner|tenant|session|token|revoke|valid|acl|rbac|restrict|grant|foruser|for_user|is_admin|isadmin)"
)

_GENERIC_HELPER_NAMES = frozenset({
    "log", "debug", "warn", "error", "info", "trace", "fatal",
    "count", "get", "set", "has", "keys", "values", "items",
    "save", "insert", "update", "delete", "remove", "create", "find", "findone", "findbyid",
    "constructor", "init", "new", "default", "tostring", "json", "parse", "format", "render",
})


def select_high_fanin_auth_helpers(
    kg: KnowledgeGraph,
    index: RepoIndex,
    max_helpers: int = 10,
) -> list[tuple[int, int]]:
    """Select top shared authorization / access-filter / guard helpers purely by AST cross-file fan-in."""
    scored: list[tuple[int, int, int]] = []  # (score, total_callers, sid)
    for sid, s in enumerate(kg.symbols):
        if s.is_entry_candidate:
            continue
        if is_doc_file(s.file) or is_lock_or_manifest_file(s.file) or is_browser_frontend_file(s.file):
            continue
        if _NON_PROD_CLIENT_RE.search(s.file) or "/logger/" in f"/{s.file.lower()}":
            continue
        if s.name.lower() in _GENERIC_HELPER_NAMES:
            continue
        span = s.end_line - s.start_line + 1
        if span < 5 or span > 150:
            continue
        # Require cross-file fan-in >= 2 (shared across at least 2 caller files)
        caller_ids = kg.callers[sid]
        if len(caller_ids) < 2:
            continue
        distinct_files = {kg.symbols[c].file for c in caller_ids if kg.symbols[c].file != s.file}
        if len(distinct_files) < 2:
            continue
        name_match = bool(_AUTH_HELPER_NAME_RE.search(s.name))
        path_match = bool(_AUTH_HELPER_NAME_RE.search(f"{s.qualified} {s.file}"))
        if not (name_match or path_match):
            continue
        # Strongly prefer functions whose own name indicates access/perm/filter/check/guard semantics
        name_bonus = 4 if name_match else 0
        scored.append((len(distinct_files) + name_bonus, len(caller_ids), sid))

    scored.sort(key=lambda x: (-x[0], -x[1], kg.symbols[x[2]].file, kg.symbols[x[2]].start_line))
    return [(sid, fan) for fan, _, sid in scored[:max_helpers]]


def base_system_prompt(tm: ThreatModel) -> str:
    """Byte-identical system prompt across parallel tasks for maximum KV prefix-cache hit rate."""
    contracts_block = ""
    if tm.helper_contracts:
        lines = [
            f"- `{c.symbol}` (`{c.file}:{c.line}`): Enforces: {c.guarantees} | Does NOT enforce: {c.non_guarantees}"
            for c in tm.helper_contracts[:12]
            if c.symbol and (c.guarantees or c.non_guarantees)
        ]
        if lines:
            contracts_block = (
                "\n\n## Shared Auth/Access Helper Contracts (Neutral Reference — apply ONLY when your assigned slice calls one)\n"
                + "\n".join(lines)
            )
    return (
        "You are an elite security researcher operating inside FAULTLINE, a neuro-symbolic code auditing harness.\n"
        "Ground every claim in exact file:line citations from the repository. Never invent files, symbols, or behavior.\n"
        "Use AST tools (`symbol_body`, `backward_slice`, `forward_slice`, `route_matrix`, `references`, `grep`, `read_file`, `z3_check`) efficiently.\n"
        "When you discover a reusable repo-wide fact (a real sanitizer, auth middleware, or trust boundary), record it with `blackboard_record`.\n\n"
        f"## Threat Model Summary\n{tm.system_summary}\n"
        f"Tenancy model: {tm.tenancy_model}\n"
        f"Trusted parties: {'; '.join(tm.trusted_parties)}\n"
        f"Untrusted parties: {'; '.join(tm.untrusted_parties)}\n"
        f"Auth mechanisms: {'; '.join(tm.auth_mechanisms)}\n"
        f"Out of scope: {'; '.join(tm.out_of_scope)}"
        f"{contracts_block}"
    )


async def build_threat_model(rt: Runtime) -> ThreatModel:
    cached = rt.db.get_artifact(rt.run_id, "threat_model", ThreatModel)
    if cached:
        return cached

    summary = rt.env.index.summary()
    deps_summary = _summarize_dependencies(rt.env.index)
    rare_imports = _summarize_rare_imports(rt.env.index)
    infra_summary = _summarize_infra_files(rt.env.index)
    client_boundaries = _summarize_client_boundaries(rt.env.index)
    entry_lines = "\n".join(
        f"- {s.qualified} ({s.file}:{s.start_line}) {s.route_hint or ''}"
        for s in rt.env.kg.symbols
        if s.is_entry_candidate
    )[:4000]
    sink_counts = Counter(s.category.label for s in rt.env.kg.sinks)
    sink_summary = ", ".join(f"{k}: {v}" for k, v in sorted(sink_counts.items()))

    user = (
        "Build a concrete, repository-specific Threat Model, identify project-specific / library custom sinks (IRIS), "
        "AND map the repository's highest-risk files by security role (`audit_targets`).\n"
        "Explore README, entry points, auth middleware, DB/HTTP/template/process wrappers, and deployment config using tools first.\n\n"
        "IMPORTANT:\n"
        "- Never conflate application-level trust (a user allowed to use app features) with host/server trust "
        "(reading server files, env vars, internal network, or executing code on the host). Reaching the host via an app feature is ALWAYS a security defect.\n"
        "- Inspect the Dependencies and Rare-Import Map below! Emit `custom_sinks` for ANY third-party library or project wrapper used in this repo that executes subprocesses/CLIs, "
        "renders templates, evaluates expressions, parses XML/YAML/archives, runs raw queries, makes outbound network calls, or caches HTTP responses — "
        "especially single-file/rare imports that static regexes miss. Use the exact import name or wrapper call symbol so our AST indexer can locate every call site.\n"
        "- Also emit repo-specific structural discovery metadata so downstream engines adapt automatically without hardcoded framework keywords:\n"
        "  * `custom_entry_patterns`: literal decorator/annotation/registration markers used by THIS repo for non-standard or non-HTTP entry points (WebSocket message handlers, RPC/GraphQL/gRPC/event listeners, custom controllers) missed by basic HTTP regexes.\n"
        "  * `transport_packages`: exact dependency/package names in THIS repo used for HTTP, WebSocket, GraphQL, or RPC routing/message dispatch.\n"
        "  * `persistence_packages`: exact dependency/package names in THIS repo used for database, ORM, query-builder, or search-index queries.\n"
        "- Classify `tenancy_model` accurately: use `single_tenant` ONLY when the app has no non-admin user roles or per-user resource isolation; if the app supports multiple user accounts with roles/permissions, self-signup, or per-user scopes/workspaces (even when self-hosted), classify it as `multi_tenant`.\n"
        "- Populate `audit_targets` with real repo-relative file paths (up to 6 per bucket, including `client_and_render` for frontend components that render untrusted rich content/embeds/iframes/markdown/HTML) so downstream engines audit the actual security-critical files regardless of directory naming conventions.\n\n"
        f"{summary}\n"
        f"Dependencies: {deps_summary}\n"
        f"Rare Third-Party Imports (package -> exact files):\n{rare_imports}\n"
        f"Client/UI DOM Isolation & Render Boundary Files:\n{client_boundaries}\n"
        f"Container/Deployment Files: {infra_summary}\n"
        f"Static Sink Distribution: {sink_summary or '(none)'}\n\n"
        f"Detected Entry Candidates (sample):\n{entry_lines or '(none auto-detected; inspect with list_dir/grep)'}\n\n"
        "Return ONLY JSON:\n"
        "{\n"
        '  "markdown": "Full THREAT_MODEL.md with sections: ## System, ## Assets, ## Attackers & Trust Boundaries, ## Authentication & Session Model, ## High-Risk Attack Surfaces, ## Out of Scope",\n'
        '  "system_summary": "2-3 sentence concrete summary",\n'
        '  "tenancy_model": "single_tenant|multi_tenant|unknown",\n'
        '  "trusted_parties": ["..."],\n'
        '  "untrusted_parties": ["..."],\n'
        '  "auth_mechanisms": ["..."],\n'
        '  "high_value_assets": ["..."],\n'
        '  "out_of_scope": ["..."],\n'
        '  "custom_sinks": [\n'
        '    {"symbol_or_pattern": "exact_package_or_wrapper_symbol", "category": "sql|command|eval|ssrf|path|deser|template|xss|xml|crypto|memory|expr|redirect", "reason": "why this helper/library is a dangerous sink"}\n'
        "  ],\n"
        '  "custom_entry_patterns": ["exact_decorator_or_registration_marker_for_ws_rpc_graphql_events"],\n'
        '  "transport_packages": ["exact_http_ws_rpc_graphql_package_names_from_dependencies"],\n'
        '  "persistence_packages": ["exact_db_orm_query_builder_package_names_from_dependencies"],\n'
        '  "audit_targets": {\n'
        '    "auth_and_session": ["repo/relative/auth_or_middleware_files"],\n'
        '    "public_and_cached_routes": ["repo/relative/router_or_public_endpoint_files"],\n'
        '    "data_layer": ["repo/relative/db_orm_model_query_files"],\n'
        '    "external_and_execution": ["repo/relative/subprocess_template_plugin_outbound_files"],\n'
        '    "client_and_render": ["repo/relative/frontend_embed_iframe_markdown_render_files"],\n'
        '    "infra_and_config": ["repo/relative/dockerfile_entrypoint_or_config_files"]\n'
        "  }\n"
        "}"
    )

    tm = await rt.run_json_task(
        TaskRequest(
            key="recon:threat_model",
            stage="recon",
            tier=ModelTier.PRIMARY,
            system="You are a principal application security architect. Inspect the repository with tools before writing a concrete, code-grounded threat model.",
            user=user,
            max_turns=10,
            enable_tools=True,
        ),
        ThreatModel,
    )
    if not tm.system_summary.strip() and not rt.over_budget():
        tm = await rt.run_json_task(
            TaskRequest(
                key="recon:threat_model_retry",
                stage="recon",
                tier=ModelTier.PRIMARY,
                system="You are a principal application security architect. Return ONLY the requested JSON ThreatModel object.",
                user=user + "\n\nIMPORTANT: Keep tool calls brief (max 4) and finish with the complete JSON object including non-empty `system_summary` and `custom_sinks`.",
                max_turns=6,
                enable_tools=True,
            ),
            ThreatModel,
        )
    rt.db.put_artifact(rt.run_id, "threat_model", tm)
    return tm


async def build_helper_contracts(rt: Runtime, tm: ThreatModel, max_helpers: int = 10) -> list[HelperContract]:
    """Extract neutral precondition/non-guarantee contract cards for high-fan-in shared auth/access/filter helpers
    so every downstream batch knows exact helper semantics without trusting reassuring function names."""
    cached = rt.db.get_artifact(rt.run_id, "helper_contracts", HelperContractCatalog)
    if cached:
        tm.helper_contracts = cached.contracts
        return cached.contracts
    if rt.over_budget():
        return []

    helpers = select_high_fanin_auth_helpers(rt.env.kg, rt.env.index, max_helpers=max_helpers)
    if not helpers:
        return []

    blocks: list[str] = []
    budget = 26_000
    for sid, fan in helpers:
        s = rt.env.kg.symbols[sid]
        txt = rt.env.index.numbered_lines(s.file, s.start_line, s.end_line)
        if len(txt) > budget:
            continue
        budget -= len(txt)
        blocks.append(f"\n=== {s.qualified} ({s.file}:{s.start_line}-{s.end_line}, cross_file_callers={fan}) ===\n{txt}")
    if not blocks:
        return []

    user = (
        "Extract a concise, strictly factual API Precondition & Contract Card for each shared authorization, "
        "permission, membership, session, or access-filtering helper below.\n"
        "For EACH helper that performs security/access/scope filtering (skip purely non-security utility helpers), record:\n"
        "- `guarantees`: 1 short sentence stating exactly what it DOES verify or filter.\n"
        "- `non_guarantees`: 1 short sentence stating what it DOES NOT check or assumes callers already verified "
        "(e.g., parent/container/space/org membership, active/non-revoked account or membership status, cross-tenant ownership, "
        "or fast-path conditions under which it returns input unfiltered).\n\n"
        "Be strictly neutral and code-grounded — write an API specification, NOT vulnerability reports.\n"
        f"{''.join(blocks)}\n\n"
        "Return ONLY JSON:\n"
        '{"contracts": [{"symbol": "Class.method", "file": "repo/path", "line": 42, "guarantees": "...", "non_guarantees": "..."}]}'
    )
    try:
        cat = await rt.run_json_task(
            TaskRequest(
                key="recon:helper_contracts",
                stage="recon",
                tier=ModelTier.PRIMARY,
                system="You are a precise static-analysis contract summarizer. Ground every contract strictly in the shown code.",
                user=user,
                max_turns=3,
                enable_tools=True,
            ),
            HelperContractCatalog,
        )
    except Exception:
        cat = HelperContractCatalog()

    cat.contracts = [c for c in cat.contracts if c.symbol.strip() and (c.guarantees.strip() or c.non_guarantees.strip())][:max_helpers]
    rt.db.put_artifact(rt.run_id, "helper_contracts", cat)
    tm.helper_contracts = cat.contracts
    return cat.contracts


async def mine_invariants(rt: Runtime, tm: ThreatModel) -> InvariantCatalog:
    cached = rt.db.get_artifact(rt.run_id, "invariants", InvariantCatalog)
    if cached:
        return cached

    guards_sample = "\n".join(
        f"- [{g.kind}] {g.file}:{g.line} `{g.snippet}`" for g in rt.env.kg.guards[:60]
    )
    matrix_sample = "\n".join(
        f"- {','.join(r.methods)} {r.route} -> {r.handler} ({r.file}:{r.line}) [auth={r.has_auth_guard}, csrf={r.has_csrf_guard}]"
        for r in rt.env.kg.route_matrix[:80]
    )
    max_inv = rt.cfg.audit.max_invariants

    user = (
        f"Mine up to {max_inv} concrete, FALSIFIABLE security invariants that this codebase MUST uphold.\n"
        "Focus on properties whose violation causes missing-control, broken access control (IDOR/BOLA), auth bypass, "
        "tenant cross-leak, CSRF, state-machine bypass, replay, or unsafe default vulnerabilities—bugs that sink-based taint scanning cannot find.\n\n"
        f"Detected Security Guards (sample):\n{guards_sample or '(none)'}\n\n"
        f"Extracted Route × Middleware Matrix (sample):\n{matrix_sample or '(none; use list_dir/grep)'}\n\n"
        "Use tools to inspect auth middleware, routers, and models so your invariants reference real files and functions.\n\n"
        "Return ONLY JSON:\n"
        "{\n"
        '  "invariants": [\n'
        "    {\n"
        '      "id": "INV-01",\n'
        '      "category": "authn|authz_idor|tenant_isolation|state_machine|csrf|input_bounds|crypto|other",\n'
        '      "statement": "Precise falsifiable rule",\n'
        '      "expected_control": "Exact middleware, decorator, helper, or check expected",\n'
        '      "scope_files": ["repo/relative/files_or_dirs"],\n'
        '      "reference_impl": "file:line of a handler that implements this properly",\n'
        '      "severity_if_violated": "critical|high|medium|low"\n'
        "    }\n"
        "  ]\n"
        "}"
    )

    cat = await rt.run_json_task(
        TaskRequest(
            key="recon:invariants",
            stage="recon",
            tier=ModelTier.PRIMARY,
            system=base_system_prompt(tm),
            user=user,
            max_turns=10,
            enable_tools=True,
        ),
        InvariantCatalog,
    )
    cat.invariants = cat.invariants[:max_inv]
    for i, inv in enumerate(cat.invariants, 1):
        if not inv.id.strip():
            inv.id = f"INV-{i:02d}"
    rt.db.put_artifact(rt.run_id, "invariants", cat)
    return cat
