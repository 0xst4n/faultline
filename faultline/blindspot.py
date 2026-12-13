"""High-Signal Blind-Spot Sweep & Framework Security-Config / Defaults Auditor.

Maximizes security recall across uncovered high-signal files without wasting tokens on boilerplate:
1. Ranks uncovered security-critical files (auth/jwt/oauth/session/crypto/webhook/upload/parser/rbac)
   and reviews only the top N in compact packets.
2. Extracts security-relevant config/default lines across the repo into one compact Config Dossier.
"""

from __future__ import annotations

import asyncio
import re
from pydantic import BaseModel, Field

from .agent import Runtime, TaskRequest
from .ast_engine import KnowledgeGraph, is_browser_frontend_file, is_doc_file, is_lock_or_manifest_file
from .index import RepoIndex
from .llm import ModelTier
from .models import CandidateFinding, SinkDossier, ThreatModel, stable_finding_id
from .recon import base_system_prompt, select_client_boundary_files

SECURITY_NAME_TOKENS = (
    "auth", "jwt", "oauth", "oidc", "saml", "session", "crypto", "cipher",
    "token", "webhook", "proxy", "upload", "parser", "acl", "rbac", "perm",
    "middleware", "login", "password", "passwd", "sign", "verify", "cookie",
    "csrf", "secret", "admin", "billing", "payment", "sso", "mfa", "totp",
    "router", "route", "elevat", "user", "client", "plugin", "stream", "socket",
)

SECURITY_CONTENT_RE = re.compile(
    r"(?i)\b(?:jwt|oauth|hmac|bcrypt|argon2|pbkdf2|aes|rsa|ecdsa|ed25519|set_cookie|Set-Cookie|session|x-forwarded|webhook|signature|authorize|permission|role|tenant|password|secret_key|csrf|cors|elevat\w*|websocket)\b"
)

ROUTER_NAME_TOKENS = ("router", "routes", "urls", "endpoints")

ROUTE_REG_RE = re.compile(
    r"""(?:(?<!axios)(?<!http)(?<!client)\.(?:GET|POST|PUT|DELETE|PATCH|OPTIONS|Any|Group|Use|Handle|HandleFunc)\s*\(|\b(?:app|router|r|mux|srv|server|api|bp)\.(?:get|post|put|delete|patch|use)\s*\(|@(?:app|router|bp|api)\.(?:get|post|put|delete|patch|route)\b|http\.Handle(?:Func)?\s*\(|path\s*\(\s*['"])"""
)

CONCURRENCY_LIFECYCLE_RE = re.compile(
    r"(?:\bsync\.(?:RW)?Mutex\b|\.R?Lock\s*\(|\.R?Unlock\s*\(|\bclose\s*\(|\bchan\s+\w|\bgo\s+func\b|\bselect\s*\{|\bwebsocket\b|\bUpgrade\s*\(|\bpanic\s*\(|\basyncio\.Lock\b|\bthreading\.Lock\b|\bMutex\b|\bRwLock\b|\b\.Save\s*\(|\bUpsert\b|\bUpdate[A-Z]\w*\b|\bDelete[A-Z]\w*\b)"
)

NON_PROD_PATH_RE = re.compile(r"(?i)(?:^|/)(?:examples?|testing|mocks?|fixtures?|testdata|benchmarks?)/")

CONFIG_SIGNAL_RE = re.compile(
    r"""(?i)(?:\b(?:SECRET_KEY|JWT_SECRET|SIGNING_KEY|ALLOWED_HOSTS|TRUST_PROXY|X-Forwarded-(?:For|Host|Proto)|SESSION_COOKIE|COOKIE_SECURE|HTTPONLY|SAMESITE|CORS_ALLOW|ACCESS-CONTROL-ALLOW|CSRF_COOKIE|CSRF_TRUSTED|VERIFY_SSL|INSECURE_SKIP_VERIFY|REJECT_UNAUTHORIZED|0\.0\.0\.0|ADMIN_PASS|DEFAULT_PASSWORD|ALLOW_ORIGINS)\b|\bDEBUG\s*=\s*(?:True|true|1)\b)"""
)


class _BlindSpotResp(BaseModel):
    findings: list[CandidateFinding] = Field(default_factory=list)


def resolve_audit_targets(
    index: RepoIndex,
    proposed: list[str],
    exclude: set[str] | None = None,
    max_files: int = 12,
) -> list[str]:
    """Validate Recon-proposed file/directory paths against RepoIndex, dropping hallucinated or doc paths."""
    if not proposed or max_files <= 0:
        return []
    excl = exclude or set()
    resolved: list[str] = []
    seen: set[str] = set()
    for raw in proposed:
        norm = RepoIndex._norm_rel(str(raw).strip().rstrip("/"))
        if not norm:
            continue
        if index.get(norm) is not None:
            if norm not in excl and norm not in seen and not is_doc_file(norm):
                seen.add(norm)
                resolved.append(norm)
                if len(resolved) >= max_files:
                    return resolved
            continue
        # Directory prefix expansion (capped to keep batches surgical)
        prefix = f"{norm}/"
        for fe in index.files:
            if fe.path.startswith(prefix) and fe.path not in excl and fe.path not in seen and not is_doc_file(fe.path):
                if NON_PROD_PATH_RE.search(fe.path):
                    continue
                seen.add(fe.path)
                resolved.append(fe.path)
                if len(resolved) >= max_files:
                    return resolved
    return resolved


def select_files_importing_packages(
    index: RepoIndex,
    packages: list[str],
    exclude: set[str] | None = None,
    max_files: int = 20,
    include_frontend: bool = False,
) -> list[str]:
    """Dependency-import-driven layer discovery: select production source files that import any
    Recon-identified transport or persistence package without hardcoded framework keyword regexes."""
    clean_pkgs = [p.strip() for p in packages if p and len(p.strip()) >= 2]
    if not clean_pkgs or max_files <= 0:
        return []
    excl = exclude or set()
    # Match quoted package imports (`from 'pkg'`, `require("pkg")`, `"pkg/..."`) or language `use`/`import` statements
    pkg_res = [
        re.compile(rf"""(?:['"]{re.escape(p)}(?:[/'"]|\b)|\b(?:use|import|from|using)\s+{re.escape(p)}\b)""")
        for p in clean_pkgs
    ]
    scored: list[tuple[str, int]] = []
    for fe in index.files:
        if fe.path in excl or fe.lang in ("other", "json", "yaml", "toml") or is_doc_file(fe.path) or is_lock_or_manifest_file(fe.path):
            continue
        if NON_PROD_PATH_RE.search(fe.path):
            continue
        if not include_frontend and is_browser_frontend_file(fe.path):
            continue
        head = index.read_text(fe.path)[:5_000]
        hits = sum(1 for rx in pkg_res if rx.search(head))
        if hits > 0:
            scored.append((fe.path, hits))
    scored.sort(key=lambda x: (-x[1], x[0]))
    return [p for p, _ in scored[:max_files]]


def collect_one_hop_callees(
    kg: KnowledgeGraph,
    index: RepoIndex,
    batch: list[tuple[str, int, int]],
    max_total_lines: int = 420,
    max_callee_lines: int = 140,
) -> str:
    """AST call-graph 1-hop callee auto-inlining: automatically inline direct project-internal
    service/model/auth callees invoked by handlers in `batch`, closing thin-controller -> service
    blind spots across every language without framework-specific prompts."""
    if max_total_lines <= 0:
        return ""
    covered_ranges: dict[str, list[tuple[int, int]]] = {}
    for p, lo, hi in batch:
        covered_ranges.setdefault(p, []).append((lo, hi))

    cand_ids: set[int] = set()
    for p, lo, hi in batch:
        for sid in kg.symbols_by_file.get(p, []):
            s = kg.symbols[sid]
            if s.end_line < lo or s.start_line > hi:
                continue
            for cid in kg.callees[sid]:
                cand_ids.add(cid)

    if not cand_ids:
        return ""

    # Rank callees preferring service/repo/model/auth/permission/ws/handler modules over generic helpers
    scored_callees: list[tuple[int, int]] = []
    for cid in cand_ids:
        cs = kg.symbols[cid]
        if is_doc_file(cs.file) or NON_PROD_PATH_RE.search(cs.file) or is_browser_frontend_file(cs.file):
            continue
        span = cs.end_line - cs.start_line + 1
        if span < 4 or span > max_callee_lines:
            continue
        # Skip if already inside one of the batch's inline line windows
        if any(lo <= cs.start_line and cs.end_line <= hi for lo, hi in covered_ranges.get(cs.file, [])):
            continue
        low = f"/{cs.file.lower()} {cs.qualified.lower()}"
        pri = 10
        if any(k in low for k in ("service", "repo", "model", "auth", "perm", "guard", "policy", "access", "acl", "ws", "member", "invite", "share", "favorite", "user", "org", "cipher")):
            pri += 30
        if cs.file not in covered_ranges:
            pri += 15
        scored_callees.append((pri, cid))

    scored_callees.sort(key=lambda x: (-x[0], kg.symbols[x[1]].file, kg.symbols[x[1]].start_line))
    blocks: list[str] = []
    used = 0
    seen_spans: set[tuple[str, int, int]] = set()
    for _, cid in scored_callees:
        cs = kg.symbols[cid]
        key = (cs.file, cs.start_line, cs.end_line)
        if key in seen_spans:
            continue
        span = cs.end_line - cs.start_line + 1
        if used + span > max_total_lines:
            continue
        seen_spans.add(key)
        txt = index.numbered_lines(cs.file, cs.start_line, cs.end_line)
        blocks.append(f"\n=== 1-HOP CALLEE: {cs.qualified} ({cs.file}:{cs.start_line}-{cs.end_line}) ===\n{txt}")
        used += span
        if used >= max_total_lines - 15:
            break
    return "".join(blocks)


def build_file_chunks(
    index: RepoIndex,
    files: list[str],
    chunk_lines: int = 550,
    overlap: int = 30,
    max_chunks_per_file: int = 7,
) -> list[tuple[str, int, int]]:
    """Split files into overlapping (path, start_line, end_line) windows so monolithic
    1,000-3,500 line handler/model/security files are fully audited instead of truncated."""
    chunks: list[tuple[str, int, int]] = []
    step = max(100, chunk_lines - overlap)
    for path in files:
        fe = index.get(path)
        total = fe.lines if fe is not None else chunk_lines
        if total <= chunk_lines + 50:
            chunks.append((path, 1, max(total, chunk_lines)))
            continue
        start = 1
        emitted = 0
        while start <= total and emitted < max_chunks_per_file:
            end = min(total, start + chunk_lines - 1)
            chunks.append((path, start, end))
            emitted += 1
            if end >= total:
                break
            start += step
    return chunks


def _pack_chunks(
    chunks: list[tuple[str, int, int]],
    max_lines_per_batch: int = 1150,
    max_items_per_batch: int = 3,
    max_batches: int = 24,
) -> list[list[tuple[str, int, int]]]:
    """Pack file-line chunks into balanced LLM batches capped by line budget and item count."""
    batches: list[list[tuple[str, int, int]]] = []
    cur: list[tuple[str, int, int]] = []
    cur_lines = 0
    for item in chunks:
        span = max(50, item[2] - item[1] + 1)
        if cur and (len(cur) >= max_items_per_batch or cur_lines + span > max_lines_per_batch):
            batches.append(cur)
            if len(batches) >= max_batches:
                return batches
            cur = []
            cur_lines = 0
        cur.append(item)
        cur_lines += span
    if cur and len(batches) < max_batches:
        batches.append(cur)
    return batches


def select_blindspot_files(
    index: RepoIndex,
    dossiers: list[SinkDossier],
    max_files: int = 12,
) -> list[tuple[str, int]]:
    """Return top `max_files` uncovered code files ranked by security-relevance score."""
    covered: set[str] = set()
    for d in dossiers:
        covered.update(d.involved_files)

    scored: list[tuple[str, int]] = []
    for fe in index.files:
        if fe.path in covered or fe.lang == "other" or is_doc_file(fe.path):
            continue
        low_path = fe.path.lower()
        score = 0
        for tok in SECURITY_NAME_TOKENS:
            if tok in low_path:
                score += 25
        text = index.read_text(fe.path)
        hits = len(SECURITY_CONTENT_RE.findall(text[:20_000]))
        score += min(hits, 15) * 3
        if score >= 20:
            scored.append((fe.path, score))

    scored.sort(key=lambda x: (-x[1], x[0]))
    return scored[:max_files]


def extract_config_signals(index: RepoIndex, max_hits: int = 80) -> list[tuple[str, int, str]]:
    """Deterministically extract security-relevant config/default lines across the repo."""
    hits: list[tuple[str, int, str]] = []
    for fe in index.files:
        if is_doc_file(fe.path):
            continue
        for idx, line in enumerate(index.read_text(fe.path).splitlines(), 1):
            trimmed = line.strip()
            if not trimmed or trimmed.startswith(("#", "//", "/*", "*")) or len(trimmed) > 300:
                continue
            if CONFIG_SIGNAL_RE.search(trimmed):
                hits.append((fe.path, idx, trimmed[:180]))
                if len(hits) >= max_hits:
                    return hits
    return hits


async def run_blindspot_sweep(
    rt: Runtime,
    tm: ThreatModel,
    dossiers: list[SinkDossier],
    max_files: int = 12,
) -> list[CandidateFinding]:
    """Audit high-signal security files not covered by any Sink Dossier."""
    if max_files <= 0 or rt.over_budget():
        return []
    covered: set[str] = set()
    for d in dossiers:
        covered.update(d.involved_files)
    recon_paths = resolve_audit_targets(
        rt.env.index,
        list(tm.audit_targets.auth_and_session)
        + list(tm.audit_targets.external_and_execution),
        exclude=covered,
        max_files=max_files,
    )
    selected: list[tuple[str, int]] = [(p, 100) for p in recon_paths]
    seen_sel = set(recon_paths)
    if len(selected) < max_files:
        for path, score in select_blindspot_files(rt.env.index, dossiers, max_files=max_files):
            if path not in seen_sel:
                selected.append((path, score))
                seen_sel.add(path)
                if len(selected) >= max_files:
                    break
    if not selected:
        return []

    score_map = dict(selected)
    chunks = build_file_chunks(rt.env.index, [p for p, _ in selected], chunk_lines=520, overlap=30, max_chunks_per_file=5)
    batches = _pack_chunks(chunks, max_lines_per_batch=700, max_items_per_batch=2, max_batches=16)
    sem = asyncio.Semaphore(rt.cfg.audit.concurrency)
    sys_prompt = base_system_prompt(tm)
    collected: list[CandidateFinding] = []

    async def _one(bidx: int, batch: list[tuple[str, int, int]]) -> None:
        async with sem:
            if rt.over_budget():
                return
            code_blocks = []
            budget = rt.cfg.audit.dossier_max_tokens * 5
            for path, lo, hi in batch:
                score = score_map.get(path, 50)
                txt = rt.env.index.numbered_lines(path, lo, hi)
                if len(txt) <= budget:
                    budget -= len(txt)
                    code_blocks.append(f"\n=== {path} (lines {lo}-{hi}, security_score={score}) ===\n{txt}")
                else:
                    code_blocks.append(f"\n[Use read_file/symbol_body for {path}:{lo}-{hi} (security_score={score})]\n")

            user = (
                "HIGH-SIGNAL BLIND-SPOT SWEEP: These security-sensitive file slices were NOT covered by sink-first dossiers.\n"
                "SCOPE DISCIPLINE: Report vulnerabilities ONLY in functions defined within your assigned slice(s) below; "
                "use tools only to inspect callees or compare sibling guards.\n"
                "Look for:\n"
                "- Broken cryptography, weak tokens/RNG, missing signature/HMAC verification, timing side-channels, JWT confusion\n"
                "- Auth/session fixation, missing expiry/revocation parity across self-service vs admin flows, privilege escalation, RBAC/tenant/inactive-member bypasses\n"
                "- Return-URL / OAuth / `Location` open-redirect validator bypasses (CWE-601: protocol-relative `//host`, `\\/host`, scheme-only URL checks)\n"
                "- Attacker-controlled column/field/table/key names forwarded into model/query-builder helpers (follow 1 hop via `symbol_body` for CWE-89)\n"
                "- Webhook/OAuth state/replay flaws, parser confusion, unsafe defaults\n"
                "Return ONLY real, concrete security defects (empty findings list is great if sound).\n"
                f"{''.join(code_blocks)}\n\n"
                "Return ONLY JSON:\n"
                '{"findings": [{"title": "...", "cwe": "CWE-XXX", "severity": "critical|high|medium|low", "confidence": "high|medium|low", "file": "...", "line": 42, "summary": "...", "attack_path": ["..."], "exploit_hypothesis": "...", "locations": [{"file": "...", "start_line": 1, "end_line": 1, "role": "sink|missing_check|bypass", "snippet": "..."}]}]}'
            )
            try:
                resp = await rt.run_json_task(
                    TaskRequest(
                        key=f"blindspot:B{bidx:02d}",
                        stage="blindspot",
                        tier=ModelTier.PRIMARY,
                        system=sys_prompt,
                        user=user,
                        max_turns=rt.cfg.audit.hunt_turns,
                        enable_tools=True,
                    ),
                    _BlindSpotResp,
                )
                for f in resp.findings:
                    f.engine = "blindspot"
                    f.source_id = f"B{bidx:02d}"
                    if not f.id:
                        f.id = stable_finding_id(f.file, f.line, f.cwe, f.title)
                    collected.append(f)
            except Exception:
                pass

    await asyncio.gather(*(_one(i + 1, b) for i, b in enumerate(batches)))
    return collected


async def run_config_audit(rt: Runtime, tm: ThreatModel) -> list[CandidateFinding]:
    """Audit extracted framework security configurations & default settings in one compact task."""
    if rt.over_budget():
        return []
    hits = extract_config_signals(rt.env.index)
    infra_files = resolve_audit_targets(rt.env.index, tm.audit_targets.infra_and_config, max_files=6)
    if not hits and not infra_files:
        return []

    listing = "\n".join(f"- {f}:{l}: `{s}`" for f, l, s in hits)
    infra_blocks: list[str] = []
    infra_budget = 16_000
    for p in infra_files:
        txt = rt.env.index.numbered_lines(p, 1, 180)
        if len(txt) <= infra_budget:
            infra_budget -= len(txt)
            infra_blocks.append(f"\n=== {p} (Recon infra/config target) ===\n{txt}")
        else:
            infra_blocks.append(f"\n[Use read_file for {p}]\n")
    infra_section = (
        f"\nRecon-Identified Infrastructure & Runtime Config Files ({len(infra_files)}):{''.join(infra_blocks)}\n"
        if infra_blocks
        else ""
    )
    user = (
        "FRAMEWORK SECURITY-CONFIG, INFRASTRUCTURE & DEFAULTS AUDIT:\n"
        "Inspect these security-relevant configuration, container/deployment, and default-value sites across the repository.\n"
        "Use `read_file` to verify surrounding context and default fallbacks (e.g., `os.getenv('SECRET', 'dev-secret')`).\n"
        "Report ONLY real security defects (e.g., hardcoded fallback secrets, insecure cookie flags on session cookies, "
        "wildcard CORS with credentials, trusting spoofable X-Forwarded-For/Host headers for auth/URLs, debug mode enabled by default, "
        "disabled TLS/JWT verification, default admin credentials, or container/entrypoint privilege escalation & unsafe permission boundaries). "
        "Do NOT report benign example configs or operator-supplied env vars.\n\n"
        f"Extracted Config Signals ({len(hits)}):\n{listing or '(none)'}\n"
        f"{infra_section}\n"
        "Return ONLY JSON:\n"
        '{"findings": [{"title": "...", "cwe": "CWE-XXX", "severity": "critical|high|medium|low", "confidence": "high|medium|low", "file": "...", "line": 42, "summary": "...", "attack_path": ["..."], "exploit_hypothesis": "...", "locations": [{"file": "...", "start_line": 1, "end_line": 1, "role": "sink", "snippet": "..."}]}]}'
    )
    try:
        resp = await rt.run_json_task(
            TaskRequest(
                key="config_audit:defaults",
                stage="config_audit",
                tier=ModelTier.PRIMARY,
                system=base_system_prompt(tm),
                user=user,
                max_turns=8,
                enable_tools=True,
            ),
            _BlindSpotResp,
        )
        out = []
        for f in resp.findings:
            f.engine = "config_defaults"
            f.source_id = "CFG-01"
            if not f.id:
                f.id = stable_finding_id(f.file, f.line, f.cwe, f.title)
            out.append(f)
        return out
    except Exception:
        return []


def select_handler_files(
    index: RepoIndex,
    exclude: set[str],
    max_files: int = 12,
    route_files: set[str] | None = None,
) -> list[str]:
    """Select backend API handler/controller/RPC files that bind untrusted HTTP/RPC request inputs."""
    bind_re = re.compile(
        r"""(?:\bShouldBind\w*|\bBindJSON\b|\bBindQuery\b|\bctx\.Bind\b|\bctx\.Query\b|\bctx\.Param\b|\bURL\.Query\s*\(|\bURLParam\s*\(|\bFormValue\s*\(|\bMultipartForm\b|\br\.Body\b|\bhttp\.ResponseWriter\b|\breq\.body\b|\breq\.query\b|\breq\.params\b|\brequest\.(?:json|form|args|data|GET|POST)\b|\bJson<|\bQuery<|\bForm<|\bData<|\b@RequestBody\b|\b@RequestParam\b|\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|->request->|\bgetValues\s*\(|\bget(?:String|Integer|Raw)Param\s*\(|\bparams\[)"""
    )
    rfiles = route_files or set()
    scored: list[tuple[str, int]] = []
    for fe in index.files:
        if fe.path in exclude or fe.lang in ("other", "json", "yaml", "toml") or is_doc_file(fe.path) or is_lock_or_manifest_file(fe.path):
            continue
        if NON_PROD_PATH_RE.search(fe.path) or is_browser_frontend_file(fe.path):
            continue
        low = fe.path.lower()
        text = index.read_text(fe.path)[:25_000]
        hits = len(bind_re.findall(text))
        in_route_matrix = fe.path in rfiles
        is_mvc_ctrl = any(
            seg in f"/{low}"
            for seg in ("/api/", "/handlers/", "/controllers/", "/controller/", "/procedures/", "/procedure/", "/rpc/", "/views/", "/endpoints/", "/server/", "/subsonic/", "/public/")
        ) or low.rsplit("/", 1)[-1].endswith(("controller.php", "procedure.php", "_controller.rb", "controller.java", "controller.cs"))
        if hits == 0 and not is_mvc_ctrl and not in_route_matrix:
            continue
        score = min(hits, 20) * 4
        if in_route_matrix:
            score += 40
        if is_mvc_ctrl:
            score += 24
        if any(
            tok in low
            for tok in ("auth", "login", "invite", "user", "role", "perm", "plugin", "admin", "task", "project", "swimlane", "media", "upload", "image", "artwork", "file", "playlist", "stream", "share", "client", "redirect", "cipher", "org", "event", "public", "account")
        ):
            score += 18
        if score >= 24:
            scored.append((fe.path, score))
    scored.sort(key=lambda x: (-x[1], x[0]))
    return [p for p, _ in scored[:max_files]]


def select_router_files(index: RepoIndex, route_files: set[str], max_files: int = 8) -> list[str]:
    """Select router/endpoint registration & primary API handler files for peer-outlier auditing."""
    scored: list[tuple[str, int]] = []
    for fe in index.files:
        if fe.lang in ("other", "json", "yaml", "toml") or is_doc_file(fe.path):
            continue
        if NON_PROD_PATH_RE.search(fe.path):
            continue
        low = fe.path.lower()
        text = index.read_text(fe.path)[:25_000]
        reg_hits = len(ROUTE_REG_RE.findall(text))
        score = min(reg_hits, 25) * 4
        if fe.path in route_files:
            score += 15
        for tok in ROUTER_NAME_TOKENS:
            if tok in low:
                score += 35
        if "/api/" in f"/{low}" or low.startswith("api/") or "/handlers/" in f"/{low}" or "/controllers/" in f"/{low}":
            score += 20
        if score >= 25:
            scored.append((fe.path, score))
    scored.sort(key=lambda x: (-x[1], x[0]))
    return [p for p, _ in scored[:max_files]]


def select_lifecycle_files(index: RepoIndex, max_files: int = 9) -> list[tuple[str, int]]:
    """Select files with concurrency/channel/websocket or CRUD update+delete lifecycle signals."""
    scored: list[tuple[str, int]] = []
    for fe in index.files:
        if fe.lang in ("other", "json", "yaml", "toml") or is_doc_file(fe.path):
            continue
        if NON_PROD_PATH_RE.search(fe.path):
            continue
        text = index.read_text(fe.path)[:25_000]
        hits = CONCURRENCY_LIFECYCLE_RE.findall(text)
        if not hits:
            continue
        low = fe.path.lower()
        score = min(len(hits), 25) * 3
        if any(k in low for k in ("stream", "socket", "ws", "hub", "broker", "pool", "worker", "manager", "plugin")):
            score += 25
        # Strong bonus for files that have BOTH update/save AND delete operations (TOCTOU resurrection risk)
        has_save_or_upd = bool(re.search(r"\b(?:\.Save\s*\(|Update\w*|Upsert\w*)\b", text))
        has_del = bool(re.search(r"\b(?:Delete\w*|Remove\w*|Revoke\w*)\b", text))
        if has_save_or_upd and has_del:
            score += 20
        # Strong bonus for channel close + send/notify
        if "close(" in text and ("<-" in text or "chan " in text):
            score += 30
        if score >= 25:
            scored.append((fe.path, score))
    scored.sort(key=lambda x: (-x[1], x[0]))
    return scored[:max_files]


async def run_route_peer_audit(rt: Runtime, tm: ThreatModel) -> list[CandidateFinding]:
    """Deterministic-seeded Route × Auth-Tier Peer-Outlier, Response-Redaction & Input-Bounds Audit."""
    if rt.over_budget():
        return []
    route_files = {r.file for r in rt.env.kg.route_matrix}
    recon_routes = resolve_audit_targets(rt.env.index, tm.audit_targets.public_and_cached_routes, max_files=8)
    selected = list(recon_routes)
    seen_r = set(selected)
    for p in select_router_files(rt.env.index, route_files, max_files=8):
        if p not in seen_r and len(selected) < 8:
            selected.append(p)
            seen_r.add(p)
    if not selected and not rt.env.kg.route_matrix:
        return []

    matrix_text = "\n".join(
        f"- {','.join(r.methods)} {r.route} -> {r.handler} ({r.file}:{r.line}) "
        f"[auth={r.has_auth_guard}, csrf={r.has_csrf_guard}, dec={r.middleware_or_decorators}]"
        for r in rt.env.kg.route_matrix[:120]
    )
    code_blocks = []
    budget = rt.cfg.audit.dossier_max_tokens * 4
    for path in selected:
        txt = rt.env.index.numbered_lines(path, 1, 260)
        if len(txt) <= budget:
            budget -= len(txt)
            code_blocks.append(f"\n=== {path} ===\n{txt}")
        else:
            code_blocks.append(f"\n[Use read_file for {path}]\n")

    user = (
        "ROUTE × AUTH-TIER PEER-OUTLIER, RESPONSE-REDACTION & INPUT-BOUNDS AUDIT:\n"
        "Systematically compare EVERY endpoint against its sibling endpoints in the same resource group.\n"
        "Use `read_file` / `symbol_body` to inspect handlers called by routes.\n\n"
        "Hunt specifically for these 4 high-impact classes:\n"
        "1. **Authorization & Middleware Tier Outliers (CWE-862 / CWE-285)**: Sibling endpoints on the same resource "
        "where one route omits authentication, role/privilege, step-up, CSRF, or ownership checks that peer routes enforce.\n"
        "2. **Response Data Exposure Outliers (CWE-200 / CWE-201)**: Endpoints that return raw internal/sensitive fields "
        "(credentials, tokens, secrets, PII) that sibling read endpoints redact or omit.\n"
        "3. **Missing Input Validation & Resource-Exhaustion / Crash Boundaries (CWE-20 / CWE-770)**: Request-bound "
        "inputs passed into parsers, algorithms, regexes, DB queries, or external helpers without bounds or format validation "
        "(including unauthenticated parameterized routes allowing arbitrary-ID queries or unbounded cache-key/memory growth).\n"
        "4. **Response Caching & Host-Header Poisoning (CWE-444 / CWE-349)**: Cached public endpoints that construct URLs "
        "or content from untrusted `Host` / `X-Forwarded-Host` headers without validation, poisoning the shared cache for other users.\n\n"
        f"Extracted Route × Middleware Matrix:\n{matrix_text or '(none extracted; inspect router files below)'}\n"
        f"{''.join(code_blocks)}\n\n"
        "Return ONLY real, code-verified vulnerabilities (empty list if none).\n"
        "Return ONLY JSON:\n"
        '{"findings": [{"title": "...", "cwe": "CWE-XXX", "severity": "critical|high|medium|low", "confidence": "high|medium|low", "file": "...", "line": 42, "summary": "...", "attack_path": ["..."], "exploit_hypothesis": "...", "locations": [{"file": "...", "start_line": 1, "end_line": 1, "role": "missing_check|bypass|sink", "snippet": "..."}]}]}'
    )
    try:
        resp = await rt.run_json_task(
            TaskRequest(
                key="route_peer_audit:all",
                stage="route_peer_audit",
                tier=ModelTier.PRIMARY,
                system=base_system_prompt(tm),
                user=user,
                max_turns=rt.cfg.audit.hunt_turns,
                enable_tools=True,
            ),
            _BlindSpotResp,
        )
        out: list[CandidateFinding] = []
        for f in resp.findings:
            f.engine = "route_peer"
            f.source_id = "RP-01"
            if not f.id:
                f.id = stable_finding_id(f.file, f.line, f.cwe, f.title)
            out.append(f)
    except Exception:
        out = []

    # Second compact pass: request-binding API handlers / MVC controllers / RPC & WS gateways
    # Combine AST route_matrix files + dependency-import-driven transport files + binder heuristic;
    # never exclude large (>260-line) handler files only partially previewed in the router pass above!
    transport_files = set(
        select_files_importing_packages(rt.env.index, tm.transport_packages, max_files=36)
    )
    all_route_files = route_files | transport_files
    handler_cap = min(72, max(12, len(all_route_files), len(rt.env.index.files) // 30))
    small_already_covered = {
        p for p in selected
        if (rt.env.index.get(p) is not None and rt.env.index.get(p).lines <= 260)
    }
    handler_files = select_handler_files(
        rt.env.index,
        small_already_covered,
        max_files=handler_cap,
        route_files=all_route_files,
    )
    if handler_files and not rt.over_budget():
        h_chunks = build_file_chunks(rt.env.index, handler_files, chunk_lines=550, overlap=30, max_chunks_per_file=7)
        h_batches = _pack_chunks(h_chunks, max_lines_per_batch=620, max_items_per_batch=3, max_batches=60)
        sem = asyncio.Semaphore(rt.cfg.audit.concurrency)
        sys_prompt = base_system_prompt(tm)

        async def _one_hbatch(bidx: int, batch: list[tuple[str, int, int]]) -> None:
            async with sem:
                if rt.over_budget():
                    return
                h_blocks = []
                h_budget = rt.cfg.audit.dossier_max_tokens * 5
                for path, lo, hi in batch:
                    txt = rt.env.index.numbered_lines(path, lo, hi)
                    if len(txt) <= h_budget:
                        h_budget -= len(txt)
                        h_blocks.append(f"\n=== {path} (lines {lo}-{hi}) ===\n{txt}")
                    else:
                        h_blocks.append(f"\n[Use read_file for {path}:{lo}-{hi}]\n")
                callee_block = collect_one_hop_callees(rt.env.kg, rt.env.index, batch, max_total_lines=480)
                if callee_block and len(callee_block) <= h_budget:
                    h_blocks.append(
                        "\n--- AUTO-INLINED 1-HOP CALLEES (directly invoked by handlers in your slice; inspect for delegated auth, filtering, query, and state bugs) ---"
                        + callee_block
                    )
                h_user = (
                    "API HANDLER / CONTROLLER SECURITY AUDIT:\n"
                    "SCOPE DISCIPLINE: Systematically audit EVERY function defined within your assigned `(lo..hi)` slice(s) AND any auto-inlined 1-hop callees appended below. "
                    "Use `symbol_body`/`read_file`/`grep` ONLY to inspect helpers directly called by these functions or compare guards on sibling routes — "
                    "do NOT wander to report unrelated bugs located in other files or line ranges.\n\n"
                    "Evaluate each handler across these 4 universal bug classes:\n"
                    "1. **Authorization, Role Hierarchy & Account Status (CWE-639 / CWE-862 / CWE-285)**: Missing ownership, tenant/collection/project, "
                    "or privilege-tier checks; missing active/non-revoked membership-status enforcement; and ALWAYS 1-hop inspect custom inline "
                    "authorization helper calls via `symbol_body` rather than assuming they are sound.\n"
                    "2. **Input Bounds, Injection, Redirect & Crash/DoS Boundaries (CWE-20 / CWE-89 / CWE-601 / CWE-770 / CWE-248)**: Untrusted params, "
                    "dynamic column/table/key names (follow 1 hop into models for ORM SQLi), open redirects (`//host` / weak URL checks), unbounded reads/buffers, "
                    "and asymmetric numeric bounds (e.g., checking `< 0` with no upper bound — trace persisted/formatted values into downstream helpers/indexers for OOB panics).\n"
                    "3. **Control-Flow, Loop-Guard & Rollback Integrity (CWE-841 / CWE-613 / CWE-285)**: Empty-collection/empty-array loops that vacuously skip "
                    "per-item authorization checks before mutating state; loop-carried mutable flags not reset per iteration driving destructive error rollback; "
                    "failure-cleanup paths bypassing permissions; and inconsistent token/session revocation parity.\n"
                    "4. **Mass Assignment, CSRF & Data Exposure (CWE-915 / CWE-352 / CWE-200 / CWE-79)**: Raw request payloads persisted without field allowlists, "
                    "state-changing routes missing CSRF or Content-Type enforcement, and sensitive field leaks.\n\n"
                    f"{''.join(h_blocks)}\n\n"
                    "Return ONLY real, code-verified vulnerabilities inside your assigned slice(s) or their auto-inlined 1-hop callees (empty list if sound).\n"
                    "Return ONLY JSON:\n"
                    '{"findings": [{"title": "...", "cwe": "CWE-XXX", "severity": "critical|high|medium|low", "confidence": "high|medium|low", "file": "...", "line": 42, "summary": "...", "attack_path": ["..."], "exploit_hypothesis": "...", "locations": [{"file": "...", "start_line": 1, "end_line": 1, "role": "missing_check|sink|bypass", "snippet": "..."}]}]}'
                )
                try:
                    h_resp = await rt.run_json_task(
                        TaskRequest(
                            key=f"route_peer_audit:handlers:{bidx:02d}",
                            stage="route_peer_audit",
                            tier=ModelTier.PRIMARY,
                            system=sys_prompt,
                            user=h_user,
                            max_turns=rt.cfg.audit.hunt_turns,
                            enable_tools=True,
                        ),
                        _BlindSpotResp,
                    )
                    for f in h_resp.findings:
                        f.engine = "route_peer"
                        f.source_id = f"RP-H{bidx:02d}"
                        if not f.id:
                            f.id = stable_finding_id(f.file, f.line, f.cwe, f.title)
                        out.append(f)
                except Exception:
                    pass

        await asyncio.gather(*(_one_hbatch(i + 1, b) for i, b in enumerate(h_batches)))
    return out


async def run_lifecycle_sweep(
    rt: Runtime,
    tm: ThreatModel,
    max_files: int = 9,
) -> list[CandidateFinding]:
    """Audit concurrency, channel/stream lifecycle, and TOCTOU delete-vs-update resurrection flaws."""
    if max_files <= 0 or rt.over_budget():
        return []
    selected = select_lifecycle_files(rt.env.index, max_files=max_files)
    if not selected:
        return []

    batches = [selected[i : i + 3] for i in range(0, len(selected), 3)]
    sem = asyncio.Semaphore(rt.cfg.audit.concurrency)
    sys_prompt = base_system_prompt(tm)
    collected: list[CandidateFinding] = []

    async def _one(bidx: int, batch: list[tuple[str, int]]) -> None:
        async with sem:
            if rt.over_budget():
                return
            code_blocks = []
            budget = rt.cfg.audit.dossier_max_tokens * 4
            for path, score in batch:
                txt = rt.env.index.numbered_lines(path, 1, 420)
                if len(txt) <= budget:
                    budget -= len(txt)
                    code_blocks.append(f"\n=== {path} (lifecycle_score={score}) ===\n{txt}")
                else:
                    code_blocks.append(f"\n[Use read_file for {path} (lifecycle_score={score})]\n")

            user = (
                "CONCURRENCY, RESOURCE-LIFECYCLE & STATE-RACE SWEEP:\n"
                "Inspect these files containing locks/channels/streams/goroutines or paired update+delete persistence.\n"
                "Use `callers`/`callees`/`read_file` to trace cross-file callers (e.g., background goroutines, plugins, DB methods).\n\n"
                "Hunt specifically for:\n"
                "1. **Concurrency & Resource-Lifecycle Safety (CWE-362 / CWE-672)**: Race conditions, use-after-close, "
                "unsynchronized shared-state access, deadlocks, or unrecovered crashes across concurrent requests, "
                "background workers, or streaming connections.\n"
                "2. **TOCTOU, Error-Cleanup & State-Transition Races (CWE-367 / CWE-285)**: Non-atomic read-modify-write or "
                "check-then-act sequences lacking transactions, locks, or optimistic concurrency guards; and error-handling / "
                "eviction cleanup paths (e.g., `RemoveAll` / `unlink`) that bypass delete/deny permissions or race with live uploads.\n"
                "3. **Session & Resource Teardown Gaps (CWE-613)**: Long-lived connections, caches, shared links, or background "
                "resources that remain active after credential revocation, logout, rename/deletion, or privilege change.\n"
                "4. **Sibling Mutation-Verb & Provisioning Completeness (CWE-285 / CWE-276)**: Whenever dependent records "
                "(shares, links, indexes, permissions, home dirs) are validated or cleaned up on one verb (e.g., `DELETE` or "
                "`LOGIN`), systematically verify EVERY sibling verb (`RENAME`/`MOVE`, `COPY`, `UPDATE`, `SIGNUP`/`AUTO-PROVISION`) — "
                "including unsafe empty/default scope fallbacks and case-folded or normalized identifier collisions.\n\n"
                f"{''.join(code_blocks)}\n\n"
                "Return ONLY real, concrete vulnerabilities with exact file:line evidence (empty list if sound).\n"
                "Return ONLY JSON:\n"
                '{"findings": [{"title": "...", "cwe": "CWE-XXX", "severity": "critical|high|medium|low", "confidence": "high|medium|low", "file": "...", "line": 42, "summary": "...", "attack_path": ["..."], "exploit_hypothesis": "...", "locations": [{"file": "...", "start_line": 1, "end_line": 1, "role": "race|use_after_close|sink", "snippet": "..."}]}]}'
            )
            try:
                resp = await rt.run_json_task(
                    TaskRequest(
                        key=f"lifecycle:L{bidx:02d}",
                        stage="lifecycle",
                        tier=ModelTier.PRIMARY,
                        system=sys_prompt,
                        user=user,
                        max_turns=rt.cfg.audit.hunt_turns,
                        enable_tools=True,
                    ),
                    _BlindSpotResp,
                )
                for f in resp.findings:
                    f.engine = "lifecycle"
                    f.source_id = f"L{bidx:02d}"
                    if not f.id:
                        f.id = stable_finding_id(f.file, f.line, f.cwe, f.title)
                    collected.append(f)
            except Exception:
                pass

    await asyncio.gather(*(_one(i + 1, b) for i, b in enumerate(batches)))
    return collected


DATA_LAYER_QUERY_RE = re.compile(
    r"""(?:\bfmt\.Sprintf\b|\b(?:sq|squirrel|gorm)\.Expr\s*\(|\bdiesel::|\bsqlx::query|\bsql_query\s*\(|::table\b|(?:\.|->)(?:OrderBy|GroupBy|Having|Where|Raw|RawSQL|Select|Join|inner_join|left_join|filter|execute|query|createNativeQuery|table|eq|neq|in|notIn|addCondition|persist|insert|update)\s*\(|\$queryRawUnsafe|\btext\s*\(|\bf["'][^"']*(?:SELECT|UPDATE|DELETE|INSERT|ORDER BY|WHERE))""",
    re.I,
)
_DYNAMIC_COL_ARG_RE = re.compile(
    r"""(?i)(?:(?:\.|->)(?:eq|neq|in|notIn|where|orderBy|groupBy|having|select)\s*\(\s*\$[A-Za-z_]|\[[\s]*\$[A-Za-z_][A-Za-z0-9_]*[\s]*=>)"""
)


def select_data_layer_files(index: RepoIndex, max_files: int = 8) -> list[tuple[str, int]]:
    """Select persistence/repository/DAO files containing dynamic query-building signals."""
    scored: list[tuple[str, int]] = []
    for fe in index.files:
        if fe.lang in ("other", "json", "yaml", "toml") or is_doc_file(fe.path):
            continue
        if NON_PROD_PATH_RE.search(fe.path):
            continue
        low = fe.path.lower()
        if not any(
            seg in f"/{low}" or seg in low
            for seg in ("/persistence/", "/repository", "/repositories/", "/repo/", "/dao/", "/db/", "/database/", "/store/", "/models/", "/model/", "sql_")
        ):
            continue
        text = index.read_text(fe.path)[:25_000]
        hits = DATA_LAYER_QUERY_RE.findall(text)
        if not hits:
            continue
        score = min(len(hits), 20) * 4
        if "fmt.Sprintf" in text or "Expr(" in text or "OrderBy(" in text or ".format(" in text or " + " in text or "${" in text:
            score += 20
        if _DYNAMIC_COL_ARG_RE.search(text):
            score += 30
        if score >= 24:
            scored.append((fe.path, score))
    scored.sort(key=lambda x: (-x[1], x[0]))
    return scored[:max_files]


async def run_data_layer_audit(
    rt: Runtime,
    tm: ThreatModel,
    max_files: int = 8,
) -> list[CandidateFinding]:
    """Audit persistence/repository/DAO files for dynamic query injection and missing tenant/owner scoping."""
    if max_files <= 0 or rt.over_budget():
        return []
    eff_max = max(max_files, min(16, len(rt.env.index.files) // 120))
    recon_dl = resolve_audit_targets(rt.env.index, tm.audit_targets.data_layer, max_files=eff_max)
    selected: list[tuple[str, int]] = [(p, 100) for p in recon_dl]
    seen_dl = set(recon_dl)
    # Dependency-import-driven persistence discovery (works for any ORM/query-builder without hardcoded keywords)
    if len(selected) < eff_max and tm.persistence_packages:
        for path in select_files_importing_packages(rt.env.index, tm.persistence_packages, exclude=seen_dl, max_files=eff_max):
            selected.append((path, 90))
            seen_dl.add(path)
            if len(selected) >= eff_max:
                break
    if len(selected) < eff_max:
        for path, score in select_data_layer_files(rt.env.index, max_files=eff_max):
            if path not in seen_dl:
                selected.append((path, score))
                seen_dl.add(path)
                if len(selected) >= eff_max:
                    break
    if not selected:
        return []

    score_map = dict(selected)
    dl_chunks = build_file_chunks(rt.env.index, [p for p, _ in selected], chunk_lines=550, overlap=30, max_chunks_per_file=5)
    batches = _pack_chunks(dl_chunks, max_lines_per_batch=650, max_items_per_batch=2, max_batches=16)
    sem = asyncio.Semaphore(rt.cfg.audit.concurrency)
    sys_prompt = base_system_prompt(tm)
    collected: list[CandidateFinding] = []

    async def _one(bidx: int, batch: list[tuple[str, int, int]]) -> None:
        async with sem:
            if rt.over_budget():
                return
            code_blocks = []
            budget = rt.cfg.audit.dossier_max_tokens * 5
            for path, lo, hi in batch:
                score = score_map.get(path, 50)
                txt = rt.env.index.numbered_lines(path, lo, hi)
                if len(txt) <= budget:
                    budget -= len(txt)
                    code_blocks.append(f"\n=== {path} (lines {lo}-{hi}, data_layer_score={score}) ===\n{txt}")
                else:
                    code_blocks.append(f"\n[Use read_file for {path}:{lo}-{hi} (data_layer_score={score})]\n")

            user = (
                "DATA-LAYER & QUERY-BUILDER SECURITY AUDIT:\n"
                "SCOPE DISCIPLINE: Audit ONLY persistence/query/access methods defined in your assigned slice(s) below; "
                "use `references`/`grep` only to trace callers of methods in this slice.\n"
                "Hunt for:\n"
                "1. **SQL / NoSQL / Query-Builder Injection (CWE-89 / CWE-943)**: Unparameterized expressions in `ORDER BY`/`GROUP BY`/`WHERE`/`JOIN`/raw helpers, "
                "and dynamic column, table, or array-key identifiers passed into query-builder methods (trace callers to see if HTTP input reaches them).\n"
                "2. **Missing Ownership, Tenant, or Active-Membership-Status Scoping (CWE-639 / CWE-862 / CWE-285)**: CRUD or access-check helpers "
                "that omit owner/tenant filters, trust client-supplied owner IDs, or grant access without verifying the caller's membership is active/non-revoked.\n\n"
                f"{''.join(code_blocks)}\n\n"
                "Return ONLY real, code-verified vulnerabilities with exact file:line evidence (empty list if sound).\n"
                "Return ONLY JSON:\n"
                '{"findings": [{"title": "...", "cwe": "CWE-XXX", "severity": "critical|high|medium|low", "confidence": "high|medium|low", "file": "...", "line": 42, "summary": "...", "attack_path": ["..."], "exploit_hypothesis": "...", "locations": [{"file": "...", "start_line": 1, "end_line": 1, "role": "sink|missing_check", "snippet": "..."}]}]}'
            )
            try:
                resp = await rt.run_json_task(
                    TaskRequest(
                        key=f"data_layer:DL{bidx:02d}",
                        stage="data_layer",
                        tier=ModelTier.PRIMARY,
                        system=sys_prompt,
                        user=user,
                        max_turns=rt.cfg.audit.hunt_turns,
                        enable_tools=True,
                    ),
                    _BlindSpotResp,
                )
                for f in resp.findings:
                    f.engine = "data_layer"
                    f.source_id = f"DL{bidx:02d}"
                    if not f.id:
                        f.id = stable_finding_id(f.file, f.line, f.cwe, f.title)
                    collected.append(f)
            except Exception:
                pass

    await asyncio.gather(*(_one(i + 1, b) for i, b in enumerate(batches)))
    return collected


RESOURCE_DOS_RE = re.compile(
    r"""(?:\bio\.ReadAll\b|\bioutil\.ReadAll\b|\bio\.Copy\b|\bbufio\.New(?:Scanner|Reader)\b|\bos\.ReadFile\b|\breadFileSync\b|\bBuffer\.concat\b|\bwebsocket\b|\bUpgrade\s*\(|\bReadMessage\b|\bMultipart(?:Form|Reader)\b|\bFormFile\b|\bUpload-Length\b|\bContent-Length\b|\b(?:tar|zip|gzip|archiver)\b|\bimage\.Decode\b|\bfilepath\.Walk(?:Dir)?\b|\bcreateReadStream\b|\b\.read\s*\(\s*\))""",
    re.I,
)


def select_resource_dos_files(index: RepoIndex, max_files: int = 8) -> list[tuple[str, int]]:
    """Select backend streaming, upload, WebSocket, archive, and media/parser files for a dedicated DoS lens."""
    scored: list[tuple[str, int]] = []
    for fe in index.files:
        if fe.lang in ("other", "json", "yaml", "toml") or is_doc_file(fe.path) or is_lock_or_manifest_file(fe.path):
            continue
        if NON_PROD_PATH_RE.search(fe.path) or is_browser_frontend_file(fe.path):
            continue
        text = index.read_text(fe.path)[:30_000]
        hits = RESOURCE_DOS_RE.findall(text)
        if not hits:
            continue
        low = fe.path.lower()
        score = min(len(hits), 20) * 4
        if any(
            tok in low
            for tok in ("upload", "tus", "raw", "archive", "download", "stream", "socket", "command", "subtitle", "preview", "media", "image", "import", "export", "parser", "badge")
        ):
            score += 25
        if any(seg in f"/{low}" for seg in ("/http/", "/api/", "/handlers/", "/routers/", "/routes/", "/server/", "/controllers/")):
            score += 15
        if score >= 24:
            scored.append((fe.path, score))
    scored.sort(key=lambda x: (-x[1], x[0]))
    return scored[:max_files]


async def run_resource_dos_audit(
    rt: Runtime,
    tm: ThreatModel,
    max_files: int = 8,
) -> list[CandidateFinding]:
    """Dedicated Availability / Resource-Exhaustion lens over streaming, upload, WebSocket, archive & parser handlers.
    Separates DoS hunting from auth/injection passes to eliminate 'find loudest bug and stop' prompt dilution."""
    if max_files <= 0 or rt.over_budget():
        return []
    selected = select_resource_dos_files(rt.env.index, max_files=max_files)
    if not selected:
        return []

    batches = [selected[i : i + 2] for i in range(0, len(selected), 2)]
    sem = asyncio.Semaphore(rt.cfg.audit.concurrency)
    sys_prompt = base_system_prompt(tm)
    collected: list[CandidateFinding] = []

    async def _one(bidx: int, batch: list[tuple[str, int]]) -> None:
        async with sem:
            if rt.over_budget():
                return
            code_blocks = []
            budget = rt.cfg.audit.dossier_max_tokens * 4
            for path, score in batch:
                txt = rt.env.index.numbered_lines(path, 1, 480)
                if len(txt) <= budget:
                    budget -= len(txt)
                    code_blocks.append(f"\n=== {path} (dos_score={score}) ===\n{txt}")
                else:
                    code_blocks.append(f"\n[Use read_file for {path} (dos_score={score})]\n")

            user = (
                "DEDICATED AVAILABILITY & RESOURCE-EXHAUSTION AUDIT (DoS ONLY):\n"
                "Focus EXCLUSIVELY on memory exhaustion, disk exhaustion, unbounded buffering, blocking I/O, and CPU DoS "
                "(do NOT stop at auth/injection issues — other engines cover those).\n"
                "Inspect EVERY handler/helper in these files (use `read_file` beyond line 480 if truncated) for:\n"
                "1. **Unbounded Memory / Disk Allocation (CWE-400 / CWE-770)**: Reading whole files, streams, or request/upload "
                "bodies into memory (`io.ReadAll`, `ReadFile`, `Buffer.concat`, `decode`) without a byte-size limit (`io.LimitReader`); "
                "or upload/streaming handlers that ignore declared `Content-Length` / `Upload-Length` or allow unbounded writes.\n"
                "2. **Pre-Auth / Pre-Permission Buffering & Unbounded State Growth (CWE-770)**: WebSocket or streaming endpoints "
                "that read or buffer arbitrary client messages before enforcing authentication/authorization, or unauthenticated "
                "endpoints allocating unbounded per-ID/per-key cache entries.\n"
                "3. **Special-File Blocking I/O & Algorithmic DoS (CWE-400 / CWE-835)**: Archive, download, or file-processing "
                "routines opening non-regular files (named pipes/FIFOs, device nodes, recursive symlinks) without verifying "
                "regular-file mode (hanging requests forever), or unbounded recursion/loops/decompression bombs.\n\n"
                f"{''.join(code_blocks)}\n\n"
                "Return ONLY real, code-verified Availability/DoS vulnerabilities with exact file:line evidence (empty list if sound).\n"
                "Return ONLY JSON:\n"
                '{"findings": [{"title": "...", "cwe": "CWE-XXX", "severity": "critical|high|medium|low", "confidence": "high|medium|low", "file": "...", "line": 42, "summary": "...", "attack_path": ["..."], "exploit_hypothesis": "...", "locations": [{"file": "...", "start_line": 1, "end_line": 1, "role": "sink|missing_check", "snippet": "..."}]}]}'
            )
            try:
                resp = await rt.run_json_task(
                    TaskRequest(
                        key=f"resource_dos:DOS{bidx:02d}",
                        stage="resource_dos",
                        tier=ModelTier.PRIMARY,
                        system=sys_prompt,
                        user=user,
                        max_turns=rt.cfg.audit.hunt_turns,
                        enable_tools=True,
                    ),
                    _BlindSpotResp,
                )
                for f in resp.findings:
                    f.engine = "resource_dos"
                    f.source_id = f"DOS{bidx:02d}"
                    if not f.id:
                        f.id = stable_finding_id(f.file, f.line, f.cwe, f.title)
                    collected.append(f)
            except Exception:
                pass

    await asyncio.gather(*(_one(i + 1, b) for i, b in enumerate(batches)))
    return collected


async def run_client_boundary_audit(
    rt: Runtime,
    tm: ThreatModel,
    max_files: int = 12,
) -> list[CandidateFinding]:
    """Dedicated compact audit over client/UI files crossing W3C DOM isolation or raw-HTML boundaries
    (iframes/sandboxes, postMessage, raw HTML/Markdown/SVG renderers). Zero competition with backend
    blind-spot slots and zero LLM calls on backend-only repositories."""
    if max_files <= 0 or rt.over_budget():
        return []
    det_hits = select_client_boundary_files(rt.env.index, max_files=max_files)
    recon_client = resolve_audit_targets(rt.env.index, list(tm.audit_targets.client_and_render), max_files=max_files)

    selected: list[tuple[str, str]] = []
    seen: set[str] = set()
    # Prioritize deterministic W3C DOM boundary files first, then Recon client_and_render picks
    for path, kinds in det_hits:
        if path not in seen and len(selected) < max_files:
            seen.add(path)
            selected.append((path, ", ".join(kinds)))
    for path in recon_client:
        if path not in seen and len(selected) < max_files:
            seen.add(path)
            selected.append((path, "recon:client_and_render"))
    if not selected:
        return []

    tag_map = dict(selected)
    chunks = build_file_chunks(rt.env.index, [p for p, _ in selected], chunk_lines=450, overlap=25, max_chunks_per_file=2)
    batches = _pack_chunks(chunks, max_lines_per_batch=720, max_items_per_batch=3, max_batches=5)
    sem = asyncio.Semaphore(rt.cfg.audit.concurrency)
    sys_prompt = base_system_prompt(tm)
    collected: list[CandidateFinding] = []

    async def _one(bidx: int, batch: list[tuple[str, int, int]]) -> None:
        async with sem:
            if rt.over_budget():
                return
            code_blocks = []
            budget = rt.cfg.audit.dossier_max_tokens * 4
            for path, lo, hi in batch:
                tag = tag_map.get(path, "client")
                txt = rt.env.index.numbered_lines(path, lo, hi)
                if len(txt) <= budget:
                    budget -= len(txt)
                    code_blocks.append(f"\n=== {path} (lines {lo}-{hi}, boundaries={tag}) ===\n{txt}")
                else:
                    code_blocks.append(f"\n[Use read_file for {path}:{lo}-{hi} (boundaries={tag})]\n")

            user = (
                "CLIENT / BROWSER DOM ISOLATION & RENDERING BOUNDARY AUDIT:\n"
                "SCOPE DISCIPLINE: Audit ONLY the client/UI slices below (use tools only to inspect imported URL/HTML sanitizers).\n"
                "Hunt for real browser-side security defects:\n"
                "1. **Iframe / Embed Isolation Weaknesses (CWE-1021 / CWE-79 / CWE-494)**: Untrusted or user-supplied URLs/HTML rendered in "
                "`<iframe>` / `srcdoc` with missing or overly permissive `sandbox` flags (e.g., `allow-scripts` + `allow-same-origin` sandbox escape, "
                "unrestricted automatic file downloads, top-navigation, or unvalidated `javascript:`/`data:`/`blob:` URL schemes).\n"
                "2. **Unsanitized HTML / SVG / Markdown Injection (CWE-79)**: User/document/API content passed into `dangerouslySetInnerHTML`, "
                "`v-html`, `innerHTML`/`outerHTML`, `insertAdjacentHTML`, or rich-text serializers without a verified DOM sanitizer.\n"
                "3. **Cross-Origin Messaging & Navigation Sinks (CWE-346 / CWE-601)**: `postMessage` listeners omitting strict `event.origin` validation, "
                "sending sensitive tokens/state with wildcard targetOrigin `*`, or unsafe client-side URL/redirect handling.\n\n"
                f"{''.join(code_blocks)}\n\n"
                "Return ONLY real, code-verified vulnerabilities inside your assigned slice(s) (empty list if sound).\n"
                "Return ONLY JSON:\n"
                '{"findings": [{"title": "...", "cwe": "CWE-XXX", "severity": "critical|high|medium|low", "confidence": "high|medium|low", "file": "...", "line": 42, "summary": "...", "attack_path": ["..."], "exploit_hypothesis": "...", "locations": [{"file": "...", "start_line": 1, "end_line": 1, "role": "sink|missing_check|bypass", "snippet": "..."}]}]}'
            )
            try:
                resp = await rt.run_json_task(
                    TaskRequest(
                        key=f"client_boundary:CB{bidx:02d}",
                        stage="client_boundary",
                        tier=ModelTier.PRIMARY,
                        system=sys_prompt,
                        user=user,
                        max_turns=rt.cfg.audit.hunt_turns,
                        enable_tools=True,
                    ),
                    _BlindSpotResp,
                )
                for f in resp.findings:
                    f.engine = "client_boundary"
                    f.source_id = f"CB{bidx:02d}"
                    if not f.id:
                        f.id = stable_finding_id(f.file, f.line, f.cwe, f.title)
                    collected.append(f)
            except Exception:
                pass

    await asyncio.gather(*(_one(i + 1, b) for i, b in enumerate(batches)))
    return collected
