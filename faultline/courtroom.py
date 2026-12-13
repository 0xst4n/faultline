"""Stage 4: Deterministic Gate, LLM Semantic Dedupe, and Z3-Assisted Adversarial Courtroom
(Prosecutor -> Defender -> Judge)."""

from __future__ import annotations

import asyncio
from collections import defaultdict
import re
from typing import Optional
from pydantic import BaseModel, Field

from .agent import Runtime, TaskRequest
from .index import RepoIndex
from .llm import ModelTier
from .models import (
    CandidateFinding,
    CourtVerdict,
    DefenderBrief,
    ProsecutorBrief,
    ThreatModel,
    cvss_base_score,
    severity_rank,
    stable_finding_id,
)
from .recon import base_system_prompt


def gate_and_dedupe(
    index: RepoIndex,
    raw: list[CandidateFinding],
    min_severity: str = "low",
) -> tuple[list[CandidateFinding], int]:
    """Verify cited files exist, relocate drifted line numbers using snippets, and collapse exact duplicates."""
    min_rank = severity_rank(min_severity)
    kept: dict[str, CandidateFinding] = {}
    dropped = 0

    for f in raw:
        f.file = RepoIndex._norm_rel((f.file or "").strip())
        if not f.file and f.locations:
            f.file = RepoIndex._norm_rel(f.locations[0].file.strip())
            if f.line <= 0:
                f.line = f.locations[0].start_line

        title_low = (f.title or "").strip().lower()
        if title_low in ("", "placeholder", "none", "n/a", "tbd"):
            dropped += 1
            continue

        fe = index.get(f.file)
        if fe is None:
            dropped += 1
            continue

        lines = index.read_text(f.file).splitlines()
        f.line = max(1, min(f.line or 1, max(1, len(lines))))

        # Relocate line if snippet matches another line in the same file
        for loc in f.locations:
            if loc.file.replace("\\", "/") == f.file and len((loc.snippet or "").strip()) >= 8:
                needle = loc.snippet.strip()
                cur_line = lines[f.line - 1] if 0 < f.line <= len(lines) else ""
                if needle not in cur_line:
                    for idx, l in enumerate(lines, 1):
                        if needle in l:
                            f.line = idx
                            break
                break

        if severity_rank(f.severity) < min_rank:
            dropped += 1
            continue

        f.id = stable_finding_id(f.file, f.line, f.cwe, f.title)
        if f.id in kept:
            ex = kept[f.id]
            if severity_rank(f.severity) > severity_rank(ex.severity):
                ex.severity = f.severity
            for loc in f.locations:
                if not any(x.file == loc.file and x.start_line == loc.start_line for x in ex.locations):
                    ex.locations.append(loc)
            dropped += 1
        else:
            kept[f.id] = f

    out = sorted(kept.values(), key=lambda c: (-severity_rank(c.severity), c.id))
    return out, dropped


class _DedupeGroups(BaseModel):
    merge: list[list[str]] = Field(default_factory=list)


async def semantic_dedupe(
    rt: Runtime,
    tm: ThreatModel,
    candidates: list[CandidateFinding],
) -> tuple[list[CandidateFinding], int]:
    """Merge duplicates reported across different layers (e.g., route handler vs. inner helper)."""
    if len(candidates) <= 2 or rt.over_budget():
        return candidates, 0

    listing = "\n".join(
        f"- [{c.id}] ({c.engine}, {c.severity}, {c.cwe}) {c.file}:{c.line} — {c.title}"
        for c in candidates
    )
    user = (
        "Group ONLY candidates that refer to the EXACT SAME underlying root vulnerability "
        "(e.g., reported once at a route handler and once at the helper function it calls).\n"
        "Do NOT merge distinct bugs in different endpoints or sinks.\n\n"
        f"Candidates:\n{listing}\n\n"
        'Return ONLY JSON: {"merge": [["FL-KEEP", "FL-DUP1"]]}'
    )
    try:
        resp = await rt.run_json_task(
            TaskRequest(
                key="court:semantic_dedupe",
                stage="dedupe",
                tier=ModelTier.FAST,
                system=base_system_prompt(tm),
                user=user,
                max_turns=2,
                enable_tools=False,
            ),
            _DedupeGroups,
        )
    except Exception:
        return candidates, 0

    by_id = {c.id: c for c in candidates}
    merged = 0
    for grp in resp.merge:
        present = [gid for gid in grp if gid in by_id]
        if len(present) < 2:
            continue
        keep = by_id[present[0]]
        for dup_id in present[1:]:
            dup = by_id.pop(dup_id)
            if severity_rank(dup.severity) > severity_rank(keep.severity):
                keep.severity = dup.severity
            for loc in dup.locations:
                if not any(x.file == loc.file and x.start_line == loc.start_line for x in keep.locations):
                    keep.locations.append(loc)
            rt.db.set_gate(rt.run_id, dup_id, "semantic_dup")
            merged += 1

    out = sorted(by_id.values(), key=lambda c: (-severity_rank(c.severity), c.id))
    return out, merged


def _build_excerpts(index: RepoIndex, f: CandidateFinding) -> str:
    targets: list[tuple[str, int, int]] = [(f.file, max(1, f.line - 20), f.line + 25)]
    for loc in f.locations:
        p = RepoIndex._norm_rel(loc.file.strip())
        if index.get(p) is not None:
            targets.append((p, max(1, loc.start_line - 12), max(loc.end_line, loc.start_line) + 15))
    shown: set[tuple[str, int]] = set()
    parts = []
    for path, lo, hi in targets[:6]:
        key = (path, lo // 10)
        if key in shown:
            continue
        shown.add(key)
        try:
            code = index.numbered_lines(path, lo, hi)
            parts.append(f"\n=== {path} (lines {lo}-{hi}) ===\n{code}")
        except Exception:
            pass
    return "".join(parts)


async def _run_prosecutor(rt: Runtime, tm: ThreatModel, f: CandidateFinding, excerpts: str) -> Optional[ProsecutorBrief]:
    user = (
        "You are the PROSECUTOR in FAULTLINE's Adversarial Courtroom.\n"
        "Build the strongest, strictly code-grounded case that this candidate vulnerability IS EXPLOITABLE.\n"
        "- Trace exact attacker-controlled input from entry point to sink or missing control.\n"
        "- Construct a CONCRETE payload / HTTP request / exploit sequence.\n"
        "- For CSRF, OAuth/OIDC state-binding, or session-fixation flows, explicitly model the two-actor attack "
        "(attacker initiates or crafts a state-changing request/link -> authenticated victim completes it).\n"
        "- For concurrency/TOCTOU/lifecycle bugs, trace the concrete interleaving of concurrent requests or threads.\n"
        "- Use `z3_check` when verifying numeric/bounds/boolean guard bypasses.\n"
        "- If upon reading the real code the bug is genuinely impossible, set `exploitable: false` honestly.\n\n"
        f"Candidate [{f.id}]: {f.title} ({f.cwe}, {f.severity})\n"
        f"Location: {f.file}:{f.line}\nSummary: {f.summary}\n"
        f"Attack Path: {' -> '.join(f.attack_path)}\nInitial Hypothesis: {f.exploit_hypothesis}\n\n"
        f"Code Excerpts:{excerpts}\n\n"
        "Return ONLY JSON:\n"
        '{"exploitable": true, "attacker_profile": "...", "entry_point": "...", "concrete_payload": "...", "step_by_step_trace": ["1. ..."], "guard_bypasses": ["..."], "impact": "...", "poc_script_or_request": "..."}'
    )
    try:
        return await rt.run_json_task(
            TaskRequest(
                key=f"court:prosecutor:{f.id}",
                stage="courtroom_prosecutor",
                tier=ModelTier.PRIMARY,
                system=base_system_prompt(tm),
                user=user,
                max_turns=rt.cfg.audit.verify_turns,
                enable_tools=True,
            ),
            ProsecutorBrief,
        )
    except Exception:
        return None


async def _run_defender(
    rt: Runtime,
    tm: ThreatModel,
    f: CandidateFinding,
    excerpts: str,
    prosecutor: ProsecutorBrief,
) -> Optional[DefenderBrief]:
    user = (
        "You are DEFENSE COUNSEL in FAULTLINE's Adversarial Courtroom.\n"
        "Rigorously test and try to DISPROVE the Prosecutor's exploit claim against the actual code.\n"
        "- Check upstream middleware, framework defaults (ORM parameterization, React/Vue escaping, lockfile versions), type constraints, input validation, path canonicalization, and dead paths.\n"
        "- IMPORTANT: For CSRF, OAuth/OIDC state-binding, or session-fixation attacks, do NOT claim refutation merely because the handler verifies that the authenticated user is authorized — in a victim-interaction attack, the victim IS authorized; check whether the flow is bound to the victim's session or protected by anti-CSRF/confirmation controls.\n"
        "- PRECONDITION ALIGNMENT: Every refutation MUST invalidate the Prosecutor's STATED attacker profile and preconditions on the exact traced path (never cite a guard that only constrains a different actor, field, or endpoint).\n"
        "- HOST-BOUNDARY RULE (APP-ADMIN ≠ HOST OS): Never claim refutation of a command injection, CLI argument injection, template injection (SSTI), deserialization, code execution, or arbitrary host file read/write merely because the caller must be an authenticated user or app administrator (even in a `single_tenant` app) — escaping the app layer to the host OS is always a valid security defect.\n"
        "- Use `z3_check` to prove path conditions UNSAT if numeric/boolean guards block the exploit.\n"
        "- Every refutation MUST cite exact `file:line` evidence. If the payload genuinely bypasses all checks, concede honestly (`refuted: false`).\n\n"
        f"Candidate [{f.id}]: {f.title} ({f.file}:{f.line})\n"
        f"Prosecutor's Brief:\n{prosecutor.model_dump_json(indent=2)}\n\n"
        f"Code Excerpts:{excerpts}\n\n"
        "Return ONLY JSON:\n"
        '{"refuted": false, "blocking_guards": ["..."], "refute_citations": ["file:line"], "path_infeasibility": "...", "framework_mitigations": "...", "remaining_risk": "..."}'
    )
    try:
        return await rt.run_json_task(
            TaskRequest(
                key=f"court:defender:{f.id}",
                stage="courtroom_defender",
                tier=ModelTier.PRIMARY,
                system=base_system_prompt(tm),
                user=user,
                max_turns=rt.cfg.audit.verify_turns,
                enable_tools=True,
            ),
            DefenderBrief,
        )
    except Exception:
        return None


_CITE_RE = re.compile(r"([A-Za-z0-9_./\\-]+\.[A-Za-z0-9_]+):(\d+)")


def verify_refute_cite(index: RepoIndex, cite: str) -> tuple[bool, str]:
    """Deterministically verify that a Judge's `refute_cite` points to an existing non-comment line in RepoIndex."""
    text = (cite or "").strip()
    if not text:
        return False, "empty refute_cite"
    matches = list(_CITE_RE.finditer(text))
    if not matches:
        return False, f"no valid file:line citation found in `{text[:80]}`"

    reasons: list[str] = []
    for m in matches:
        norm = RepoIndex._norm_rel(m.group(1).strip())
        lineno = int(m.group(2))
        if index.get(norm) is None:
            reasons.append(f"file `{norm}` does not exist")
            continue
        lines = index.read_text(norm).splitlines()
        if not (1 <= lineno <= len(lines)):
            reasons.append(f"`{norm}:{lineno}` out of range (1..{len(lines)})")
            continue
        code = lines[lineno - 1].strip()
        if not code or code.startswith(("//", "#", "/*", "*", "<!--")):
            reasons.append(f"`{norm}:{lineno}` is blank or a comment")
            continue
        return True, ""
    return False, "; ".join(reasons)


async def _run_judge(
    rt: Runtime,
    tm: ThreatModel,
    f: CandidateFinding,
    excerpts: str,
    prosecutor: Optional[ProsecutorBrief],
    defender: Optional[DefenderBrief],
    exemplar_note: Optional[str] = None,
) -> CourtVerdict:
    if prosecutor and defender:
        debate = (
            f"## Prosecutor's Brief\n{prosecutor.model_dump_json(indent=2)}\n\n"
            f"## Defender's Brief\n{defender.model_dump_json(indent=2)}\n"
        )
    elif prosecutor and not prosecutor.exploitable:
        debate = (
            "## Prosecutor's Brief (CONCEDED NOT EXPLOITABLE — Defender short-circuited)\n"
            f"{prosecutor.model_dump_json(indent=2)}\n"
            "Verify the Prosecutor's concession against the code excerpts and confirm `refuted` or `out_of_scope` (or overrule if they missed a real bug).\n"
        )
    elif exemplar_note:
        debate = (
            "## Cluster Sibling Fast-Adjudication\n"
            f"{exemplar_note}\n"
            "Verify THIS sibling finding independently against its own code excerpts below — confirm whether the same flaw holds here or if THIS site has a guard the exemplar lacked.\n"
        )
    else:
        debate = "(Fast single-judge review; inspect code excerpts and tools directly.)\n"

    user = (
        "You are the NEUTRAL JUDGE in FAULTLINE's Adversarial Courtroom.\n"
        "Adjudicate strictly on verified code evidence and path-condition satisfiability.\n\n"
        "Critical Adjudication Rules:\n"
        "- **Precondition-Grounded Refutation Gate:** Before returning `refuted`, verify that the cited `file:line` guard actually executes on the traced attack path and blocks the Prosecutor's stated attacker model/precondition. If a guard only blocks a different actor or stronger threat, do NOT refute — rule `conditional` or `likely` with accurate preconditions.\n"
        "- **Host-Boundary Rule (App-Admin ≠ Host OS):** Never refute command injection, CLI argument injection, SSTI, code execution, deserialization, or arbitrary host file read/write merely because the feature is admin-only or the app is `single_tenant` — breaking out of the application layer to read server files or execute host commands is a valid vulnerability (reflect the privilege requirement in CVSS `PR:H`, do not refute).\n"
        "- **Refined-Impact Rule (Never Discard Confirmed Bugs for Overstated Sub-Premises):** If the underlying control gap, missing check, sensitive data leak (e.g., password hash/token in API response), or vulnerable sink IS confirmed in code, do NOT return `refuted` merely because the Prosecutor overstated a secondary exploit scenario or caller auth tier (e.g., claimed 'unauthenticated' when the endpoint requires login, claimed cross-tenant hijack when actual impact is stale public exposure, or named the wrong auth mode). Instead, adjudicate the actual verified impact (`proven`, `likely`, `conditional`, or `primitive`) with accurate preconditions and CVSS (e.g., `PR:L` instead of `PR:N`).\n"
        "- **Cross-Session / Victim-Interaction (CSRF, OAuth/OIDC state-binding, session fixation):** "
        "Do NOT refute a missing session-binding or anti-CSRF flaw merely because the server checks that the authenticated user is authorized at completion time; if an attacker can trick an authorized victim into completing an attacker-initiated action without session binding or confirmation, it is a valid vulnerability (`conditional` or `likely`, with UI:R in CVSS).\n"
        "- **Remote Process Crash / DoS:** Unhandled panics/exceptions or unbounded recursion triggerable by untrusted or authenticated inputs that terminate or stall the service are valid Availability vulnerabilities.\n"
        "- **TOCTOU / Race Conditions:** Non-atomic check-then-act or read-modify-write races lacking locks/transactions are valid (`conditional` or `likely`).\n\n"
        "Verdicts: `proven` | `likely` | `conditional` | `primitive` | `refuted` (requires exact `refute_cite` file:line) | `out_of_scope`.\n\n"
        f"Candidate [{f.id}]: {f.title} ({f.cwe}, {f.severity})\n"
        f"Location: {f.file}:{f.line}\nSummary: {f.summary}\n\n"
        f"{debate}\nCode Excerpts:{excerpts}\n\n"
        "Return ONLY JSON:\n"
        '{"verdict": "proven|likely|conditional|primitive|refuted|out_of_scope", "severity": "critical|high|medium|low", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "rationale": "...", "preconditions": "...", "refute_cite": "", "poc_reproduction": "...", "remediation": "..."}'
    )
    try:
        v = await rt.run_json_task(
            TaskRequest(
                key=f"court:judge:{f.id}",
                stage="courtroom_judge",
                tier=ModelTier.PRIMARY,
                system=base_system_prompt(tm),
                user=user,
                max_turns=6,
                enable_tools=True,
            ),
            CourtVerdict,
        )
    except Exception as exc:
        v = CourtVerdict(
            verdict="unverified",
            severity=f.severity,
            rationale=f"Verification failed ({type(exc).__name__}); manual review recommended.",
        )

    v.finding_id = f.id
    v.verdict = (v.verdict or "conditional").strip().lower()

    # Deterministic post-Judge refutation citation gate: prevent hallucinated/missing refute_cite from dropping real bugs.
    if v.verdict == "refuted":
        cite_ok, cite_reason = verify_refute_cite(rt.env.index, v.refute_cite)
        if not cite_ok:
            if not rt.over_budget():
                try:
                    retry_v = await rt.run_json_task(
                        TaskRequest(
                            key=f"court:judge_cite_retry:{f.id}",
                            stage="courtroom_judge",
                            tier=ModelTier.PRIMARY,
                            system=base_system_prompt(tm),
                            user=(
                                user
                                + f"\n\nCITATION CHECK FAILED: Your previous `refuted` verdict had an invalid `refute_cite` ({cite_reason}). "
                                "Inspect the code with tools and either supply an exact existing non-comment `file:line` guard in `refute_cite`, "
                                "or reconsider the verdict (e.g. `conditional` or `likely`)."
                            ),
                            max_turns=4,
                            enable_tools=True,
                        ),
                        CourtVerdict,
                    )
                    retry_v.finding_id = f.id
                    retry_v.verdict = (retry_v.verdict or "conditional").strip().lower()
                    v = retry_v
                    if v.verdict == "refuted":
                        cite_ok, cite_reason = verify_refute_cite(rt.env.index, v.refute_cite)
                except Exception:
                    pass
            if v.verdict == "refuted" and not cite_ok:
                v.verdict = "conditional"
                v.rationale = (
                    f"[Deterministic citation gate: refutation lacked valid file:line ({cite_reason}); downgraded to conditional] "
                    + (v.rationale or "")
                )

    if not v.severity.strip():
        v.severity = f.severity
    v.cvss_score = cvss_base_score(v.cvss_vector)
    v.prosecutor = prosecutor
    v.defender = defender
    return v


def _cluster_key(f: CandidateFinding) -> Optional[tuple[str, str, str]]:
    """Group sibling findings sharing the same engine, normalized CWE, and parent directory
    so Stage 4 runs one full 3-turn courtroom debate per pattern family and fast-judges siblings."""
    if f.engine in ("osv_reachable", "static_sec_iac"):
        return None
    m = re.search(r"CWE-\d+", (f.cwe or "").upper())
    if not m:
        return None
    parent_dir = f.file.rsplit("/", 1)[0] if "/" in f.file else ""
    return (f.engine, m.group(0), parent_dir)


async def adjudicate_all(
    rt: Runtime,
    tm: ThreatModel,
    candidates: list[CandidateFinding],
    breaker_threshold: int = 3,
) -> list[tuple[CandidateFinding, CourtVerdict]]:
    if not candidates:
        return []
    sem = asyncio.Semaphore(rt.cfg.audit.concurrency)
    # Only reuse definitive verdicts on --resume; re-adjudicate previously `unverified` findings.
    existing_verdicts = {
        ef.id: ev
        for ef, _, ev in rt.db.list_findings(rt.run_id)
        if ev is not None and (ev.verdict or "").strip().lower() != "unverified"
    }
    results: list[tuple[CandidateFinding, CourtVerdict]] = []

    # Prioritize first-party code findings before deterministic OSV dependency hits.
    # In single-tenant / single-admin apps, adjudicate unauth/RCE/SSTI/injection findings
    # before cross-user IDORs so budget/rate-limit pressure never starves host-impact bugs.
    def _court_priority(c: CandidateFinding) -> tuple:
        is_osv = c.engine == "osv_reachable"
        is_single_tenant_idor = False
        if tm.tenancy_model == "single_tenant":
            blob = f"{c.title} {c.cwe}".lower()
            if any(tok in blob for tok in ("idor", "cross-user", "another user", "other user", "cwe-639")):
                is_single_tenant_idor = True
        return (is_osv, is_single_tenant_idor, -severity_rank(c.severity), c.id)

    ordered = sorted(candidates, key=_court_priority)
    high_volume = len(ordered) > 25

    # Partition into cluster exemplars (first/highest-priority finding per pattern family) and per-cluster siblings.
    exemplars: list[CandidateFinding] = []
    siblings_by_cluster: dict[tuple[str, str, str], list[CandidateFinding]] = defaultdict(list)
    seen_clusters: set[tuple[str, str, str]] = set()
    for c in ordered:
        ck = _cluster_key(c)
        if ck is not None and ck in seen_clusters:
            siblings_by_cluster[ck].append(c)
        else:
            if ck is not None:
                seen_clusters.add(ck)
            exemplars.append(c)

    exemplar_verdicts: dict[tuple[str, str, str], tuple[CandidateFinding, CourtVerdict]] = {}
    consecutive_failures = 0
    breaker_tripped = False

    async def _adjudicate_one(f: CandidateFinding, exemplar_note: Optional[str] = None) -> None:
        nonlocal consecutive_failures, breaker_tripped
        async with sem:
            if f.id in existing_verdicts:
                v = existing_verdicts[f.id]
                results.append((f, v))
                ck = _cluster_key(f)
                if ck is not None and ck not in exemplar_verdicts:
                    exemplar_verdicts[ck] = (f, v)
                return

            if breaker_tripped:
                v = CourtVerdict(
                    finding_id=f.id,
                    verdict="unverified",
                    severity=f.severity,
                    rationale="Skipped by upstream-error circuit breaker; re-run with --resume once endpoint recovers.",
                )
                rt.db.set_verdict(rt.run_id, f.id, v)
                results.append((f, v))
                return

            excerpts = _build_excerpts(rt.env.index, f)
            min_debate_rank = 3 if high_volume else 2
            full_debate = (
                exemplar_note is None
                and rt.cfg.audit.enable_courtroom
                and f.engine != "osv_reachable"
                and (rt.cfg.audit.courtroom_low or severity_rank(f.severity) >= min_debate_rank)
            )
            if full_debate and not rt.over_budget():
                pros = await _run_prosecutor(rt, tm, f, excerpts)
                # Adaptive Courtroom Short-Circuit: if Prosecutor itself concedes
                # `exploitable == False`, skip Defender to save ~33% Courtroom tokens.
                if pros is not None and pros.exploitable and not rt.over_budget():
                    defn = await _run_defender(rt, tm, f, excerpts, pros)
                else:
                    defn = None
                verdict = await _run_judge(rt, tm, f, excerpts, pros, defn)
            else:
                verdict = await _run_judge(rt, tm, f, excerpts, None, None, exemplar_note=exemplar_note)

            if verdict.verdict == "unverified":
                consecutive_failures += 1
                if consecutive_failures >= breaker_threshold:
                    breaker_tripped = True
            else:
                consecutive_failures = 0

            rt.db.set_verdict(rt.run_id, f.id, verdict)
            results.append((f, verdict))
            ck = _cluster_key(f)
            if ck is not None and ck not in exemplar_verdicts:
                exemplar_verdicts[ck] = (f, verdict)

    async def _adjudicate_sibling(f: CandidateFinding, ck: tuple[str, str, str]) -> None:
        note: Optional[str] = None
        ex = exemplar_verdicts.get(ck)
        if ex is not None:
            ex_f, ex_v = ex
            if ex_v.verdict != "unverified":
                note = (
                    f"Exemplar [{ex_f.id}] ({ex_f.file}:{ex_f.line} — {ex_f.title}) in the same {ck[1]} family "
                    f"was adjudicated `{ex_v.verdict}` ({ex_v.severity}). Rationale: {ex_v.rationale[:360]}"
                )
        await _adjudicate_one(f, exemplar_note=note)

    # Per-cluster pipelining (no global Wave-1/Wave-2 barrier): each cluster releases its siblings
    # as soon as its own exemplar finishes, keeping all concurrency slots busy without stalling on stragglers.
    async def _run_cluster(exemplar: CandidateFinding) -> None:
        await _adjudicate_one(exemplar)
        ck = _cluster_key(exemplar)
        sibs = siblings_by_cluster.get(ck, []) if ck is not None else []
        if sibs:
            await asyncio.gather(*(_adjudicate_sibling(s, ck) for s in sibs))

    await asyncio.gather(*(_run_cluster(f) for f in exemplars))

    results.sort(key=lambda pair: (-severity_rank(pair[1].severity), -pair[1].cvss_score, pair[0].id))
    return results
