"""Post-Courtroom Variant Sweeper: hunts the whole repo for sibling instances of every confirmed bug."""

from __future__ import annotations

import asyncio
from pydantic import BaseModel, Field

from . import courtroom
from .agent import Runtime, TaskRequest
from .llm import ModelTier
from .models import CandidateFinding, CourtVerdict, ThreatModel, severity_rank, stable_finding_id
from .recon import base_system_prompt


class _VariantResp(BaseModel):
    variants: list[CandidateFinding] = Field(default_factory=list)


async def sweep(
    rt: Runtime,
    tm: ThreatModel,
    existing: list[tuple[CandidateFinding, CourtVerdict]],
) -> list[tuple[CandidateFinding, CourtVerdict]]:
    cap = rt.cfg.audit.variant_cap
    if cap <= 0 or rt.over_budget():
        return []

    existing_ids = {f.id for f, _ in existing}
    seeds = [
        (f, v)
        for f, v in existing
        if v.verdict in ("proven", "likely")
        and severity_rank(v.severity) >= 2
        and f.engine != "osv_reachable"
    ][:cap]
    # Also sweep up to 2 confirmed `conditional` high-impact injection primitives (e.g., query-builder
    # / ORM identifier SQLi, template/path/deser helpers) to find concrete controller callers that feed
    # untrusted user input into that primitive.
    _PRIMITIVE_CWES = {"CWE-89", "CWE-78", "CWE-94", "CWE-22", "CWE-918", "CWE-502", "CWE-601"}
    cond_seeds = [
        (f, v)
        for f, v in existing
        if v.verdict == "conditional"
        and severity_rank(v.severity) >= 2
        and f.cwe.upper() in _PRIMITIVE_CWES
        and f.engine != "osv_reachable"
    ][:2]
    all_seeds: list[tuple[CandidateFinding, CourtVerdict, bool]] = (
        [(f, v, False) for f, v in seeds] + [(f, v, True) for f, v in cond_seeds]
    )
    if not all_seeds:
        return []

    sem = asyncio.Semaphore(rt.cfg.audit.concurrency)
    sys_prompt = base_system_prompt(tm)
    discovered: list[CandidateFinding] = []

    async def _one(f: CandidateFinding, v: CourtVerdict, is_caller_trace: bool) -> None:
        async with sem:
            if rt.over_budget():
                return
            if is_caller_trace:
                task_instruction = (
                    "This finding confirmed a REUSABLE LIBRARY / HELPER / QUERY-BUILDER WEAKNESS whose exploitability depends on a caller passing untrusted input (e.g., dynamic column/table/array-key name, path, URL, or template).\n"
                    "Search HTTP controllers, API handlers, RPC procedures, and models (`grep`, `references`, `symbol_body`, `read_file`) to find CONCRETE ENDPOINTS that pass attacker-controlled request parameters or keys into this helper/pattern!\n"
                    "Report each concrete reachable endpoint as a full finding at the controller/model call site.\n"
                )
            else:
                task_instruction = (
                    "Search the ENTIRE repository (`grep`, `references`, `query_sinks`, `route_matrix`, `symbol_body`) for OTHER sibling or copy-pasted instances of this SAME vulnerability pattern in DIFFERENT locations/endpoints.\n"
                    "Specifically check sibling mutation/lifecycle verbs in the same resource family (e.g., if `DELETE` lacked cleanup or ownership checks, check `RENAME`/`MOVE`/`COPY`/`PATCH`; if `LOGIN` had an auth/scope flaw, check `SIGNUP`/`RENEW`/`REFRESH`/auto-provisioning).\n"
                )
            user = (
                "A vulnerability was CONFIRMED by the Courtroom:\n"
                f"- ID: {f.id}\n- Title: {f.title} ({f.cwe}, {v.severity})\n"
                f"- Location: {f.file}:{f.line}\n- Summary: {f.summary}\n"
                f"- Judge Rationale: {v.rationale}\n\n"
                f"{task_instruction}"
                f"Do NOT re-report {f.file}:{f.line}.\n\n"
                "Return ONLY JSON:\n"
                f'{{"variants": [{{"title": "...", "cwe": "{f.cwe}", "severity": "{v.severity}", "confidence": "high|medium", "file": "...", "line": 42, "summary": "...", "attack_path": ["..."], "exploit_hypothesis": "...", "locations": [{{"file": "...", "start_line": 1, "end_line": 1, "role": "sink", "snippet": "..."}}]}}]}}'
            )
            try:
                resp = await rt.run_json_task(
                    TaskRequest(
                        key=f"variant:{f.id}",
                        stage="variants",
                        tier=ModelTier.PRIMARY,
                        system=sys_prompt,
                        user=user,
                        max_turns=8,
                        enable_tools=True,
                    ),
                    _VariantResp,
                )
                for vf in resp.variants:
                    vf.engine = "variant_sweep"
                    vf.source_id = f.id
                    if not vf.id:
                        vf.id = stable_finding_id(vf.file, vf.line, vf.cwe, vf.title)
                    discovered.append(vf)
            except Exception:
                pass

    await asyncio.gather(*(_one(f, v, is_ct) for f, v, is_ct in all_seeds))
    admitted, _ = courtroom.gate_and_dedupe(rt.env.index, discovered, rt.cfg.audit.min_severity)
    admitted = [f for f in admitted if f.id not in existing_ids]
    if not admitted:
        return []
    for f in admitted:
        rt.db.put_finding(rt.run_id, f, "pass")
    return await courtroom.adjudicate_all(rt, tm, admitted)
