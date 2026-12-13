"""Engine B: Invariant-First Counterexample Hunter (powered by the Route × Middleware Matrix)."""

from __future__ import annotations

import asyncio
from pydantic import BaseModel, Field

from .agent import Runtime, TaskRequest
from .llm import ModelTier
from .models import CandidateFinding, SecurityInvariant, ThreatModel, stable_finding_id
from .recon import base_system_prompt


class _InvHuntResp(BaseModel):
    violations: list[CandidateFinding] = Field(default_factory=list)


async def run(
    rt: Runtime,
    tm: ThreatModel,
    invariants: list[SecurityInvariant],
) -> list[CandidateFinding]:
    if not invariants:
        return []
    sem = asyncio.Semaphore(rt.cfg.audit.concurrency)
    sys_prompt = base_system_prompt(tm)
    collected: list[CandidateFinding] = []

    matrix_text = "\n".join(
        f"- {','.join(r.methods)} {r.route} -> {r.handler} ({r.file}:{r.line}) "
        f"[auth={r.has_auth_guard}, csrf={r.has_csrf_guard}, dec={r.middleware_or_decorators}]"
        for r in rt.env.kg.route_matrix[:120]
    )

    async def _one(inv: SecurityInvariant) -> None:
        async with sem:
            if rt.over_budget():
                return
            user = (
                "Hunt for COUNTEREXAMPLES that violate or bypass this Security Invariant:\n\n"
                f"- Invariant ID: {inv.id}\n"
                f"- Category: {inv.category}\n"
                f"- Statement: {inv.statement}\n"
                f"- Expected Control: {inv.expected_control}\n"
                f"- Scope Files: {', '.join(inv.scope_files)}\n"
                f"- Reference Good Implementation: {inv.reference_impl}\n"
                f"- Severity if Violated: {inv.severity_if_violated}\n\n"
                f"Extracted Route × Middleware Matrix:\n{matrix_text or '(use route_matrix / grep / list_dir)'}\n\n"
                "Methodology:\n"
                "1. Inspect the reference implementation (`symbol_body` / `read_file`) to see how the control works.\n"
                "2. Check all routes/handlers/RPCs/webhooks/alternate API versions/fallback paths in scope using `route_matrix`, `grep`, and `references`.\n"
                "3. Identify any path where the expected control is MISSING, OPTIONAL, BYPASSABLE (HTTP method override, nested object ID without owner check, middleware ordering gap, race condition, unsafe default).\n"
                "4. Return ONLY real counterexamples with exact file:line evidence.\n\n"
                "Return ONLY JSON:\n"
                '{"violations": [{"title": "...", "cwe": "CWE-XXX", "severity": "critical|high|medium|low", "confidence": "high|medium|low", "file": "...", "line": 42, "summary": "...", "attack_path": ["..."], "exploit_hypothesis": "...", "locations": [{"file": "...", "start_line": 1, "end_line": 1, "role": "missing_check|bypass|source", "snippet": "..."}]}]}'
            )
            try:
                resp = await rt.run_json_task(
                    TaskRequest(
                        key=f"inv_hunt:{inv.id}",
                        stage="inv_hunt",
                        tier=ModelTier.PRIMARY,
                        system=sys_prompt,
                        user=user,
                        max_turns=rt.cfg.audit.hunt_turns,
                        enable_tools=True,
                    ),
                    _InvHuntResp,
                )
                for f in resp.violations:
                    f.engine = "invariant"
                    f.source_id = inv.id
                    if not f.id:
                        f.id = stable_finding_id(f.file, f.line, f.cwe, f.title)
                    collected.append(f)
            except Exception:
                pass

    await asyncio.gather(*(_one(inv) for inv in invariants))
    return collected
