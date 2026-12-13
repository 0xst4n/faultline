"""Engine A: Sink-First Backward Taint Hunter operating on surgical Sink Dossiers."""

from __future__ import annotations

import asyncio
from pydantic import BaseModel, Field

from .agent import Runtime, TaskRequest
from .llm import ModelTier
from .models import CandidateFinding, SinkDossier, ThreatModel, stable_finding_id
from .recon import base_system_prompt
from .slicer import render_dossier_packet


class _SinkHuntResp(BaseModel):
    findings: list[CandidateFinding] = Field(default_factory=list)


async def run(rt: Runtime, tm: ThreatModel, dossiers: list[SinkDossier]) -> list[CandidateFinding]:
    if not dossiers:
        return []
    sem = asyncio.Semaphore(rt.cfg.audit.concurrency)
    sys_prompt = base_system_prompt(tm)
    collected: list[CandidateFinding] = []

    async def _one(dossier: SinkDossier) -> None:
        async with sem:
            if rt.over_budget():
                return
            packet = render_dossier_packet(
                dossier, rt.env.kg, rt.env.index, rt.cfg.audit.dossier_max_tokens
            )
            user = (
                "Investigate the dangerous sinks in this surgical Sink Dossier using BACKWARD TAINT ANALYSIS.\n\n"
                "Methodology:\n"
                "1. For each sink, trace backward from the dangerous argument(s) through callers, middleware, and parsers to see whether an untrusted (or less-trusted) party controls or influences the value.\n"
                "2. Use `backward_slice`, `symbol_body`, `references`, and `grep` to follow data across file boundaries if the slice stops early.\n"
                "3. Check every guard, validator, sanitizer, or type constraint along ALL paths to the sink. Use `z3_check` for numeric/bounds/boolean guard bypasses.\n"
                "4. If a sanitizer is genuinely sound across the repo, call `blackboard_record` so sibling agents do not waste time.\n"
                "5. Report ONLY concrete, plausible security defects (empty list is great if safe). Every finding MUST include an `exploit_hypothesis`.\n\n"
                f"{packet}\n\n"
                "Return ONLY JSON:\n"
                '{"findings": [{"title": "...", "cwe": "CWE-XXX", "severity": "critical|high|medium|low", "confidence": "high|medium|low", "file": "...", "line": 42, "summary": "...", "attack_path": ["..."], "exploit_hypothesis": "...", "locations": [{"file": "...", "start_line": 1, "end_line": 1, "role": "source|propagation|sink|bypass", "snippet": "..."}]}]}'
            )
            try:
                resp = await rt.run_json_task(
                    TaskRequest(
                        key=f"sink_hunt:{dossier.id}",
                        stage="sink_hunt",
                        tier=ModelTier.PRIMARY,
                        system=sys_prompt,
                        user=user,
                        max_turns=rt.cfg.audit.hunt_turns,
                        enable_tools=True,
                    ),
                    _SinkHuntResp,
                )
                for f in resp.findings:
                    f.engine = "sink_first"
                    f.source_id = dossier.id
                    if not f.id:
                        f.id = stable_finding_id(f.file, f.line, f.cwe, f.title)
                    collected.append(f)
            except Exception:
                pass

    await asyncio.gather(*(_one(d) for d in dossiers))
    return collected
