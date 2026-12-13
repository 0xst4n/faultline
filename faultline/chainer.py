"""Stage 5: Multi-Step Exploit-Chain Synthesizer."""

from __future__ import annotations

from pydantic import BaseModel, Field

from .agent import Runtime, TaskRequest
from .llm import ModelTier
from .models import AttackChain, CandidateFinding, CourtVerdict, ThreatModel
from .recon import base_system_prompt


class _ChainResp(BaseModel):
    chains: list[AttackChain] = Field(default_factory=list)


async def synthesize(
    rt: Runtime,
    tm: ThreatModel,
    verified: list[tuple[CandidateFinding, CourtVerdict]],
) -> list[AttackChain]:
    eligible = [
        (f, v)
        for f, v in verified
        if v.verdict in ("proven", "likely", "conditional", "primitive")
    ]
    if len(eligible) < 2 or rt.over_budget():
        return []

    summary = "\n".join(
        f"- [{f.id}] ({v.verdict}, {v.severity}, {f.cwe}) {f.file}:{f.line} — {f.title}\n"
        f"  Rationale: {v.rationale}\n  Preconditions: {v.preconditions}"
        for f, v in eligible
    )
    user = (
        "Analyze these verified and primitive findings to synthesize realistic MULTI-STEP ATTACK CHAINS.\n"
        "Only emit genuinely connected chains where the output/capability of step N satisfies a precondition of step N+1.\n\n"
        f"Eligible Findings:\n{summary}\n\n"
        "Return ONLY JSON:\n"
        '{"chains": [{"id": "CHAIN-01", "title": "...", "combined_severity": "critical|high|medium", "finding_ids": ["FL-...", "FL-..."], "attacker_start": "...", "final_impact": "...", "steps": ["Step 1: ..."], "combined_poc": "..."}]}'
    )

    try:
        resp = await rt.run_json_task(
            TaskRequest(
                key="chainer:synthesize",
                stage="chainer",
                tier=ModelTier.PRIMARY,
                system=base_system_prompt(tm),
                user=user,
                max_turns=2,
                enable_tools=False,
            ),
            _ChainResp,
        )
        for i, ch in enumerate(resp.chains, 1):
            if not ch.id.strip():
                ch.id = f"CHAIN-{i:02d}"
            rt.db.put_chain(rt.run_id, ch)
        return resp.chains
    except Exception:
        return []
