"""Report generation: Markdown (Attack Chains, Adversarial Courtroom records, PoCs, Remediations),
JSON, SARIF 2.1.0 with dataflow codeFlows, AUDIT_PLAN.md, and INVARIANTS.md."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from . import __version__
from .models import (
    AttackChain,
    CandidateFinding,
    CourtVerdict,
    InvariantCatalog,
    SinkDossier,
    ThreatModel,
)


def write_audit_plan(out_dir: Path, dossiers: list[SinkDossier]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    lines = [
        "# FAULTLINE Static Sink-First Audit Plan\n",
        f"Total surgical Sink Dossiers: **{len(dossiers)}**\n",
        "| Dossier | Risk | Category | Sinks | Entry-Reachable Paths | Files |",
        "|---|---:|---|---:|---:|---|",
    ]
    for d in dossiers:
        entry_paths = sum(1 for p in d.paths if p.reaches_entry)
        lines.append(
            f"| {d.id} | {d.risk_score} | {d.primary_category.label} | "
            f"{len(d.sinks)} | {entry_paths} | {', '.join(d.involved_files)} |"
        )
    (out_dir / "AUDIT_PLAN.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_invariants(out_dir: Path, cat: InvariantCatalog) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    lines = ["# FAULTLINE Security Invariants Catalog\n"]
    for inv in cat.invariants:
        lines.append(
            f"## {inv.id} — [{inv.category}] (Severity if violated: {inv.severity_if_violated})\n\n"
            f"- **Invariant:** {inv.statement}\n"
            f"- **Expected Control:** {inv.expected_control}\n"
            f"- **Scope:** {', '.join(inv.scope_files)}\n"
            f"- **Reference Implementation:** `{inv.reference_impl}`\n"
        )
    (out_dir / "INVARIANTS.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def render_sarif(pairs: list[tuple[CandidateFinding, CourtVerdict]]) -> dict[str, Any]:
    results = []
    for f, v in pairs:
        if v.verdict in ("refuted", "out_of_scope"):
            continue
        sev = (v.severity or "").lower()
        level = "error" if sev in ("critical", "high") else ("warning" if sev == "medium" else "note")
        thread_locs = [
            {
                "location": {
                    "physicalLocation": {
                        "artifactLocation": {"uri": loc.file},
                        "region": {
                            "startLine": max(1, loc.start_line),
                            "endLine": max(1, loc.end_line, loc.start_line),
                        },
                    },
                    "message": {"text": f"[{loc.role}] {loc.snippet}"},
                }
            }
            for loc in f.locations
            if loc.file
        ]
        entry: dict[str, Any] = {
            "ruleId": f.cwe or f.id,
            "level": level,
            "message": {"text": f"[{v.verdict.upper()}] {f.title} — {v.rationale}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file},
                        "region": {"startLine": max(1, f.line)},
                    }
                }
            ],
            "properties": {
                "faultline_id": f.id,
                "engine": f.engine,
                "verdict": v.verdict,
                "severity": v.severity,
                "cvss_score": v.cvss_score,
                "cvss_vector": v.cvss_vector,
            },
        }
        if thread_locs:
            entry["codeFlows"] = [{"threadFlows": [{"locations": thread_locs}]}]
        results.append(entry)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "faultline",
                        "version": __version__,
                        "informationUri": "https://github.com/0xst4n/faultline",
                    }
                },
                "results": results,
            }
        ],
    }


def render_markdown(
    target: str,
    pairs: list[tuple[CandidateFinding, CourtVerdict]],
    chains: list[AttackChain],
) -> str:
    confirmed = [(f, v) for f, v in pairs if v.verdict in ("proven", "likely", "conditional")]
    primitives = [(f, v) for f, v in pairs if v.verdict in ("primitive", "unverified")]
    refuted = [(f, v) for f, v in pairs if v.verdict in ("refuted", "out_of_scope")]

    parts = [
        "# FAULTLINE Security Audit Report\n",
        f"- **Target:** `{target}`",
        f"- **Generated:** {datetime.now(timezone.utc).isoformat()}",
        f"- **Verified Findings (Proven / Likely / Conditional):** {len(confirmed)}",
        f"- **Primitives / Leads:** {len(primitives)}",
        f"- **Refuted / Out-of-Scope:** {len(refuted)}",
        f"- **Synthesized Attack Chains:** {len(chains)}\n",
    ]

    if chains:
        parts.append("## Multi-Step Attack Chains\n")
        for ch in chains:
            parts.append(
                f"### {ch.id} — {ch.title} (`{ch.combined_severity.upper()}`)\n\n"
                f"- **Linked Findings:** {', '.join(ch.finding_ids)}\n"
                f"- **Attacker Start:** {ch.attacker_start}\n"
                f"- **Final Impact:** {ch.final_impact}\n"
            )
            for idx, step in enumerate(ch.steps, 1):
                parts.append(f"{idx}. {step}")
            if ch.combined_poc.strip():
                parts.append(f"\n**Combined PoC:**\n```\n{ch.combined_poc}\n```\n")

    parts.append("## Verified Findings\n")
    if not confirmed:
        parts.append("_No verified findings._\n")
    for f, v in confirmed:
        block = [
            f"### [{f.id}] {f.title} (`{v.severity.upper()}` | `{v.verdict.upper()}` | CVSS {v.cvss_score:.1f})\n",
            f"- **Location:** `{f.file}:{f.line}`",
            f"- **Engine:** `{f.engine}` ({f.source_id}) | **CWE:** `{f.cwe}`",
            f"- **CVSS Vector:** `{v.cvss_vector}`",
            f"- **Summary:** {f.summary}",
            f"- **Judge Rationale:** {v.rationale}",
        ]
        if v.preconditions.strip():
            block.append(f"- **Preconditions:** {v.preconditions}")
        if v.poc_reproduction.strip():
            block.append(f"\n**Proof of Concept / Reproduction:**\n```\n{v.poc_reproduction}\n```")
        if v.remediation.strip():
            block.append(f"\n**Remediation:** {v.remediation}")
        if v.prosecutor and v.defender:
            block.append(
                "\n<details><summary>Adversarial Courtroom Record</summary>\n\n"
                f"- **Prosecutor Payload:** `{v.prosecutor.concrete_payload}`\n"
                f"- **Prosecutor Impact:** {v.prosecutor.impact}\n"
                f"- **Defender Citations:** {', '.join(v.defender.refute_citations)}\n"
                f"- **Defender Remaining Risk:** {v.defender.remaining_risk}\n\n"
                "</details>"
            )
        parts.append("\n".join(block) + "\n")

    if primitives:
        parts.append("## Primitives & Leads\n")
        for f, v in primitives:
            parts.append(f"- **[{f.id}]** `{f.file}:{f.line}` — {f.title} (`{f.cwe}`, `{v.severity}`): {v.rationale}")
        parts.append("")

    if refuted:
        parts.append("## Refuted & Out-of-Scope Candidates\n")
        for f, v in refuted:
            parts.append(f"- **[{f.id}]** `{f.file}:{f.line}` — {f.title} (`{v.verdict}`) — Refuted at `{v.refute_cite}`: {v.rationale}")
        parts.append("")

    return "\n".join(parts)


def write_all(
    out_dir: Path,
    target: str,
    tm: Optional[ThreatModel],
    pairs: list[tuple[CandidateFinding, CourtVerdict]],
    chains: list[AttackChain],
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    if tm and tm.markdown.strip():
        (out_dir / "THREAT_MODEL.md").write_text(tm.markdown, encoding="utf-8")

    jrep = {
        "tool": "faultline",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "chains": [c.model_dump() for c in chains],
        "findings": [
            {"finding": f.model_dump(), "verdict": v.model_dump()} for f, v in pairs
        ],
    }
    (out_dir / "report.json").write_text(json.dumps(jrep, indent=2), encoding="utf-8")
    (out_dir / "report.md").write_text(render_markdown(target, pairs, chains), encoding="utf-8")
    (out_dir / "report.sarif").write_text(json.dumps(render_sarif(pairs), indent=2), encoding="utf-8")
