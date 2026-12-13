"""FAULTLINE CLI & Async Pipeline Orchestrator (Pure Static + Neuro-Symbolic, No Sandbox)."""

from __future__ import annotations

import argparse
import asyncio
import sys
import time
from pathlib import Path

from rich.console import Console

from . import blindspot, chainer, courtroom, inv_hunter, osv, recon, report, sink_hunter, slicer, variants
from .agent import Runtime
from .ast_engine import KnowledgeGraph, scan_secrets_and_iac
from .config import default_config_path, default_output_root, load_config, write_example_config
from .db import Db
from .index import RepoIndex
from .llm import LlmClient
from .models import CandidateFinding, CourtVerdict, InvariantCatalog, ThreatModel
from .tools import ToolEnv

console = Console(stderr=True)


def _stage(num: int, title: str) -> None:
    console.print(f"\n[bold yellow][Stage {num}][/bold yellow] [bold]{title}[/bold]")


def _info(msg: str) -> None:
    console.print(f"  [cyan]•[/cyan] {msg}")


async def _run_pipeline(args: argparse.Namespace) -> int:
    console.print("[bold cyan]FAULTLINE[/bold cyan] [dim]— Neuro-Symbolic Security Review Harness (Python)[/dim]")

    if args.init:
        p = default_config_path()
        if write_example_config(p):
            _info(f"Wrote example config to {p}")
        else:
            _info(f"Config already exists at {p}")
        return 0

    if not args.target:
        console.print("[red]Error:[/red] Missing <TARGET_DIR>. Run `faultline --help` or `faultline --init`.")
        return 2

    target = Path(args.target)
    if not target.exists():
        console.print(f"[red]Error:[/red] Target directory does not exist: {target}")
        return 2

    cfg, cfg_path = load_config(Path(args.config) if args.config else None)
    if args.high_only:
        cfg.audit.min_severity = "high"
    if args.no_courtroom:
        cfg.audit.enable_courtroom = False
    if args.no_invariants:
        cfg.audit.enable_invariants = False
    if args.no_chaining:
        cfg.audit.enable_chaining = False
    if args.offline:
        cfg.audit.offline = True

    _info(
        f"Config: {cfg_path or '(defaults)'} | Model: {cfg.llm.model} @ {cfg.llm.base_url} "
        f"(concurrency={cfg.audit.concurrency})"
    )

    out_dir = Path(args.out) if args.out else (default_output_root() / target.resolve().name)
    out_dir.mkdir(parents=True, exist_ok=True)
    db = Db(out_dir / "faultline.db")

    try:
        if args.report_only:
            run_id = db.last_done_run() or db.last_unfinished_run()
            if run_id is None:
                console.print(f"[red]Error:[/red] No runs found in {out_dir}")
                return 1
            tm = db.get_artifact(run_id, "threat_model", ThreatModel)
            pairs = [(f, v) for f, g, v in db.list_findings(run_id) if g == "pass" and v is not None]
            chains = db.list_chains(run_id)
            report.write_all(out_dir, str(target), tm, pairs, chains)
            _info(f"Rebuilt reports in {out_dir}")
            return 0

        # Stage 0: Static Indexing, AST Knowledge Graph, Route×Middleware Matrix & Secrets/IaC Scan
        _stage(0, "Static Indexing, Tree-sitter AST Graph & Route-Middleware Matrix")
        index = RepoIndex.build(target, include_tests=cfg.audit.include_tests)
        kg = KnowledgeGraph.build(index)
        static_sec = scan_secrets_and_iac(index)
        entry_count = sum(1 for s in kg.symbols if s.is_entry_candidate)
        _info(
            f"Indexed {len(index.files)} files | {len(kg.symbols)} AST symbols ({entry_count} entries, "
            f"{len(kg.route_matrix)} routes) | {len(kg.sinks)} sinks ({kg.filtered_constant_sinks} pure-constant filtered) | "
            f"{len(kg.guards)} guards | {len(static_sec)} static secret/IaC hits"
        )

        # Stage 1: Backward Slicing & Surgical Sink Dossiers
        _stage(1, "Sink-First Backward Slicing & Dossier Planning")
        dossiers = slicer.build_dossiers(
            kg,
            slice_depth=cfg.audit.slice_depth,
            max_sinks_per_dossier=cfg.audit.max_sinks_per_dossier,
            max_dossiers=cfg.audit.max_sink_dossiers,
        )
        reachable = sum(1 for d in dossiers if any(p.reaches_entry for p in d.paths))
        _info(f"Built {len(dossiers)} surgical Sink Dossiers ({reachable} with entry-reachable backward slices)")
        report.write_audit_plan(out_dir, dossiers)
        _info(f"Audit plan written to {out_dir / 'AUDIT_PLAN.md'}")

        if args.dry_run:
            _info("Dry-run complete (zero LLM calls made).")
            return 0

        # Start or resume SQLite run
        if args.resume:
            run_id = db.last_unfinished_run() or db.start_run(str(target), cfg.llm.model)
            _info(f"Using run #{run_id} (resume enabled)")
        else:
            run_id = db.start_run(str(target), cfg.llm.model)

        current_hashes = index.hashes()
        db.put_file_hashes(run_id, current_hashes)

        carried_pairs: list[tuple[CandidateFinding, CourtVerdict]] = []
        if args.incremental:
            prev_run = db.last_done_run_before(run_id)
            if prev_run is not None:
                old_hashes = db.get_file_hashes(prev_run)
                changed = {p for p, h in current_hashes.items() if old_hashes.get(p) != h}
                before = len(dossiers)
                dossiers = [d for d in dossiers if any(f in changed for f in d.involved_files)]
                for f, g, v in db.list_findings(prev_run):
                    if g == "pass" and v is not None and all(p not in changed for p in f.files()):
                        db.put_finding(run_id, f, "pass")
                        db.set_verdict(run_id, f.id, v)
                        carried_pairs.append((f, v))
                _info(
                    f"Incremental: {len(changed)} changed files, {len(dossiers)}/{before} dossiers selected, "
                    f"{len(carried_pairs)} unchanged findings carried forward"
                )

        session_id = f"fl-{run_id}-{int(time.time())}"
        llm = LlmClient(cfg.llm, session_id)
        rt = Runtime(cfg=cfg, llm=llm, env=ToolEnv(index.root, index, kg, db, run_id), db=db, run_id=run_id)

        completed = False
        tm_ref: ThreatModel | None = None
        try:
            # Stage 2: Recon — Threat Model + IRIS Custom Sinks + Security Invariants
            _stage(2, "Recon — Threat Model, IRIS Custom Sinks & Security Invariant Mining")
            tm = await recon.build_threat_model(rt)
            tm_ref = tm
            _info(f"Threat model built ({tm.tenancy_model}): {tm.system_summary}")

            added_sinks = kg.inject_custom_sinks(index, tm.custom_sinks) if tm.custom_sinks else 0
            added_entries = kg.inject_custom_entries(index, tm.custom_entry_patterns) if tm.custom_entry_patterns else 0
            if added_sinks > 0 or added_entries > 0:
                _info(
                    f"IRIS feedback: injected {added_sinks} custom sink sites, {added_entries} custom entries; re-slicing dossiers"
                )
                dossiers = slicer.build_dossiers(
                    kg,
                    slice_depth=cfg.audit.slice_depth,
                    max_sinks_per_dossier=cfg.audit.max_sinks_per_dossier,
                    max_dossiers=cfg.audit.max_sink_dossiers,
                )
                report.write_audit_plan(out_dir, dossiers)

            contracts = await recon.build_helper_contracts(rt, tm)
            if contracts:
                _info(f"Extracted {len(contracts)} shared auth/access helper contract cards into system prompt")

            if cfg.audit.enable_invariants:
                inv_cat = await recon.mine_invariants(rt, tm)
                report.write_invariants(out_dir, inv_cat)
                _info(f"Mined {len(inv_cat.invariants)} falsifiable invariants -> {out_dir / 'INVARIANTS.md'}")
            else:
                inv_cat = InvariantCatalog()

            # Stage 3: Multi-Engine Hunt (Sink-First || Invariant-First || Route-Peer || Data-Layer || Lifecycle || Resource-DoS || Blind-Spot || Client-Boundary || Config-Defaults || Reachable OSV)
            _stage(3, "Multi-Engine Hunt — Sink-First || Invariants || Route-Peer || Data-Layer || Lifecycle || Resource-DoS || Blind-Spot || Client-Boundary || Config-Defaults || Reachable OSV")
            sink_findings, inv_findings, route_findings, data_findings, life_findings, dos_findings, blind_findings, client_findings, cfg_findings, osv_findings = await asyncio.gather(
                sink_hunter.run(rt, tm, dossiers),
                inv_hunter.run(rt, tm, inv_cat.invariants),
                blindspot.run_route_peer_audit(rt, tm) if cfg.audit.enable_route_peer_audit else asyncio.sleep(0, result=[]),
                blindspot.run_data_layer_audit(rt, tm),
                blindspot.run_lifecycle_sweep(rt, tm, max_files=cfg.audit.max_lifecycle_files),
                blindspot.run_resource_dos_audit(rt, tm),
                blindspot.run_blindspot_sweep(rt, tm, dossiers, max_files=cfg.audit.max_blindspot_files),
                blindspot.run_client_boundary_audit(rt, tm),
                blindspot.run_config_audit(rt, tm) if cfg.audit.enable_config_audit else asyncio.sleep(0, result=[]),
                osv.scan_reachable_cves(index, offline=cfg.audit.offline or not cfg.audit.enable_osv),
            )
            _info(
                f"Raw candidates: {len(sink_findings)} Sink-First, {len(inv_findings)} Invariant-First, "
                f"{len(route_findings)} Route-Peer, {len(data_findings)} Data-Layer, {len(life_findings)} Lifecycle, "
                f"{len(dos_findings)} Resource-DoS, {len(blind_findings)} Blind-Spot, {len(client_findings)} Client-Boundary, "
                f"{len(cfg_findings)} Config-Defaults, {len(osv_findings)} Reachable-OSV, {len(static_sec)} Static Secrets/IaC"
            )
            all_raw = (
                sink_findings
                + inv_findings
                + route_findings
                + data_findings
                + life_findings
                + dos_findings
                + blind_findings
                + client_findings
                + cfg_findings
                + osv_findings
                + static_sec
            )

            # Stage 4: Deterministic Gate + Semantic Dedupe + Z3-Assisted Adversarial Courtroom
            _stage(4, "Deterministic Gate, Semantic Dedupe & Z3-Assisted Adversarial Courtroom")
            admitted, dropped = courtroom.gate_and_dedupe(index, all_raw, cfg.audit.min_severity)
            for f in admitted:
                db.put_finding(run_id, f, "pass")
            admitted, sem_merged = await courtroom.semantic_dedupe(rt, tm, admitted)
            _info(f"Gate admitted {len(admitted)} unique candidates ({dropped} dropped, {sem_merged} semantically merged)")

            verified = await courtroom.adjudicate_all(rt, tm, admitted)
            verified.extend(carried_pairs)

            # Stage 5: Post-Courtroom Variant Sweeper + Attack-Chain Synthesis + Reporting
            _stage(5, "Variant Sweeper, Attack-Chain Synthesis & Report Generation")
            new_variants = await variants.sweep(rt, tm, verified)
            if new_variants:
                _info(f"Variant sweeper verified {len(new_variants)} sibling vulnerabilities")
                verified.extend(new_variants)

            chains = await chainer.synthesize(rt, tm, verified) if cfg.audit.enable_chaining else []
            _info(f"Synthesized {len(chains)} multi-step attack chains")

            report.write_all(out_dir, str(target), tm, verified, chains)
            unverified_cnt = sum(1 for _, v in verified if v.verdict == "unverified")
            run_status = "partial" if unverified_cnt > 0 else "done"
            db.finish_run(run_id, run_status, rt.prompt_tokens, rt.completion_tokens)
            completed = True

            proven = sum(1 for _, v in verified if v.verdict in ("proven", "likely", "conditional"))
            refuted = sum(1 for _, v in verified if v.verdict in ("refuted", "out_of_scope"))
            _info(
                f"Done ({run_status})! Verified: {proven} | Refuted: {refuted} | Unverified: {unverified_cnt} | Chains: {len(chains)} | "
                f"Tokens: {rt.prompt_tokens} prompt + {rt.completion_tokens} completion"
            )
            if unverified_cnt > 0:
                _info("Tip: re-run with `--resume` to adjudicate remaining unverified findings.")
            _info(f"Reports written to {out_dir}")
            return 0
        finally:
            if not completed:
                # Best-effort partial report persistence so interrupted runs never lose SQLite verdicts.
                partial_pairs = [(f, v) for f, g, v in db.list_findings(run_id) if g == "pass" and v is not None]
                if partial_pairs:
                    try:
                        report.write_all(out_dir, str(target), tm_ref, partial_pairs, db.list_chains(run_id))
                        _info(f"Wrote partial report ({len(partial_pairs)} verdicts) to {out_dir}; re-run with `--resume`.")
                    except Exception:
                        pass
            await llm.aclose()
    finally:
        db.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="faultline",
        description="Neuro-symbolic security review harness (Python): Sink-First Slicing, Route-Middleware Invariant Hunting, Z3-Assisted Adversarial Courtroom, Variant Sweeping, and Attack-Chain Synthesis",
    )
    parser.add_argument("target", nargs="?", help="Target repository directory to audit")
    parser.add_argument("--init", action="store_true", help="Write ~/.faultline/config.toml and exit")
    parser.add_argument("--config", help="Path to custom config.toml (defaults to ~/.faultline/config.toml)")
    parser.add_argument("--out", help="Custom output directory (default: ~/faultline-output/<repo>)")
    parser.add_argument("--dry-run", action="store_true", help="Static analysis + AUDIT_PLAN.md only (zero LLM calls)")
    parser.add_argument("--resume", action="store_true", help="Resume the last unfinished run from SQLite")
    parser.add_argument("--incremental", action="store_true", help="Audit only dossiers touching changed files")
    parser.add_argument("--report-only", action="store_true", help="Rebuild reports from SQLite without LLM calls")
    parser.add_argument("--high-only", action="store_true", help="Keep only high and critical findings")
    parser.add_argument("--no-courtroom", action="store_true", help="Use fast single-judge verification")
    parser.add_argument("--no-invariants", action="store_true", help="Skip Invariant-First counterexample hunting")
    parser.add_argument("--no-chaining", action="store_true", help="Skip Attack-Chain synthesis")
    parser.add_argument("--offline", action="store_true", help="Skip OSV.dev network queries")
    args = parser.parse_args()
    sys.exit(asyncio.run(_run_pipeline(args)))


if __name__ == "__main__":
    main()
