"""Interprocedural Backward & Forward Slicer + Surgical Sink Dossier Builder."""

from __future__ import annotations

from collections import defaultdict, deque

from .ast_engine import KnowledgeGraph
from .index import RepoIndex
from .models import BackwardPath, SinkCategory, SinkDossier, SinkSite


def backward_paths(
    kg: KnowledgeGraph,
    start_sym: int,
    max_depth: int = 5,
    max_paths: int = 4,
) -> list[BackwardPath]:
    sym_guards: dict[int, set[str]] = defaultdict(set)
    for g in kg.guards:
        if g.symbol_id is not None:
            sym_guards[g.symbol_id].add(g.kind)

    results: list[BackwardPath] = []
    queue: deque[list[int]] = deque([[start_sym]])
    seen: set[tuple[int, ...]] = set()

    while queue and len(results) < max_paths:
        path = queue.popleft()
        head = path[-1]
        sym = kg.symbols[head]
        callers = kg.callers[head]
        is_terminal = sym.is_entry_candidate or not callers or len(path) > max_depth

        if is_terminal:
            fwd = list(reversed(path))
            key = tuple(fwd)
            if key not in seen:
                seen.add(key)
                guards = sorted({f"{g}@{kg.symbols[s].name}" for s in fwd for g in sym_guards.get(s, ())})
                results.append(
                    BackwardPath(
                        symbol_ids=fwd,
                        reaches_entry=sym.is_entry_candidate,
                        entry_hint=sym.route_hint,
                        guards_along_path=guards,
                    )
                )
            if sym.is_entry_candidate or len(path) > max_depth:
                continue

        for caller in callers[:8]:
            if caller not in path:
                queue.append(path + [caller])

    results.sort(key=lambda p: (not p.reaches_entry, len(p.symbol_ids)))
    return results


def forward_slice_text(kg: KnowledgeGraph, start_sym: int, max_depth: int = 4) -> str:
    lines: list[str] = []
    visited: set[int] = set()

    def dfs(sym: int, depth: int) -> None:
        lines.append(f"{'  ' * depth}-> {kg.label(sym)}")
        if depth >= max_depth or sym in visited:
            return
        visited.add(sym)
        for c in kg.callees[sym][:12]:
            dfs(c, depth + 1)

    dfs(start_sym, 0)
    return "\n".join(lines) + "\n"


def build_dossiers(
    kg: KnowledgeGraph,
    slice_depth: int = 5,
    max_sinks_per_dossier: int = 8,
    max_dossiers: int = 60,
) -> list[SinkDossier]:
    groups: dict[tuple[str, SinkCategory], list[SinkSite]] = defaultdict(list)
    for s in kg.sinks:
        groups[(s.file, s.category)].append(s)

    dossiers: list[SinkDossier] = []
    for (file, cat), all_sinks in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1].value)):
        step = max(1, max_sinks_per_dossier)
        for i in range(0, len(all_sinks), step):
            chunk = all_sinks[i : i + step]
            paths: list[BackwardPath] = []
            involved_syms: set[int] = set()
            involved_files: set[str] = {file}
            any_entry = False
            any_unguarded = False
            any_param_taint = False
            any_dynamic_concat = False

            for sink in chunk:
                if sink.tainted_params:
                    any_param_taint = True
                snip = sink.snippet or ""
                if any(tok in snip for tok in ("Sprintf", " + ", "%s", "${", ".format(", 'f"', "f'", "Expr(", "OrderBy(")):
                    any_dynamic_concat = True
                if sink.symbol_id is not None:
                    involved_syms.add(sink.symbol_id)
                    for bp in backward_paths(kg, sink.symbol_id, slice_depth, 4):
                        if bp.reaches_entry:
                            any_entry = True
                        if not bp.guards_along_path:
                            any_unguarded = True
                        for ps in bp.symbol_ids:
                            involved_syms.add(ps)
                            involved_files.add(kg.symbols[ps].file)
                        paths.append(bp)
                else:
                    any_unguarded = True

            risk = cat.base_risk
            if any_entry:
                risk += 35
            if any_unguarded:
                risk += 20
            if any_param_taint:
                risk += 15
            if any_dynamic_concat and cat in (
                SinkCategory.SQL_INJECTION,
                SinkCategory.COMMAND_EXECUTION,
                SinkCategory.CODE_EVAL,
                SinkCategory.TEMPLATE_INJECTION,
                SinkCategory.SSRF_OUTBOUND,
            ):
                risk += 30
            risk += min(len(chunk), 6) * 4

            short_file = file.rsplit("/", 1)[-1]
            dossiers.append(
                SinkDossier(
                    id="D000",
                    title=f"{cat.label} in {short_file}",
                    primary_category=cat,
                    risk_score=risk,
                    sinks=chunk,
                    paths=paths,
                    involved_symbols=sorted(involved_syms),
                    involved_files=sorted(involved_files),
                )
            )

    dossiers.sort(key=lambda d: (-d.risk_score, d.title))
    # Cap per-(file, category) dossiers at 2 so one giant file with 50 identical sinks (e.g. a
    # migration) cannot hog 7 slots, while still allowing a backend handler to have separate
    # dossiers for each distinct sink category (SQL, Path, Command, etc.).
    fc_counts: dict[tuple[str, SinkCategory], int] = defaultdict(int)
    per_fc_capped: list[SinkDossier] = []
    for d in dossiers:
        primary_file = d.sinks[0].file if d.sinks else (d.involved_files[0] if d.involved_files else "")
        key = (primary_file, d.primary_category)
        if primary_file and fc_counts[key] >= 2:
            continue
        if primary_file:
            fc_counts[key] += 1
        per_fc_capped.append(d)
    dossiers = per_fc_capped

    if max_dossiers > 0 and len(dossiers) > max_dossiers:
        # Preserve category diversity so high-impact host-escape sinks (command exec, template
        # injection, deserialization, code eval, XXE) are never starved by high-volume SQL/HTTP noise.
        by_cat: dict[SinkCategory, list[SinkDossier]] = defaultdict(list)
        for d in dossiers:
            by_cat[d.primary_category].append(d)
        high_impact_cats = {
            SinkCategory.COMMAND_EXECUTION,
            SinkCategory.TEMPLATE_INJECTION,
            SinkCategory.DESERIALIZATION,
            SinkCategory.CODE_EVAL,
            SinkCategory.XML_XXE,
        }
        selected: list[SinkDossier] = []
        selected_ids: set[int] = set()
        # Reserve up to 8 top-risk dossiers for host-escape categories, 2 for open redirects, and 3 for others.
        cat_order = sorted(by_cat.keys(), key=lambda c: (-c.base_risk, c.value))
        for cat in cat_order:
            if cat in high_impact_cats:
                floor = 8
            elif cat == SinkCategory.OPEN_REDIRECT:
                floor = 2
            else:
                floor = 3
            for d in by_cat[cat][:floor]:
                if len(selected) < max_dossiers:
                    selected.append(d)
                    selected_ids.add(id(d))
        # Fill remaining slots by overall risk score.
        for d in dossiers:
            if len(selected) >= max_dossiers:
                break
            if id(d) not in selected_ids:
                selected.append(d)
                selected_ids.add(id(d))
        selected.sort(key=lambda d: (-d.risk_score, d.title))
        dossiers = selected
    for idx, d in enumerate(dossiers, 1):
        d.id = f"D{idx:03d}"
    return dossiers


def render_dossier_packet(
    dossier: SinkDossier,
    kg: KnowledgeGraph,
    index: RepoIndex,
    max_tokens: int = 18_000,
) -> str:
    parts = [
        f"Dossier {dossier.id}: {dossier.title} "
        f"(Category: {dossier.primary_category.label}, CWE hint: {dossier.primary_category.cwe_hint}, Risk: {dossier.risk_score})\n",
        "## Detected Dangerous Sinks",
    ]
    for s in dossier.sinks:
        taint_note = f" | DirectParams={s.tainted_params}" if s.tainted_params else ""
        parts.append(f"- [{s.id}] {s.file}:{s.line} in `{s.symbol_name}` -> `{s.callee}`{taint_note}\n  Code: `{s.snippet}`")

    if dossier.paths:
        parts.append("\n## Backward Call-Chain Slices (Entry -> Sink)")
        for i, p in enumerate(dossier.paths[:10], 1):
            chain = " -> ".join(kg.label(sid) for sid in p.symbol_ids)
            guards = ", ".join(p.guards_along_path) if p.guards_along_path else "NONE DETECTED"
            parts.append(f"{i}. {chain} | EntryReachable={p.reaches_entry} | Guards=[{guards}]")

    parts.append("\n## Surgical Code Slices (Exact AST Symbol Bodies & Sink Windows)")
    budget_chars = max_tokens * 4
    shown: set[tuple[str, int, int]] = set()

    for sid in dossier.involved_symbols:
        sym = kg.symbols[sid]
        key = (sym.file, sym.start_line, sym.end_line)
        if key in shown:
            continue
        shown.add(key)
        end = min(sym.end_line, sym.start_line + 140)
        try:
            code = index.numbered_lines(sym.file, sym.start_line, end)
        except Exception:
            continue
        if len(code) > budget_chars:
            parts.append(f"\n[Omitted due to budget — use symbol_body/read_file: {sym.qualified} ({sym.file}:{sym.start_line}-{sym.end_line})]")
            continue
        budget_chars -= len(code)
        parts.append(f"\n=== {sym.qualified} ({sym.file}:{sym.start_line}-{end}) ===\n{code}")

    for s in dossier.sinks:
        if s.symbol_id is None:
            lo = max(1, s.line - 25)
            hi = s.line + 25
            key = (s.file, lo, hi)
            if key in shown:
                continue
            shown.add(key)
            try:
                code = index.numbered_lines(s.file, lo, hi)
            except Exception:
                continue
            if len(code) <= budget_chars:
                budget_chars -= len(code)
                parts.append(f"\n=== {s.file} (lines {lo}-{hi}) ===\n{code}")

    return "\n".join(parts)
