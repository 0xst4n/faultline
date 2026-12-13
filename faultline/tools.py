"""AST-aware read-only repository tools, Shared Blackboard tool, and safe Z3 SMT path-condition checker."""

from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import z3

from .ast_engine import KnowledgeGraph
from .db import Db
from .index import RepoIndex
from .models import BlackboardFact
from .slicer import backward_paths, forward_slice_text


@dataclass
class ToolEnv:
    root: Path
    index: RepoIndex
    kg: KnowledgeGraph
    db: Db
    run_id: int


def tool_definitions() -> list[dict[str, Any]]:
    def _t(name: str, desc: str, props: dict[str, Any], req: list[str]) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": name,
                "description": desc,
                "parameters": {"type": "object", "properties": props, "required": req},
            },
        }

    return [
        _t(
            "symbol_body",
            "Read the exact AST body (with line numbers) of a function, method, or class by name. Prefer this over reading huge files.",
            {"name": {"type": "string", "description": "Function or Class.method name"}},
            ["name"],
        ),
        _t(
            "backward_slice",
            "Trace callers backward from a function toward entry points, showing security guards along each path.",
            {"name": {"type": "string"}, "depth": {"type": "integer"}},
            ["name"],
        ),
        _t(
            "forward_slice",
            "Trace callees forward from a function/handler to see what sinks or helpers it reaches.",
            {"name": {"type": "string"}, "depth": {"type": "integer"}},
            ["name"],
        ),
        _t(
            "query_sinks",
            "List detected dangerous sinks, optionally filtered by category or path substring.",
            {"filter": {"type": "string"}},
            [],
        ),
        _t(
            "route_matrix",
            "Inspect the extracted Route × Middleware matrix (handlers, HTTP methods, decorators, auth/CSRF guards).",
            {"filter": {"type": "string", "description": "Optional route/file substring or 'no_auth'"}},
            [],
        ),
        _t(
            "references",
            "Find all AST call-site references to a symbol across the repository.",
            {"name": {"type": "string"}},
            ["name"],
        ),
        _t(
            "read_file",
            "Read numbered lines from a repository file (max 300 lines per call).",
            {"path": {"type": "string"}, "from": {"type": "integer"}, "to": {"type": "integer"}},
            ["path"],
        ),
        _t(
            "grep",
            "Regex search across indexed repository files (up to 60 file:line matches).",
            {"pattern": {"type": "string"}, "path_contains": {"type": "string"}},
            ["pattern"],
        ),
        _t(
            "list_dir",
            "List files and directories under a repo-relative directory ('' for root).",
            {"path": {"type": "string"}},
            ["path"],
        ),
        _t(
            "blackboard_record",
            "Record a verified repo fact (sanitizer, auth_middleware, trust_boundary, primitive, framework_fact) to the Shared Blackboard.",
            {
                "kind": {"type": "string"},
                "key": {"type": "string"},
                "detail": {"type": "string"},
                "citation": {"type": "string"},
            },
            ["kind", "key", "detail", "citation"],
        ),
        _t(
            "z3_check",
            "Mathematically check satisfiability of integer/boolean path constraints using Z3 SMT solver (e.g. integer overflow, bounds bypass, role/flag logic). Provide integer variable names and simple Python comparison expressions.",
            {
                "int_vars": {"type": "array", "items": {"type": "string"}},
                "bool_vars": {"type": "array", "items": {"type": "string"}},
                "constraints": {"type": "array", "items": {"type": "string"}},
            },
            ["constraints"],
        ),
    ]


def safe_path(root: Path, rel: str) -> Path:
    clean = (rel or "").strip().lstrip("./").replace("\\", "/")
    if ".." in clean or clean.startswith("/") or ":" in clean:
        raise ValueError(f"path '{rel}' is outside repository")
    if ".git" in clean.split("/"):
        raise ValueError(".git is not accessible")
    full = (root / clean).resolve()
    root_r = root.resolve()
    if root_r != full and root_r not in full.parents:
        raise ValueError(f"path '{rel}' escapes repository root")
    if not full.exists():
        raise ValueError(f"'{rel}' does not exist")
    return full


def z3_check_constraints(
    int_vars: list[str],
    bool_vars: list[str],
    constraints: list[str],
) -> str:
    """Safely parse and solve simple arithmetic/boolean constraints with Z3 (no arbitrary eval)."""
    env: dict[str, Any] = {}
    for v in int_vars[:20]:
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", v):
            env[v] = z3.Int(v)
    for v in bool_vars[:20]:
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", v):
            env[v] = z3.Bool(v)

    def _eval_node(node: ast.AST) -> Any:
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, bool)):
            return node.value
        if isinstance(node, ast.Name):
            if node.id not in env:
                raise ValueError(f"undeclared variable '{node.id}'")
            return env[node.id]
        if isinstance(node, ast.UnaryOp):
            val = _eval_node(node.operand)
            if isinstance(node.op, ast.USub):
                return -val
            if isinstance(node.op, ast.Not):
                return z3.Not(val)
            raise ValueError("unsupported unary op")
        if isinstance(node, ast.BinOp):
            l, r = _eval_node(node.left), _eval_node(node.right)
            if isinstance(node.op, ast.Add):
                return l + r
            if isinstance(node.op, ast.Sub):
                return l - r
            if isinstance(node.op, ast.Mult):
                return l * r
            if isinstance(node.op, ast.Mod):
                return l % r
            raise ValueError("unsupported binary op")
        if isinstance(node, ast.BoolOp):
            vals = [_eval_node(v) for v in node.values]
            if isinstance(node.op, ast.And):
                return z3.And(*vals)
            if isinstance(node.op, ast.Or):
                return z3.Or(*vals)
            raise ValueError("unsupported bool op")
        if isinstance(node, ast.Compare):
            left = _eval_node(node.left)
            clauses = []
            for op, comp in zip(node.ops, node.comparators):
                right = _eval_node(comp)
                if isinstance(op, ast.Eq):
                    clauses.append(left == right)
                elif isinstance(op, ast.NotEq):
                    clauses.append(left != right)
                elif isinstance(op, ast.Lt):
                    clauses.append(left < right)
                elif isinstance(op, ast.LtE):
                    clauses.append(left <= right)
                elif isinstance(op, ast.Gt):
                    clauses.append(left > right)
                elif isinstance(op, ast.GtE):
                    clauses.append(left >= right)
                else:
                    raise ValueError("unsupported comparison")
                left = right
            return z3.And(*clauses) if len(clauses) > 1 else clauses[0]
        raise ValueError(f"unsupported expression node: {type(node).__name__}")

    solver = z3.Solver()
    solver.set("timeout", 2000)
    try:
        for expr in constraints[:30]:
            tree = ast.parse(expr, mode="eval")
            solver.add(_eval_node(tree.body))
    except Exception as e:
        return f"Z3 parse error: {e}"

    res = solver.check()
    if res == z3.sat:
        model = solver.model()
        assign = {d.name(): str(model[d]) for d in model.decls()}
        return f"SAT (path condition IS satisfiable). Witness model: {json.dumps(assign)}"
    if res == z3.unsat:
        return "UNSAT (path condition is mathematically IMPOSSIBLE / unreachable)."
    return "UNKNOWN (Z3 could not decide within timeout)."


def execute_tool(env: ToolEnv, name: str, args_json: str) -> str:
    try:
        args = json.loads(args_json) if args_json else {}
        if not isinstance(args, dict):
            args = {}
    except Exception:
        args = {}

    if name == "symbol_body":
        sym_name = str(args.get("name", ""))
        ids = env.kg.symbols_by_name.get(sym_name, [])
        if not ids:
            return f"Symbol '{sym_name}' not found in AST index. Try `grep`."
        out = []
        for sid in ids[:4]:
            s = env.kg.symbols[sid]
            end = min(s.end_line, s.start_line + 180)
            out.append(f"=== {env.kg.label(sid)} ===\n{env.index.numbered_lines(s.file, s.start_line, end)}")
        return _clip("\n".join(out))

    if name == "backward_slice":
        sym_name = str(args.get("name", ""))
        depth = min(8, max(1, int(args.get("depth") or 5)))
        ids = env.kg.symbols_by_name.get(sym_name, [])
        if not ids:
            return f"Symbol '{sym_name}' not found."
        out = []
        for sid in ids[:3]:
            out.append(f"Backward slice for {env.kg.label(sid)}:")
            paths = backward_paths(env.kg, sid, depth, 8)
            if not paths:
                out.append("  (no callers found)")
            for i, p in enumerate(paths, 1):
                chain = " -> ".join(env.kg.label(x) for x in p.symbol_ids)
                guards = ", ".join(p.guards_along_path) or "NONE"
                out.append(f"  {i}. {chain} [entry={p.reaches_entry}, guards={guards}]")
        return _clip("\n".join(out))

    if name == "forward_slice":
        sym_name = str(args.get("name", ""))
        depth = min(6, max(1, int(args.get("depth") or 4)))
        ids = env.kg.symbols_by_name.get(sym_name, [])
        if not ids:
            return f"Symbol '{sym_name}' not found."
        return _clip("".join(forward_slice_text(env.kg, sid, depth) for sid in ids[:3]))

    if name == "query_sinks":
        flt = str(args.get("filter", "")).lower()
        out = []
        for s in env.kg.sinks:
            hay = f"{s.category.label} {s.file} {s.symbol_name} {s.callee}".lower()
            if not flt or flt in hay:
                out.append(f"- [{s.id}] {s.file}:{s.line} ({s.category.label}) in `{s.symbol_name}` -> `{s.snippet}`")
                if len(out) >= 50:
                    out.append("... (showing first 50)")
                    break
        return _clip("\n".join(out) if out else "No sinks matched filter.")

    if name == "route_matrix":
        flt = str(args.get("filter", "")).lower()
        out = []
        for r in env.kg.route_matrix:
            if flt == "no_auth" and r.has_auth_guard:
                continue
            if flt and flt != "no_auth" and flt not in f"{r.file} {r.handler} {r.route}".lower():
                continue
            out.append(
                f"- {','.join(r.methods)} {r.route} -> {r.handler} ({r.file}:{r.line}) "
                f"[auth={r.has_auth_guard}, csrf={r.has_csrf_guard}, dec={r.middleware_or_decorators}]"
            )
            if len(out) >= 80:
                out.append("... (showing first 80 routes)")
                break
        return _clip("\n".join(out) if out else "No routes matched.")

    if name == "references":
        sym_name = str(args.get("name", ""))
        refs = env.kg.references.get(sym_name, [])
        if not refs:
            return f"No references recorded for '{sym_name}'."
        lines = [f"References to '{sym_name}' ({len(refs)} hits):"] + [f"- {f}:{l}" for f, l in refs[:60]]
        return _clip("\n".join(lines))

    if name == "read_file":
        path = str(args.get("path", ""))
        start = max(1, int(args.get("from") or 1))
        end = int(args.get("to") or (start + 299))
        end = min(start + 299, max(start, end))
        try:
            safe_path(env.root, path)
            norm = path.strip().lstrip("./").replace("\\", "/")
            return _clip(f"{norm} (lines {start}-{end}):\n{env.index.numbered_lines(norm, start, end)}")
        except Exception as e:
            return f"cannot read {path}: {e}"

    if name == "grep":
        pat = str(args.get("pattern", ""))
        pf = str(args.get("path_contains", "")).lower()
        try:
            rx = re.compile(pat)
        except re.error as e:
            return f"invalid regex '{pat}': {e}"
        hits = []
        for fe in env.index.files:
            if pf and pf not in fe.path.lower():
                continue
            for idx, line in enumerate(env.index.read_text(fe.path).splitlines(), 1):
                if rx.search(line):
                    hits.append(f"{fe.path}:{idx}: {line.strip()[:180]}")
                    if len(hits) >= 60:
                        hits.append("... (capped at 60 matches)")
                        return _clip("\n".join(hits))
        return _clip("\n".join(hits) if hits else "No matches found.")

    if name == "list_dir":
        path = str(args.get("path", ""))
        try:
            target = env.root if not path.strip() else safe_path(env.root, path)
            entries = sorted(
                (p.name + ("/" if p.is_dir() else ""))
                for p in target.iterdir()
                if p.name != ".git"
            )
            return _clip("\n".join(entries))
        except Exception as e:
            return f"cannot list '{path}': {e}"

    if name == "blackboard_record":
        fact = BlackboardFact(
            kind=str(args.get("kind", "")),
            key=str(args.get("key", "")),
            detail=str(args.get("detail", "")),
            citation=str(args.get("citation", "")),
        )
        if not fact.key or not fact.detail:
            return "blackboard_record requires non-empty key and detail."
        env.db.put_blackboard_fact(env.run_id, fact)
        return f"Recorded blackboard fact [{fact.kind}:{fact.key}]."

    if name == "z3_check":
        return z3_check_constraints(
            list(args.get("int_vars") or []),
            list(args.get("bool_vars") or []),
            list(args.get("constraints") or []),
        )

    return f"Unknown tool '{name}'."


def _clip(s: str, max_chars: int = 12_000) -> str:
    return s if len(s) <= max_chars else s[:max_chars] + "\n... [truncated]"
