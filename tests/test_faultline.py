"""Comprehensive test suite for FAULTLINE (Python neuro-symbolic harness)."""

from __future__ import annotations

from pathlib import Path

from faultline.ast_engine import KnowledgeGraph, scan_secrets_and_iac
from faultline.config import load_config
from faultline.courtroom import gate_and_dedupe
from faultline.index import RepoIndex
from faultline.llm import apply_sse_chunk, extract_json_object
from faultline.models import (
    CandidateFinding,
    CodeLocation,
    CourtVerdict,
    CustomSinkSpec,
    SinkCategory,
    cvss_base_score,
)
from faultline.report import render_sarif
from faultline.slicer import build_dossiers
from faultline.tools import z3_check_constraints


def test_cvss_31_scores() -> None:
    assert cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N") == 6.5
    assert cvss_base_score("invalid") == 0.0


def test_ast_sink_slicing_constant_filter_and_route_matrix(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        """
from flask import Flask, request
import subprocess, sqlite3

app = Flask(__name__)

def run_safe_const():
    return subprocess.run("echo hello")

def run_report_cmd(fmt):
    return subprocess.Popen("report --fmt " + fmt, shell=True)

def query_user(uid):
    conn = sqlite3.connect("app.db")
    return conn.execute("SELECT * FROM users WHERE id = " + uid)

@app.route("/report", methods=["POST"])
def report_handler():
    fmt = request.args.get("fmt")
    return run_report_cmd(fmt)

@app.route("/admin/user")
@login_required
def user_handler():
    uid = request.args.get("id")
    return query_user(uid)
""",
        encoding="utf-8",
    )

    idx = RepoIndex.build(tmp_path)
    kg = KnowledgeGraph.build(idx)

    assert len(kg.symbols) >= 5
    # Argument-aware pre-LLM taint filter should drop constant-only subprocess.run("echo hello")
    assert kg.filtered_constant_sinks >= 1
    assert any(s.category == SinkCategory.COMMAND_EXECUTION and "fmt" in s.tainted_params for s in kg.sinks)
    assert any(s.category == SinkCategory.SQL_INJECTION and "uid" in s.tainted_params for s in kg.sinks)

    # Route × Middleware matrix should distinguish unauthenticated vs @login_required routes
    by_handler = {r.handler: r for r in kg.route_matrix}
    assert by_handler["report_handler"].has_auth_guard is False
    assert by_handler["user_handler"].has_auth_guard is True

    # Backward slicing should connect run_report_cmd -> report_handler
    dossiers = build_dossiers(kg, slice_depth=5)
    cmd_d = next(d for d in dossiers if d.primary_category == SinkCategory.COMMAND_EXECUTION)
    assert any(p.reaches_entry for p in cmd_d.paths)


def test_iris_custom_sinks_doc_exclusion_and_secrets_iac(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("Example: subprocess.Popen(cmd, shell=True)\n", encoding="utf-8")
    (tmp_path / "service.py").write_text(
        """
from flask import Flask, request
app = Flask(__name__)

def custom_run_db(q):
    pass

@app.route("/search")
def search_handler():
    return custom_run_db(request.args.get("q"))
""",
        encoding="utf-8",
    )
    (tmp_path / "docker-compose.yml").write_text("services:\n  app:\n    privileged: true\n", encoding="utf-8")

    idx = RepoIndex.build(tmp_path)
    kg = KnowledgeGraph.build(idx)
    assert all(s.file != "README.md" for s in kg.sinks)

    added = kg.inject_custom_sinks(
        idx,
        [CustomSinkSpec(symbol_or_pattern="custom_run_db", category="sql", reason="raw SQL wrapper")],
    )
    assert added >= 1
    dossiers = build_dossiers(kg, slice_depth=4)
    assert any(
        d.primary_category == SinkCategory.SQL_INJECTION and any(p.reaches_entry for p in d.paths)
        for d in dossiers
    )

    sec = scan_secrets_and_iac(idx)
    assert any(f.source_id == "IAC-PRIV" for f in sec)


def test_z3_path_condition_solver() -> None:
    sat_out = z3_check_constraints(
        int_vars=["qty", "price"],
        bool_vars=[],
        constraints=["qty > 0", "price == 100", "qty * price < 0"],
    )
    assert sat_out.startswith("UNSAT")

    sat_bypass = z3_check_constraints(
        int_vars=["role_level"],
        bool_vars=["is_admin", "bypass_flag"],
        constraints=["not is_admin", "bypass_flag or role_level >= 10", "role_level == 1"],
    )
    assert sat_bypass.startswith("SAT")


def test_sse_accumulation_and_think_stripping() -> None:
    raw = "<think>Analyzing line 42...</think>\n```json\n{\"verdict\": \"proven\", \"n\": 2}\n```"
    j = extract_json_object(raw)
    assert j is not None and '"proven"' in j

    content: list[str] = []
    tcs: dict[int, list[str]] = {}
    usage = [0, 0]
    apply_sse_chunk('{"choices":[{"delta":{"content":"{\\"a\\":"}}]}', content, tcs, usage)
    apply_sse_chunk('{"choices":[{"delta":{"content":"1}"}}],"usage":{"prompt_tokens":12,"completion_tokens":4}}', content, tcs, usage)
    assert "".join(content) == '{"a":1}'
    assert usage == [12, 4]


def test_gate_sarif_and_config_loading(tmp_path: Path) -> None:
    (tmp_path / "vuln.py").write_text("x = 1\ny = eval(user_input)\n", encoding="utf-8")
    idx = RepoIndex.build(tmp_path)

    valid = CandidateFinding(
        title="Code Eval",
        cwe="CWE-94",
        severity="critical",
        file="vuln.py",
        line=1,
        locations=[CodeLocation(file="vuln.py", start_line=1, end_line=1, role="sink", snippet="eval(user_input)")],
    )
    fake = CandidateFinding(title="Hallucinated", cwe="CWE-79", severity="high", file="ghost.py", line=10)

    admitted, dropped = gate_and_dedupe(idx, [valid, fake], "low")
    assert len(admitted) == 1
    assert dropped == 1
    # Snippet relocation should fix line 1 -> line 2
    assert admitted[0].line == 2

    verdict = CourtVerdict(
        finding_id=admitted[0].id,
        verdict="proven",
        severity="critical",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cvss_score=9.8,
        rationale="Direct eval of user_input",
    )
    sarif = render_sarif([(admitted[0], verdict)])
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1
    assert "codeFlows" in sarif["runs"][0]["results"][0]

    # Test [review] section alias and config loading
    cfg_file = tmp_path / "custom.toml"
    cfg_file.write_text(
        '[llm]\nbase_url = "https://example.test/v1"\nmodel = "test-model"\n[review]\nconcurrency = 8\nvariant_cap = 3\n',
        encoding="utf-8",
    )
    cfg, _ = load_config(cfg_file)
    assert cfg.llm.model == "test-model"
    assert cfg.audit.concurrency == 8
    assert cfg.audit.variant_cap == 3


def test_blindspot_config_signals_and_reachable_osv_imports(tmp_path: Path) -> None:
    from faultline.blindspot import extract_config_signals, select_blindspot_files
    from faultline.osv import find_package_imports

    (tmp_path / "requirements.txt").write_text("pyjwt==2.0.0\nunused-pkg==1.0.0\n", encoding="utf-8")
    (tmp_path / "jwt_auth.py").write_text(
        "import pyjwt\nSECRET_KEY = 'hardcoded-dev'\nDEBUG = True\n",
        encoding="utf-8",
    )
    (tmp_path / "button_ui.py").write_text("def render_btn():\n    return 'ok'\n", encoding="utf-8")

    idx = RepoIndex.build(tmp_path)
    # Manifest parsing
    assert ("PyPI", "pyjwt", "2.0.0") in idx.dependencies
    # Reachable import filter keeps pyjwt, skips unused-pkg
    assert len(find_package_imports(idx, "PyPI", "pyjwt")) == 1
    assert len(find_package_imports(idx, "PyPI", "unused-pkg")) == 0

    # Blind-spot selector picks jwt_auth.py and ignores benign button_ui.py
    bs = select_blindspot_files(idx, dossiers=[], max_files=5)
    assert any(p == "jwt_auth.py" for p, _ in bs)
    assert all(p != "button_ui.py" for p, _ in bs)

    # Config signals extractor catches SECRET_KEY and DEBUG = True
    cfg_hits = extract_config_signals(idx)
    assert any("SECRET_KEY" in s for _, _, s in cfg_hits)
    assert any("DEBUG = True" in s for _, _, s in cfg_hits)


def test_dotfile_normalization_and_placeholder_gate(tmp_path: Path) -> None:
    (tmp_path / ".dockerignore").write_text("node_modules\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    idx = RepoIndex.build(tmp_path)
    assert idx.get(".dockerignore") is not None
    assert idx.get("./.dockerignore") is not None
    assert "node_modules" in idx.read_text(".dockerignore")

    placeholder = CandidateFinding(title="placeholder", cwe="CWE-20", severity="low", file="app.py", line=1)
    admitted, dropped = gate_and_dedupe(idx, [placeholder], "low")
    assert len(admitted) == 0
    assert dropped == 1


def test_imperative_route_matrix_and_lifecycle_selectors(tmp_path: Path) -> None:
    from faultline.blindspot import select_handler_files, select_lifecycle_files, select_router_files

    (tmp_path / "router").mkdir()
    (tmp_path / "router" / "router.go").write_text(
        """package router
func Create(g *gin.Engine, auth Auth, h UserAPI) {
    g.POST("/user", h.CreateUser)
    admin := g.Group("/user")
    admin.Use(auth.RequireAdmin())
    admin.DELETE("/:id", h.DeleteUser)
}
""",
        encoding="utf-8",
    )
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "stream.go").write_text(
        """package api
import "sync"
type Hub struct { lock sync.RWMutex; ch chan int }
func (h *Hub) Close() { h.lock.Lock(); close(h.ch); h.lock.Unlock() }
func (h *Hub) Send(v int) { h.lock.RLock(); h.ch <- v; h.lock.RUnlock() }
""",
        encoding="utf-8",
    )
    (tmp_path / "api" / "user.go").write_text(
        """package api
func CreateUser(ctx *gin.Context) {
    var u User
    ctx.ShouldBind(&u)
    db.Save(&u)
    db.DeleteUser(u.ID)
}
""",
        encoding="utf-8",
    )

    idx = RepoIndex.build(tmp_path)
    kg = KnowledgeGraph.build(idx)
    routes = {(tuple(r.methods), r.route): r for r in kg.route_matrix if r.file == "router/router.go"}
    assert (("POST",), "/user") in routes
    assert (("DELETE",), "/user/:id") in routes
    assert routes[(("DELETE",), "/user/:id")].has_auth_guard is True
    assert routes[(("POST",), "/user")].has_auth_guard is False

    rfs = select_router_files(idx, {r.file for r in kg.route_matrix})
    assert "router/router.go" in rfs
    hfs = select_handler_files(idx, set(rfs))
    assert "api/user.go" in hfs
    lfs = [p for p, _ in select_lifecycle_files(idx)]
    assert "api/stream.go" in lfs


def test_data_layer_selector_and_dynamic_sql_boost(tmp_path: Path) -> None:
    from faultline.blindspot import select_data_layer_files

    (tmp_path / "persistence").mkdir()
    (tmp_path / "persistence" / "artist_repo.go").write_text(
        """package persistence
import "fmt"
func FindArtists(role string) string {
    q := sq.Select("*").OrderBy(fmt.Sprintf("stats_%s", role))
    return q
}
""",
        encoding="utf-8",
    )
    (tmp_path / "ui").mkdir()
    (tmp_path / "ui" / "view.go").write_text("package ui\nfunc Render() string { return \"ok\" }\n", encoding="utf-8")

    idx = RepoIndex.build(tmp_path)
    kg = KnowledgeGraph.build(idx)
    dossiers = build_dossiers(kg)
    assert any("persistence/artist_repo.go" in d.involved_files for d in dossiers)

    dl = [p for p, _ in select_data_layer_files(idx)]
    assert "persistence/artist_repo.go" in dl
    assert "ui/view.go" not in dl


def test_js_synthetic_callback_entries_and_backward_slices(tmp_path: Path) -> None:
    (tmp_path / "server.js").write_text(
        """
const express = require("express");
const router = express.Router();

class Runner {
    runHelper(cmd) {
        return child_process.exec(cmd);
    }
    dispatch(input) {
        return this.runHelper(input);
    }
}

router.get("/api/run", async (req, res) => {
    const r = new Runner();
    return r.dispatch(req.query.q);
});

socket.on("execJob", async (job) => {
    const r = new Runner();
    return r.runHelper(job.cmd);
});
""",
        encoding="utf-8",
    )

    idx = RepoIndex.build(tmp_path)
    kg = KnowledgeGraph.build(idx)
    hints = {s.route_hint for s in kg.symbols if s.is_entry_candidate}
    assert "GET /api/run" in hints
    assert "EVENT execJob" in hints

    dossiers = build_dossiers(kg, slice_depth=5)
    cmd_d = next(d for d in dossiers if d.primary_category == SinkCategory.COMMAND_EXECUTION)
    assert any(p.reaches_entry for p in cmd_d.paths)


def test_recon_audit_targets_and_dependency_infra_summaries(tmp_path: Path) -> None:
    from faultline.blindspot import resolve_audit_targets
    from faultline.recon import _summarize_dependencies, _summarize_infra_files

    (tmp_path / "package.json").write_text('{"dependencies": {"liquidjs": "^10.0.0", "express": "^4.0.0"}}', encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM node:20\nUSER root\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("# Docs\n", encoding="utf-8")
    (tmp_path / "srv").mkdir()
    (tmp_path / "srv" / "auth.js").write_text("function checkAuth() {}\n", encoding="utf-8")
    (tmp_path / "srv" / "db.js").write_text("function query() {}\n", encoding="utf-8")

    idx = RepoIndex.build(tmp_path)
    deps = _summarize_dependencies(idx)
    assert "liquidjs" in deps and "express" in deps
    assert "Dockerfile" in _summarize_infra_files(idx)

    resolved = resolve_audit_targets(idx, ["srv", "README.md", "nonexistent.js", "Dockerfile"])
    assert "srv/auth.js" in resolved
    assert "srv/db.js" in resolved
    assert "Dockerfile" in resolved
    assert "README.md" not in resolved
    assert "nonexistent.js" not in resolved


def test_clustered_courtroom_resume_and_circuit_breaker(tmp_path: Path) -> None:
    import asyncio
    from faultline.config import Config
    from faultline.courtroom import adjudicate_all
    from faultline.db import Db
    from faultline.models import DefenderBrief, ProsecutorBrief, ThreatModel
    from faultline.tools import ToolEnv

    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "h.py").write_text("def a(): pass\ndef b(): pass\ndef c(): pass\ndef d(): pass\n", encoding="utf-8")
    idx = RepoIndex.build(tmp_path)
    kg = KnowledgeGraph.build(idx)
    db = Db(tmp_path / "test.db")
    run_id = db.start_run(str(tmp_path), "test-model")
    cfg = Config()
    cfg.audit.concurrency = 1

    f1 = CandidateFinding(id="FL-1", engine="invariant", title="IDOR a", cwe="CWE-639", severity="high", file="api/h.py", line=1)
    f2 = CandidateFinding(id="FL-2", engine="invariant", title="IDOR b", cwe="CWE-639", severity="high", file="api/h.py", line=2)
    for f in (f1, f2):
        db.put_finding(run_id, f, "pass")

    # Pre-seed FL-2 as unverified so --resume must re-adjudicate it
    db.set_verdict(run_id, f2.id, CourtVerdict(finding_id=f2.id, verdict="unverified", severity="high", rationale="prior 403"))

    stages_called: list[tuple[str, str]] = []

    class _FakeRt:
        def __init__(self, fail: bool = False) -> None:
            self.cfg = cfg
            self.db = db
            self.run_id = run_id
            self.env = ToolEnv(tmp_path, idx, kg, db, run_id)
            self.fail = fail

        def over_budget(self) -> bool:
            return False

        async def run_json_task(self, req, schema):
            stages_called.append((req.stage, req.key))
            if self.fail:
                raise RuntimeError("HTTP 403")
            if schema is ProsecutorBrief:
                return ProsecutorBrief(exploitable=True, entry_point="GET /a", concrete_payload="id=2")
            if schema is DefenderBrief:
                return DefenderBrief(refuted=False)
            return CourtVerdict(verdict="proven", severity="high", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", rationale="confirmed")

    tm = ThreatModel(system_summary="test", tenancy_model="multi_tenant")
    pairs = asyncio.run(adjudicate_all(_FakeRt(), tm, [f1, f2]))
    assert len(pairs) == 2
    assert all(v.verdict == "proven" for _, v in pairs)
    # Exemplar FL-1 got full 3-turn debate; sibling FL-2 got 1-turn fast Judge only
    assert ("courtroom_prosecutor", "court:prosecutor:FL-1") in stages_called
    assert ("courtroom_defender", "court:defender:FL-1") in stages_called
    assert ("courtroom_prosecutor", "court:prosecutor:FL-2") not in stages_called
    assert ("courtroom_judge", "court:judge:FL-2") in stages_called

    # Test circuit breaker + partial run resumability
    run2 = db.start_run(str(tmp_path), "test-model")
    cands = [
        CandidateFinding(id=f"FL-B{i}", engine="sink_first", title=f"Bug {i}", cwe=f"CWE-{100+i}", severity="high", file="api/h.py", line=1)
        for i in range(6)
    ]
    for c in cands:
        db.put_finding(run2, c, "pass")
    stages_called.clear()
    rt_fail = _FakeRt(fail=True)
    rt_fail.run_id = run2
    pairs2 = asyncio.run(adjudicate_all(rt_fail, tm, cands, breaker_threshold=3))
    assert all(v.verdict == "unverified" for _, v in pairs2)
    # Only 3 candidates should have hit the failing endpoint; remaining 3 skipped by breaker
    judge_calls = [k for s, k in stages_called if s == "courtroom_judge"]
    assert len(judge_calls) == 3

    db.finish_run(run2, "partial", 0, 0)
    assert db.last_unfinished_run() == run2
    db.close()


def test_rare_imports_map_surfaces_single_file_packages(tmp_path: Path) -> None:
    from faultline.recon import _summarize_rare_imports

    (tmp_path / "package.json").write_text(
        '{"dependencies": {"promisify-child-process": "^4.0.0", "liquidjs": "^10.0.0", "common-log": "^1.0.0"}}',
        encoding="utf-8",
    )
    (tmp_path / "providers").mkdir()
    (tmp_path / "providers" / "cli_notif.js").write_text(
        'const cp = require("promisify-child-process");\nconst log = require("common-log");\n',
        encoding="utf-8",
    )
    (tmp_path / "providers" / "tpl.js").write_text(
        'const { Liquid } = require("liquidjs");\nconst log = require("common-log");\n',
        encoding="utf-8",
    )
    for i in range(5):
        (tmp_path / f"f{i}.js").write_text('const log = require("common-log");\n', encoding="utf-8")

    idx = RepoIndex.build(tmp_path)
    rare = _summarize_rare_imports(idx, max_files_per_pkg=4)
    assert "promisify-child-process -> providers/cli_notif.js" in rare
    assert "liquidjs -> providers/tpl.js" in rare
    assert "common-log" not in rare


def test_refute_cite_deterministic_gate_and_downgrade(tmp_path: Path) -> None:
    import asyncio
    from faultline.config import Config
    from faultline.courtroom import _run_judge, verify_refute_cite
    from faultline.db import Db
    from faultline.models import ThreatModel
    from faultline.tools import ToolEnv

    (tmp_path / "auth.py").write_text("# comment only\ndef check(u):\n    return u.is_admin\n", encoding="utf-8")
    idx = RepoIndex.build(tmp_path)
    kg = KnowledgeGraph.build(idx)
    db = Db(tmp_path / "cite.db")
    run_id = db.start_run(str(tmp_path), "test-model")

    assert verify_refute_cite(idx, "auth.py:3")[0] is True
    assert verify_refute_cite(idx, "auth.py:1")[0] is False  # pure comment
    assert verify_refute_cite(idx, "ghost.py:10")[0] is False
    assert verify_refute_cite(idx, "")[0] is False

    calls: list[str] = []

    class _HallucinatingJudgeRt:
        def __init__(self) -> None:
            self.cfg = Config()
            self.db = db
            self.run_id = run_id
            self.env = ToolEnv(tmp_path, idx, kg, db, run_id)

        def over_budget(self) -> bool:
            return False

        async def run_json_task(self, req, schema):
            calls.append(req.key)
            return CourtVerdict(verdict="refuted", severity="high", refute_cite="ghost.py:99", rationale="blocked")

    f = CandidateFinding(id="FL-C1", engine="invariant", title="Auth bypass", cwe="CWE-862", severity="high", file="auth.py", line=2)
    tm = ThreatModel(system_summary="test")
    v = asyncio.run(_run_judge(_HallucinatingJudgeRt(), tm, f, "", None, None))
    # Should have retried once and then downgraded to conditional
    assert "court:judge_cite_retry:FL-C1" in calls
    assert v.verdict == "conditional"
    assert "Deterministic citation gate" in v.rationale
    db.close()


def test_import_aware_call_edges_and_def_use_taint(tmp_path: Path) -> None:
    (tmp_path / "providers").mkdir()
    # Create 8 classes all defining `send()` so len(cands) == 8 > 6
    (tmp_path / "providers" / "p0.js").write_text(
        """
class Provider0 {
    send(msg, extra) {
        const args = ["-b", msg];
        args.push(extra);
        return child_process.spawn("tool", args);
    }
}
module.exports = Provider0;
""",
        encoding="utf-8",
    )
    for i in range(1, 8):
        (tmp_path / "providers" / f"p{i}.js").write_text(
            f"class Provider{i} {{ send(msg) {{ return msg; }} }}\nmodule.exports = Provider{i};\n",
            encoding="utf-8",
        )
    (tmp_path / "router.js").write_text(
        """
const express = require("express");
const Provider0 = require("./providers/p0");
const router = express.Router();

router.post("/notify", async (req, res) => {
    const p = new Provider0();
    return p.send(req.body.msg, req.body.extra);
});
""",
        encoding="utf-8",
    )

    idx = RepoIndex.build(tmp_path)
    kg = KnowledgeGraph.build(idx)

    # 1. Intra-procedural def-use taint should propagate `msg`/`extra` -> `args` at the spawn sink
    cmd_sinks = [s for s in kg.sinks if s.category == SinkCategory.COMMAND_EXECUTION]
    assert len(cmd_sinks) == 1
    assert "args" in cmd_sinks[0].tainted_params

    # 2. Import-aware call edge should resolve router.js -> providers/p0.js despite 8 `send` methods
    assert "providers/p0.js" in kg.file_imports["router.js"]
    dossiers = build_dossiers(kg, slice_depth=4)
    cmd_d = next(d for d in dossiers if d.primary_category == SinkCategory.COMMAND_EXECUTION)
    assert any(p.reaches_entry for p in cmd_d.paths)


def test_lockfile_and_browser_frontend_sink_filtering(tmp_path: Path) -> None:
    (tmp_path / "frontend").mkdir()
    (tmp_path / "frontend" / "pnpm-lock.yaml").write_text("eval(x)\nexec(y)\ninnerHTML = z\n", encoding="utf-8")
    (tmp_path / "frontend" / "package.json").write_text('{"scripts": {"dev": "eval(x)"}}\n', encoding="utf-8")
    (tmp_path / "frontend" / "api.ts").write_text(
        'export async function load(u: string) { const r = await fetch(u); el.innerHTML = u; return r; }\n',
        encoding="utf-8",
    )
    (tmp_path / "server").mkdir()
    (tmp_path / "server" / "fetch.js").write_text(
        'async function proxy(u) { return fetch(u); }\n',
        encoding="utf-8",
    )

    idx = RepoIndex.build(tmp_path)
    kg = KnowledgeGraph.build(idx)
    # Zero sinks from lockfiles or manifests
    assert all(s.file not in ("frontend/pnpm-lock.yaml", "frontend/package.json") for s in kg.sinks)
    # Browser frontend should keep XSS_DOM_SINK but NOT report fetch() as server-side SSRF
    fe_cats = {s.category for s in kg.sinks if s.file == "frontend/api.ts"}
    assert SinkCategory.XSS_DOM_SINK in fe_cats
    assert SinkCategory.SSRF_OUTBOUND not in fe_cats
    # Backend server file MUST still report fetch() as SSRF_OUTBOUND
    assert any(s.file == "server/fetch.js" and s.category == SinkCategory.SSRF_OUTBOUND for s in kg.sinks)


def test_resource_dos_selector_picks_backend_streams_not_frontend(tmp_path: Path) -> None:
    from faultline.blindspot import select_resource_dos_files

    (tmp_path / "http").mkdir()
    (tmp_path / "http" / "subtitle.go").write_text(
        "package http\nimport \"io\"\nfunc sub(r io.Reader) { io.ReadAll(r) }\n",
        encoding="utf-8",
    )
    (tmp_path / "http" / "commands.go").write_text(
        "package http\nfunc ws(c *Conn) { websocket.Upgrade(); c.ReadMessage() }\n",
        encoding="utf-8",
    )
    (tmp_path / "frontend").mkdir()
    (tmp_path / "frontend" / "upload.vue").write_text(
        "<script>const ws = new WebSocket(url); Buffer.concat([]);</script>\n",
        encoding="utf-8",
    )

    idx = RepoIndex.build(tmp_path)
    picked = [p for p, _ in select_resource_dos_files(idx)]
    assert "http/subtitle.go" in picked
    assert "http/commands.go" in picked
    assert "frontend/upload.vue" not in picked


def test_php_mvc_entries_pdo_exec_and_per_file_category_cap(tmp_path: Path) -> None:
    from faultline.blindspot import select_handler_files

    (tmp_path / "app" / "Controller").mkdir(parents=True)
    (tmp_path / "app" / "Controller" / "UserInviteController.php").write_text(
        """<?php
class UserInviteController {
    public function signup() {
        $vals = $this->request->getValues();
        shell_exec($vals["cmd"]);
        file_get_contents($vals["path"]);
        eval($vals["expr"]);
    }
}
""",
        encoding="utf-8",
    )
    (tmp_path / "app" / "Schema").mkdir(parents=True)
    # 25 $pdo->exec() calls should NOT match CODE_EVAL, and 25 raw SQL queries should cap at 2 dossiers
    sql_lines = "\n".join(f'    $pdo->exec("SELECT * FROM t" . $v{i});' for i in range(25))
    (tmp_path / "app" / "Schema" / "Mssql.php").write_text(f"<?php\nfunction migrate($pdo) {{\n{sql_lines}\n}}\n", encoding="utf-8")

    idx = RepoIndex.build(tmp_path)
    kg = KnowledgeGraph.build(idx)
    # 1. $pdo->exec() must NOT be misclassified as CODE_EVAL
    assert not any(s.file == "app/Schema/Mssql.php" and s.category == SinkCategory.CODE_EVAL for s in kg.sinks)
    # 2. MVC Controller public method becomes an entry candidate
    assert any(s.is_entry_candidate and s.route_hint == "mvc:UserInviteController.signup" for s in kg.symbols)
    # 3. select_handler_files picks PHP MVC controller
    assert "app/Controller/UserInviteController.php" in select_handler_files(idx, set())
    # 4. Per-(file, category) cap keeps all 3 distinct categories on UserInviteController, caps Mssql.php SQL at 2
    dossiers = build_dossiers(kg, max_dossiers=50)
    ctrl_cats = {d.primary_category for d in dossiers if d.sinks and d.sinks[0].file == "app/Controller/UserInviteController.php"}
    assert len(ctrl_cats) == 3
    mssql_sql = [d for d in dossiers if d.sinks and d.sinks[0].file == "app/Schema/Mssql.php"]
    assert len(mssql_sql) <= 2


def test_open_redirect_sink_and_dynamic_orm_data_layer(tmp_path: Path) -> None:
    from faultline.blindspot import select_data_layer_files

    (tmp_path / "app" / "Controller").mkdir(parents=True)
    (tmp_path / "app" / "Controller" / "BaseController.php").write_text(
        """<?php
class BaseController {
    protected function redirectAfterLogin() {
        $redirect = session_get('redirectAfterLogin');
        $this->response->redirect($redirect);
        $this->response->redirect($this->helper->url->to('DashboardController', 'show'));
        $this->response->redirect('/home');
    }
}
""",
        encoding="utf-8",
    )
    (tmp_path / "app" / "Model").mkdir(parents=True)
    (tmp_path / "app" / "Model" / "UserModel.php").write_text(
        """<?php
class UserModel {
    public function getOrCreate($col, $val) {
        $id = $this->db->table('users')->eq($col, $val)->findOneColumn('id');
        if (!$id) {
            return $this->db->table('users')->persist(array($col => $val));
        }
        return $id;
    }
}
""",
        encoding="utf-8",
    )

    idx = RepoIndex.build(tmp_path)
    kg = KnowledgeGraph.build(idx)
    redir_sinks = [s for s in kg.sinks if s.category == SinkCategory.OPEN_REDIRECT]
    # Only the dynamic `$redirect` call survives; helper->url->to and '/home' are filtered
    assert len(redir_sinks) == 1
    assert redir_sinks[0].line == 5
    assert "redirect" in redir_sinks[0].tainted_params

    # PHP query-builder model with dynamic column identifier is picked by select_data_layer_files
    dl_files = [p for p, _ in select_data_layer_files(idx)]
    assert "app/Model/UserModel.php" in dl_files


def test_monolithic_file_chunking_and_rust_route_data_layer(tmp_path: Path) -> None:
    from faultline.blindspot import build_file_chunks, _pack_chunks, select_data_layer_files, select_handler_files

    (tmp_path / "src" / "api" / "core").mkdir(parents=True)
    # 1,500-line monolithic handler file + compact route file
    big_handler = "\n".join(f"// line {i}" for i in range(1, 1501)) + "\nasync fn h(j: Json<Foo>) {}\n"
    (tmp_path / "src" / "api" / "core" / "ciphers.rs").write_text(big_handler, encoding="utf-8")
    (tmp_path / "src" / "api" / "core" / "events.rs").write_text("async fn ev(d: Query<Range>) {}\n", encoding="utf-8")
    (tmp_path / "src" / "db" / "models").mkdir(parents=True)
    (tmp_path / "src" / "db" / "models" / "cipher.rs").write_text(
        "use diesel::prelude::*;\npub fn q() { ciphers::table.inner_join(users::table).filter(id.eq(1)); }\n",
        encoding="utf-8",
    )

    idx = RepoIndex.build(tmp_path)
    chunks = build_file_chunks(idx, ["src/api/core/ciphers.rs", "src/api/core/events.rs"], chunk_lines=550, overlap=30)
    # 1,501-line file splits into 3 overlapping chunks covering the entire file; 1-line events.rs stays 1 chunk
    c_chunks = [c for c in chunks if c[0] == "src/api/core/ciphers.rs"]
    assert len(c_chunks) == 3
    assert c_chunks[0][1] == 1 and c_chunks[-1][2] >= 1500
    assert len(_pack_chunks(chunks, max_lines_per_batch=1150)) >= 2

    handlers = select_handler_files(idx, set(), max_files=12, route_files={"src/api/core/events.rs"})
    assert "src/api/core/events.rs" in handlers
    assert "src/api/core/ciphers.rs" in handlers

    dl = [p for p, _ in select_data_layer_files(idx)]
    assert "src/db/models/cipher.rs" in dl


def test_v7_generalized_iris_entries_import_discovery_and_one_hop_callees(tmp_path: Path) -> None:
    from faultline.blindspot import collect_one_hop_callees, select_files_importing_packages

    (tmp_path / "src" / "ws").mkdir(parents=True)
    (tmp_path / "src" / "ws" / "gateway.ts").write_text(
        """import { CustomWsServer } from "acme-ws-kit";
import { TreeService } from "./tree.service";

export class Gateway {
    constructor(private treeService: TreeService) {}

    @CustomRpcEvent("tree")
    async onTree(client: any, payload: any) {
        return this.treeService.applyTreeMutation(client, payload);
    }
}
""",
        encoding="utf-8",
    )
    (tmp_path / "src" / "ws" / "tree.service.ts").write_text(
        """import { AcmeQuery } from "acme-orm-driver";

export class TreeService {
    async applyTreeMutation(client: any, payload: any) {
        const db = new AcmeQuery();
        const row = await db.find(payload.id);
        return row;
    }
}
""",
        encoding="utf-8",
    )

    idx = RepoIndex.build(tmp_path)
    kg = KnowledgeGraph.build(idx)

    # 1. Generalized IRIS injects a completely novel decorator (`@CustomRpcEvent`) without hardcoded regexes
    added = kg.inject_custom_entries(idx, ["@CustomRpcEvent"])
    assert added >= 1
    assert any(s.name == "onTree" and s.is_entry_candidate for s in kg.symbols)
    assert any(r.file == "src/ws/gateway.ts" and r.handler.endswith("onTree") for r in kg.route_matrix)

    # 2. Import-driven layer discovery finds transport & persistence files for brand-new package names
    assert select_files_importing_packages(idx, ["acme-ws-kit"]) == ["src/ws/gateway.ts"]
    assert select_files_importing_packages(idx, ["acme-orm-driver"]) == ["src/ws/tree.service.ts"]

    # 3. 1-hop callee auto-inlining pulls TreeService.applyTreeMutation into Gateway's handler batch
    inlined = collect_one_hop_callees(kg, idx, [("src/ws/gateway.ts", 1, 15)], max_total_lines=200)
    assert "applyTreeMutation" in inlined
    assert "src/ws/tree.service.ts" in inlined


def test_v71_high_fanin_auth_helper_contracts_and_client_boundaries(tmp_path: Path) -> None:
    from faultline.models import HelperContract, ThreatModel
    from faultline.recon import (
        base_system_prompt,
        select_client_boundary_files,
        select_high_fanin_auth_helpers,
    )

    (tmp_path / "server" / "auth").mkdir(parents=True)
    (tmp_path / "server" / "features").mkdir(parents=True)
    (tmp_path / "client" / "components").mkdir(parents=True)
    (tmp_path / "client" / "__tests__").mkdir(parents=True)

    (tmp_path / "server" / "auth" / "perm.ts").write_text(
        """export class PermRepo {
    async filterAccessibleItems(ids: string[], userId: string) {
        const restricted = await this.loadRestricted(ids);
        if (restricted.length === 0) {
            return ids;
        }
        return ids.filter((id) => !restricted.includes(id));
    }
}
""",
        encoding="utf-8",
    )
    for mod in ("fav", "search", "export"):
        (tmp_path / "server" / "features" / f"{mod}.service.ts").write_text(
            f"""import {{ PermRepo }} from "../auth/perm";
export class {mod.title()}Service {{
    constructor(private perms: PermRepo) {{}}
    async list(ids: string[], userId: string) {{
        return this.perms.filterAccessibleItems(ids, userId);
    }}
}}
""",
            encoding="utf-8",
        )

    (tmp_path / "client" / "components" / "embed.tsx").write_text(
        """export function Embed({ url }: { url: string }) {
    return <iframe src={url} sandbox="allow-scripts allow-same-origin allow-downloads" />;
}
""",
        encoding="utf-8",
    )
    (tmp_path / "client" / "__tests__" / "embed.test.tsx").write_text(
        'export const t = () => <iframe src="x" />;\n',
        encoding="utf-8",
    )

    idx = RepoIndex.build(tmp_path)
    kg = KnowledgeGraph.build(idx)

    # 1. Graph centrality finds shared cross-file auth/filter helper
    helpers = select_high_fanin_auth_helpers(kg, idx, max_helpers=5)
    helper_names = [kg.symbols[sid].name for sid, _ in helpers]
    assert "filterAccessibleItems" in helper_names

    # 2. Neutral contract card renders cleanly into base_system_prompt
    tm = ThreatModel(
        system_summary="Test app",
        helper_contracts=[
            HelperContract(
                symbol="PermRepo.filterAccessibleItems",
                file="server/auth/perm.ts",
                line=2,
                guarantees="Filters explicitly restricted items.",
                non_guarantees="Does NOT verify parent workspace/space membership.",
            )
        ],
    )
    sys_p = base_system_prompt(tm)
    assert "Shared Auth/Access Helper Contracts" in sys_p
    assert "Does NOT verify parent workspace/space membership." in sys_p

    # 3. Deterministic W3C DOM boundary discovery finds embed.tsx and skips __tests__
    client_hits = dict(select_client_boundary_files(idx, max_files=10))
    assert "client/components/embed.tsx" in client_hits
    assert "<iframe" in client_hits["client/components/embed.tsx"]
    assert "client/__tests__/embed.test.tsx" not in client_hits












