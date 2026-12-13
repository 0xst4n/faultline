"""Reachable-Only Dependency CVE Scanner using OSV.dev batch API + AST/Import Reachability."""

from __future__ import annotations

import re
import httpx

from .ast_engine import is_doc_file
from .index import RepoIndex
from .models import CandidateFinding, CodeLocation, stable_finding_id

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"


def find_package_imports(index: RepoIndex, ecosystem: str, pkg: str) -> list[tuple[str, int, str]]:
    """Return (file, line, snippet) sites where `pkg` is actually imported in source code."""
    norm_py = pkg.replace("-", "_")
    short_go = pkg.rsplit("/", 1)[-1]
    norm_rs = pkg.replace("-", "_")

    if ecosystem == "PyPI":
        rx = re.compile(rf"^\s*(?:import\s+{re.escape(norm_py)}\b|from\s+{re.escape(norm_py)}(?:\.|\s+import\b))")
    elif ecosystem == "npm":
        rx = re.compile(rf"""(?:from\s+["']{re.escape(pkg)}(?:/|["'])|require\s*\(\s*["']{re.escape(pkg)}(?:/|["']))""")
    elif ecosystem == "Go":
        rx = re.compile(rf"""["']{re.escape(pkg)}(?:/|["'])|\b{re.escape(short_go)}\.""")
    elif ecosystem == "crates.io":
        rx = re.compile(rf"^\s*(?:use\s+{re.escape(norm_rs)}(?:::|;)|extern\s+crate\s+{re.escape(norm_rs)}\b)")
    else:
        rx = re.compile(re.escape(pkg))

    hits: list[tuple[str, int, str]] = []
    for fe in index.files:
        if fe.lang == "other" or is_doc_file(fe.path):
            continue
        for idx, line in enumerate(index.read_text(fe.path).splitlines(), 1):
            if rx.search(line):
                hits.append((fe.path, idx, line.strip()[:160]))
                if len(hits) >= 10:
                    return hits
    return hits


def _manifest_for(index: RepoIndex, ecosystem: str) -> str:
    targets = {
        "npm": "package.json",
        "PyPI": "requirements.txt",
        "Go": "go.mod",
        "crates.io": "cargo.toml",
    }
    want = targets.get(ecosystem, "")
    for fe in index.files:
        if fe.path.rsplit("/", 1)[-1].lower() == want:
            return fe.path
    return index.files[0].path if index.files else ""


async def scan_reachable_cves(index: RepoIndex, offline: bool = False) -> list[CandidateFinding]:
    """Query OSV.dev for declared dependencies and keep ONLY packages actually imported in code."""
    if offline or not index.dependencies:
        return []

    # Only query packages with a concrete version string
    queryable = [
        (eco, pkg, ver)
        for eco, pkg, ver in index.dependencies
        if ver and re.match(r"^[0-9]+\.[0-9]+", ver)
    ][:100]
    if not queryable:
        return []

    payload = {
        "queries": [
            {"package": {"name": pkg, "ecosystem": eco}, "version": ver}
            for eco, pkg, ver in queryable
        ]
    }
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(OSV_BATCH_URL, json=payload)
            if resp.status_code != 200:
                return []
            data = resp.json()
    except Exception:
        return []

    results = data.get("results") or []
    findings: list[CandidateFinding] = []
    for (eco, pkg, ver), res in zip(queryable, results):
        vulns = res.get("vulns") or []
        if not vulns:
            continue
        imports = find_package_imports(index, eco, pkg)
        if not imports:
            # Skip unreachable / unused dependencies (major noise reduction vs raw OSV-Scanner)
            continue

        vuln_ids = [v.get("id", "") for v in vulns[:5] if v.get("id")]
        first_file, first_line, first_snip = imports[0]
        manifest = _manifest_for(index, eco)
        title = f"Reachable Vulnerable Dependency: {pkg} {ver} ({', '.join(vuln_ids[:2])})"
        fid = stable_finding_id(first_file, first_line, "CWE-1395", title)
        locs = [
            CodeLocation(file=f, start_line=l, end_line=l, role="source", snippet=s)
            for f, l, s in imports[:4]
        ]
        if manifest:
            locs.append(CodeLocation(file=manifest, start_line=1, end_line=1, role="sink", snippet=f"{pkg} {ver}"))

        findings.append(
            CandidateFinding(
                id=fid,
                engine="osv_reachable",
                source_id=vuln_ids[0] if vuln_ids else pkg,
                title=title,
                cwe="CWE-1395",
                severity="high",
                confidence="high",
                file=first_file,
                line=first_line,
                summary=f"Dependency `{pkg}` ({eco} {ver}) has known OSV advisories ({', '.join(vuln_ids)}) and is directly imported in {len(imports)} source location(s).",
                attack_path=[f"Imported at {first_file}:{first_line}", f"Advisory IDs: {', '.join(vuln_ids)}"],
                exploit_hypothesis=f"Verify whether the vulnerable API in `{pkg}` ({', '.join(vuln_ids)}) is invoked with untrusted input at {first_file}:{first_line}.",
                locations=locs,
            )
        )
    return findings
