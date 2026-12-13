"""Fast gitignore-aware repository indexer, dependency/manifest reader, and numbered line provider."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
import pathspec

from .models import short_hash

EXT_TO_LANG: dict[str, str] = {
    "py": "python",
    "pyw": "python",
    "js": "javascript",
    "mjs": "javascript",
    "cjs": "javascript",
    "jsx": "javascript",
    "ts": "typescript",
    "mts": "typescript",
    "cts": "typescript",
    "tsx": "tsx",
    "go": "go",
    "rs": "rust",
    "java": "java",
    "rb": "ruby",
    "php": "php",
    "phtml": "php",
    "cs": "csharp",
    "c": "c",
    "h": "c",
    "cc": "cpp",
    "cpp": "cpp",
    "cxx": "cpp",
    "hpp": "cpp",
    "kt": "kotlin",
    "swift": "swift",
    "scala": "scala",
}

SKIP_DIRS = {
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    "coverage",
    ".idea",
    ".vscode",
    "pkg",
}

SKIP_EXTS = {
    "png", "jpg", "jpeg", "gif", "webp", "ico", "svg", "bmp", "pdf", "zip",
    "tar", "gz", "tgz", "7z", "rar", "exe", "dll", "so", "dylib", "wasm",
    "bin", "o", "a", "lib", "class", "jar", "pyc", "pyo", "woff", "woff2",
    "ttf", "otf", "eot", "mp3", "mp4", "wav", "avi", "mov", "sqlite", "db",
    "lock", "map",
}


def is_test_path(rel: str) -> bool:
    low = rel.lower()
    return (
        "/test/" in low
        or "/tests/" in low
        or "/__tests__/" in low
        or "/spec/" in low
        or "/fixtures/" in low
        or low.startswith(("test/", "tests/"))
        or low.endswith(("_test.go", "_test.rs", "_test.py", ".test.js", ".test.ts", ".test.tsx", ".spec.js", ".spec.ts"))
        or "/test_" in low
    )


@dataclass
class FileEntry:
    path: str
    lang: str
    lines: int
    hash: str


@dataclass
class RepoIndex:
    root: Path
    files: list[FileEntry] = field(default_factory=list)
    by_path: dict[str, FileEntry] = field(default_factory=dict)
    lang_counts: dict[str, int] = field(default_factory=dict)
    dependencies: list[tuple[str, str, str]] = field(default_factory=list)  # (ecosystem, package, version)
    _text_cache: dict[str, str] = field(default_factory=dict, repr=False)

    @classmethod
    def build(cls, root: Path, include_tests: bool = False) -> "RepoIndex":
        root = root.resolve()
        gi_spec = _load_gitignore(root)
        idx = cls(root=root)

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in SKIP_DIRS and not d.startswith(".git")
            )
            for fname in sorted(filenames):
                full = Path(dirpath) / fname
                try:
                    rel = full.relative_to(root).as_posix()
                except ValueError:
                    continue
                if gi_spec and gi_spec.match_file(rel):
                    continue
                if not include_tests and is_test_path(rel):
                    continue
                low = rel.lower()
                ext = full.suffix.lstrip(".").lower()
                if ext in SKIP_EXTS or low.endswith((".min.js", ".min.css")):
                    continue
                try:
                    size = full.stat().st_size
                    if size == 0 or size > 1_500_000:
                        continue
                    raw = full.read_bytes()
                except OSError:
                    continue
                if b"\x00" in raw[:4096]:
                    continue

                text = raw.decode("utf-8", errors="replace")
                lang = EXT_TO_LANG.get(ext, "other")
                line_count = max(1, text.count("\n") + (0 if text.endswith("\n") else 1))
                fe = FileEntry(path=rel, lang=lang, lines=line_count, hash=short_hash(raw))
                idx.files.append(fe)
                idx.by_path[rel] = fe
                idx.lang_counts[lang] = idx.lang_counts.get(lang, 0) + 1
                idx._text_cache[rel] = text

        idx.dependencies = _parse_dependencies(idx)
        return idx

    @staticmethod
    def _norm_rel(rel: str) -> str:
        norm = rel.replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        return norm.lstrip("/")

    def get(self, rel: str) -> Optional[FileEntry]:
        return self.by_path.get(self._norm_rel(rel))

    def read_text(self, rel: str) -> str:
        norm = self._norm_rel(rel)
        if norm in self._text_cache:
            return self._text_cache[norm]
        text = (self.root / norm).read_text(encoding="utf-8", errors="replace")
        self._text_cache[norm] = text
        return text

    def hashes(self) -> dict[str, str]:
        return {f.path: f.hash for f in self.files}

    def numbered_lines(self, rel: str, start: int = 1, end: int = 0) -> str:
        lines = self.read_text(rel).splitlines()
        total = len(lines)
        if total == 0:
            return ""
        s = max(1, min(start, total))
        e = total if (end <= 0 or end < s) else min(end, total)
        out = []
        for i in range(s - 1, e):
            out.append(f"{i + 1:>5}| {lines[i][:300]}")
        return "\n".join(out) + "\n"

    def summary(self) -> str:
        total_lines = sum(f.lines for f in self.files)
        langs = ", ".join(f"{k}={v}" for k, v in sorted(self.lang_counts.items()))
        key_files = [
            f.path
            for f in self.files
            if "/" not in f.path
            or f.path.lower().endswith((
                "readme.md", "pyproject.toml", "requirements.txt", "package.json",
                "cargo.toml", "go.mod", "pom.xml", "dockerfile",
                "docker-compose.yml", "docker-compose.yaml",
            ))
        ][:40]
        parts = [
            f"Repository: {self.root.name} ({len(self.files)} files, {total_lines} lines)",
            f"Languages: {langs}",
        ]
        if self.dependencies:
            sample = ", ".join(f"{eco}:{pkg} ({ver})" for eco, pkg, ver in self.dependencies[:25])
            parts.append(f"Declared Dependencies ({len(self.dependencies)}): {sample}")
        if key_files:
            parts.append("Key/Root files:\n" + "\n".join(f"- {p}" for p in key_files))
        return "\n".join(parts) + "\n"


def _load_gitignore(root: Path) -> Optional[pathspec.PathSpec]:
    gi = root / ".gitignore"
    if not gi.exists():
        return None
    try:
        lines = gi.read_text(encoding="utf-8", errors="replace").splitlines()
        return pathspec.PathSpec.from_lines("gitwildmatch", lines)
    except Exception:
        return None


def _parse_dependencies(idx: RepoIndex) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(eco: str, pkg: str, ver: str) -> None:
        key = (eco, pkg.lower())
        if key not in seen and pkg:
            seen.add(key)
            deps.append((eco, pkg, ver))

    for fe in idx.files:
        base = fe.path.rsplit("/", 1)[-1].lower()
        text = idx.read_text(fe.path)
        if base == "package.json":
            try:
                data = json.loads(text)
                for k, v in (data.get("dependencies") or {}).items():
                    _add("npm", k, str(v).lstrip("^~>=< "))
            except Exception:
                pass
        elif base == "requirements.txt":
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith(("#", "-")):
                    continue
                m = re.match(r"^([A-Za-z0-9_.-]+)\s*(?:==|>=|~=)\s*([0-9][A-Za-z0-9_.-]*)", line)
                if m:
                    _add("PyPI", m.group(1), m.group(2))
        elif base == "go.mod":
            for m in re.finditer(r"^\s*([a-zA-Z0-9._/-]+)\s+(v[0-9][^\s]*)", text, re.M):
                _add("Go", m.group(1), m.group(2).lstrip("v"))
        elif base == "cargo.toml":
            in_deps = False
            for line in text.splitlines():
                s = line.strip()
                if s.startswith("["):
                    in_deps = s == "[dependencies]"
                    continue
                if not in_deps or not s or s.startswith("#"):
                    continue
                m = re.match(r'^([A-Za-z0-9_-]+)\s*=\s*"([^"]+)"', s)
                if m:
                    _add("crates.io", m.group(1), m.group(2).lstrip("^~>=< "))
                else:
                    m2 = re.match(r'^([A-Za-z0-9_-]+)\s*=\s*\{[^}]*version\s*=\s*"([^"]+)"', s)
                    if m2:
                        _add("crates.io", m2.group(1), m2.group(2).lstrip("^~>=< "))
    return deps
