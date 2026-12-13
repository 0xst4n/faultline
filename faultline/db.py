"""SQLite persistence for resumable runs, artifacts, findings, courtroom verdicts, chains, and Blackboard."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, TypeVar
from pydantic import BaseModel

from .models import AttackChain, BlackboardFact, CandidateFinding, CourtVerdict

T = TypeVar("T", bound=BaseModel)


class Db:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                target TEXT NOT NULL,
                model TEXT NOT NULL,
                status TEXT NOT NULL,
                prompt_tokens INTEGER NOT NULL DEFAULT 0,
                completion_tokens INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS artifacts (
                run_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                json TEXT NOT NULL,
                PRIMARY KEY (run_id, name)
            );
            CREATE TABLE IF NOT EXISTS tasks (
                run_id INTEGER NOT NULL,
                task_key TEXT NOT NULL,
                stage TEXT NOT NULL,
                output_json TEXT NOT NULL,
                prompt_tokens INTEGER NOT NULL DEFAULT 0,
                completion_tokens INTEGER NOT NULL DEFAULT 0,
                tool_calls INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (run_id, task_key)
            );
            CREATE TABLE IF NOT EXISTS findings (
                run_id INTEGER NOT NULL,
                finding_id TEXT NOT NULL,
                gate TEXT NOT NULL,
                data_json TEXT NOT NULL,
                verdict_json TEXT,
                PRIMARY KEY (run_id, finding_id)
            );
            CREATE TABLE IF NOT EXISTS chains (
                run_id INTEGER NOT NULL,
                chain_id TEXT NOT NULL,
                data_json TEXT NOT NULL,
                PRIMARY KEY (run_id, chain_id)
            );
            CREATE TABLE IF NOT EXISTS blackboard (
                run_id INTEGER NOT NULL,
                fact_key TEXT NOT NULL,
                data_json TEXT NOT NULL,
                PRIMARY KEY (run_id, fact_key)
            );
            CREATE TABLE IF NOT EXISTS file_hashes (
                run_id INTEGER NOT NULL,
                path TEXT NOT NULL,
                hash TEXT NOT NULL,
                PRIMARY KEY (run_id, path)
            );
            """
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def start_run(self, target: str, model: str) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO runs (started_at, target, model, status) VALUES (?, ?, ?, 'running')",
                (now, target, model),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def finish_run(self, run_id: int, status: str, prompt_tokens: int, completion_tokens: int) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                "UPDATE runs SET finished_at=?, status=?, prompt_tokens=?, completion_tokens=? WHERE id=?",
                (now, status, prompt_tokens, completion_tokens, run_id),
            )
            self._conn.commit()

    def last_unfinished_run(self) -> Optional[int]:
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM runs WHERE status IN ('running', 'partial') ORDER BY id DESC LIMIT 1"
            ).fetchone()
            return int(row[0]) if row else None

    def last_done_run(self) -> Optional[int]:
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM runs WHERE status='done' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            return int(row[0]) if row else None

    def last_done_run_before(self, run_id: int) -> Optional[int]:
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM runs WHERE status='done' AND id < ? ORDER BY id DESC LIMIT 1",
                (run_id,),
            ).fetchone()
            return int(row[0]) if row else None

    def put_artifact(self, run_id: int, name: str, model_obj: BaseModel) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO artifacts (run_id, name, json) VALUES (?, ?, ?)",
                (run_id, name, model_obj.model_dump_json()),
            )
            self._conn.commit()

    def get_artifact(self, run_id: int, name: str, cls: type[T]) -> Optional[T]:
        with self._lock:
            row = self._conn.execute(
                "SELECT json FROM artifacts WHERE run_id=? AND name=?",
                (run_id, name),
            ).fetchone()
            if not row:
                return None
            return cls.model_validate_json(row[0])

    def get_task_output(self, run_id: int, task_key: str) -> Optional[str]:
        with self._lock:
            row = self._conn.execute(
                "SELECT output_json FROM tasks WHERE run_id=? AND task_key=?",
                (run_id, task_key),
            ).fetchone()
            return row[0] if row else None

    def put_task_output(
        self,
        run_id: int,
        task_key: str,
        stage: str,
        output_json: str,
        prompt_tokens: int,
        completion_tokens: int,
        tool_calls: int,
    ) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO tasks (run_id, task_key, stage, output_json, prompt_tokens, completion_tokens, tool_calls) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (run_id, task_key, stage, output_json, prompt_tokens, completion_tokens, tool_calls),
            )
            self._conn.commit()

    def put_finding(self, run_id: int, finding: CandidateFinding, gate: str = "pass") -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO findings (run_id, finding_id, gate, data_json) VALUES (?, ?, ?, ?)",
                (run_id, finding.id, gate, finding.model_dump_json()),
            )
            self._conn.commit()

    def set_gate(self, run_id: int, finding_id: str, gate: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE findings SET gate=? WHERE run_id=? AND finding_id=?",
                (gate, run_id, finding_id),
            )
            self._conn.commit()

    def set_verdict(self, run_id: int, finding_id: str, verdict: CourtVerdict) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE findings SET verdict_json=? WHERE run_id=? AND finding_id=?",
                (verdict.model_dump_json(), run_id, finding_id),
            )
            self._conn.commit()

    def list_findings(self, run_id: int) -> list[tuple[CandidateFinding, str, Optional[CourtVerdict]]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT data_json, gate, verdict_json FROM findings WHERE run_id=? ORDER BY finding_id",
                (run_id,),
            ).fetchall()
        out = []
        for data_j, gate, verdict_j in rows:
            try:
                f = CandidateFinding.model_validate_json(data_j)
                v = CourtVerdict.model_validate_json(verdict_j) if verdict_j else None
                out.append((f, gate, v))
            except Exception:
                continue
        return out

    def put_chain(self, run_id: int, chain: AttackChain) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO chains (run_id, chain_id, data_json) VALUES (?, ?, ?)",
                (run_id, chain.id, chain.model_dump_json()),
            )
            self._conn.commit()

    def list_chains(self, run_id: int) -> list[AttackChain]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT data_json FROM chains WHERE run_id=? ORDER BY chain_id",
                (run_id,),
            ).fetchall()
        return [AttackChain.model_validate_json(r[0]) for r in rows]

    def put_blackboard_fact(self, run_id: int, fact: BlackboardFact) -> None:
        key = f"{fact.kind}:{fact.key}"
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO blackboard (run_id, fact_key, data_json) VALUES (?, ?, ?)",
                (run_id, key, fact.model_dump_json()),
            )
            self._conn.commit()

    def list_blackboard(self, run_id: int) -> list[BlackboardFact]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT data_json FROM blackboard WHERE run_id=? ORDER BY fact_key",
                (run_id,),
            ).fetchall()
        return [BlackboardFact.model_validate_json(r[0]) for r in rows]

    def put_file_hashes(self, run_id: int, hashes: dict[str, str]) -> None:
        with self._lock:
            self._conn.executemany(
                "INSERT OR REPLACE INTO file_hashes (run_id, path, hash) VALUES (?, ?, ?)",
                [(run_id, p, h) for p, h in hashes.items()],
            )
            self._conn.commit()

    def get_file_hashes(self, run_id: int) -> dict[str, str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT path, hash FROM file_hashes WHERE run_id=?",
                (run_id,),
            ).fetchall()
        return {p: h for p, h in rows}
