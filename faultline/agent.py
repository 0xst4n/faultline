"""Resumable async agent runtime with prompt-prefix cache alignment, automatic tool compaction, and JSON repair."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, TypeVar
from pydantic import BaseModel

from .config import Config
from .db import Db
from .llm import LlmClient, ModelTier, extract_json_object, is_context_overflow
from .tools import ToolEnv, execute_tool, tool_definitions

T = TypeVar("T", bound=BaseModel)


@dataclass
class TaskRequest:
    key: str
    stage: str
    tier: ModelTier
    system: str
    user: str
    max_turns: int = 10
    enable_tools: bool = True


class Runtime:
    def __init__(self, cfg: Config, llm: LlmClient, env: ToolEnv, db: Db, run_id: int) -> None:
        self.cfg = cfg
        self.llm = llm
        self.env = env
        self.db = db
        self.run_id = run_id
        self.prompt_tokens = 0
        self.completion_tokens = 0

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    def over_budget(self) -> bool:
        cap = self.cfg.audit.max_tokens
        return cap > 0 and self.total_tokens >= cap

    def render_blackboard(self) -> str:
        facts = self.db.list_blackboard(self.run_id)
        if not facts:
            return ""
        lines = ["\n## Shared Evidence Blackboard (Verified Repo Facts)"]
        for f in facts[:40]:
            lines.append(f"- [{f.kind}] {f.key}: {f.detail} ({f.citation})")
        return "\n".join(lines) + "\n"

    async def run_json_task(self, req: TaskRequest, schema_cls: type[T]) -> T:
        cached = self.db.get_task_output(self.run_id, req.key)
        if cached:
            try:
                return schema_cls.model_validate_json(cached)
            except Exception:
                pass
        if self.over_budget():
            raise RuntimeError("token budget exceeded")

        # Prompt-prefix cache alignment: keep `system` byte-identical across tasks;
        # attach dynamic Shared Blackboard snapshot to the user message instead.
        bb = self.render_blackboard()
        user_content = f"{bb}\n{req.user}" if bb else req.user
        tdefs = tool_definitions() if req.enable_tools else []

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": req.system},
            {"role": "user", "content": user_content},
        ]

        task_pt = 0
        task_ct = 0
        tool_calls_count = 0
        final_text = ""

        turns = max(1, req.max_turns)
        for turn in range(turns):
            is_last = turn + 1 == turns
            active_tools = tdefs if (req.enable_tools and not is_last) else None
            if is_last and req.enable_tools and turn > 0:
                messages.append({
                    "role": "user",
                    "content": "Final turn: stop calling tools and return ONLY the required JSON object.",
                })

            est_tokens = sum(len(json.dumps(m)) // 3 for m in messages)
            if est_tokens > max(16_000, self.cfg.llm.context_window // 2):
                _compact_old_tool_messages(messages)

            try:
                resp = await self.llm.chat(req.tier, messages, active_tools, json_mode=active_tools is None)
            except Exception as exc:
                if is_context_overflow(exc):
                    _compact_old_tool_messages(messages)
                    resp = await self.llm.chat(req.tier, messages, active_tools, json_mode=active_tools is None)
                else:
                    raise

            task_pt += resp.prompt_tokens
            task_ct += resp.completion_tokens
            self.prompt_tokens += resp.prompt_tokens
            self.completion_tokens += resp.completion_tokens

            if not resp.tool_calls:
                final_text = resp.content
                break

            messages.append({
                "role": "assistant",
                "content": resp.content,
                "tool_calls": [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {"name": tc.name, "arguments": tc.arguments},
                    }
                    for tc in resp.tool_calls
                ],
            })
            for tc in resp.tool_calls:
                tool_calls_count += 1
                out = execute_tool(self.env, tc.name, tc.arguments)
                messages.append({"role": "tool", "tool_call_id": tc.id, "content": out})

        raw_json = extract_json_object(final_text)
        parsed: T | None = None
        if raw_json:
            try:
                parsed = schema_cls.model_validate_json(raw_json)
            except Exception:
                parsed = None

        if parsed is None:
            messages.append({"role": "assistant", "content": final_text})
            messages.append({
                "role": "user",
                "content": "Your reply was not valid JSON matching the requested schema. Return ONLY a single valid JSON object with no markdown fences or extra text.",
            })
            repair = await self.llm.chat(ModelTier.FAST, messages, None, json_mode=True)
            task_pt += repair.prompt_tokens
            task_ct += repair.completion_tokens
            self.prompt_tokens += repair.prompt_tokens
            self.completion_tokens += repair.completion_tokens
            raw_json = extract_json_object(repair.content)
            if not raw_json:
                raise RuntimeError(f"task {req.key} failed to return valid JSON after repair")
            parsed = schema_cls.model_validate_json(raw_json)

        self.db.put_task_output(
            self.run_id,
            req.key,
            req.stage,
            parsed.model_dump_json(),
            task_pt,
            task_ct,
            tool_calls_count,
        )
        return parsed


def _compact_old_tool_messages(messages: list[dict[str, Any]], keep_tail: int = 4) -> None:
    limit = max(0, len(messages) - keep_tail)
    for msg in messages[:limit]:
        if msg.get("role") == "tool":
            c = str(msg.get("content") or "")
            if len(c) > 300:
                msg["content"] = c[:200] + "\n... [compacted earlier tool output]"
