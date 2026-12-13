"""Async OpenAI-compatible LLM client with SSE streaming, non-streaming fallback,
<think> block stripping, tiered model routing, and exponential backoff."""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional
import httpx

from .config import LlmConfig


class ModelTier(str, Enum):
    PRIMARY = "primary"
    FAST = "fast"


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: str


@dataclass
class ChatResponse:
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0


def is_context_overflow(err: Exception) -> bool:
    low = str(err).lower()
    return any(
        k in low
        for k in (
            "context_length_exceeded",
            "maximum context length",
            "prompt is too long",
            "too many tokens",
            "exceeds the context",
            "context window",
            "token limit",
            "max_tokens is too large",
        )
    )


def strip_think_blocks(text: str) -> str:
    return re.sub(r"<think>.*?</think>", "", text, flags=re.S)


def extract_json_object(text: str) -> Optional[str]:
    cleaned = strip_think_blocks(text or "").strip()
    if cleaned.startswith("{"):
        try:
            json.loads(cleaned)
            return cleaned
        except Exception:
            pass
    # Fenced ```json ... ```
    m = re.search(r"```(?:json|JSON)?\s*(\{.*\})\s*```", cleaned, flags=re.S)
    if m:
        cand = m.group(1).strip()
        try:
            json.loads(cand)
            return cand
        except Exception:
            pass
    # Balanced outermost { ... }
    first = cleaned.find("{")
    if first == -1:
        return None
    depth = 0
    in_str = False
    esc = False
    for i in range(first, len(cleaned)):
        ch = cleaned[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    cand = cleaned[first : i + 1]
                    try:
                        json.loads(cand)
                        return cand
                    except Exception:
                        return None
    return None


def apply_sse_chunk(
    data: str,
    content_parts: list[str],
    tc_acc: dict[int, list[str]],
    usage: list[int],
) -> None:
    try:
        v = json.loads(data)
    except Exception:
        return
    if isinstance(v.get("usage"), dict):
        u = v["usage"]
        if u.get("prompt_tokens") is not None:
            usage[0] = int(u["prompt_tokens"])
        if u.get("completion_tokens") is not None:
            usage[1] = int(u["completion_tokens"])
    choices = v.get("choices")
    if not choices or not isinstance(choices, list):
        return
    delta = (choices[0] or {}).get("delta") or {}
    if isinstance(delta.get("content"), str):
        content_parts.append(delta["content"])
    if isinstance(delta.get("tool_calls"), list):
        for pos, tc in enumerate(delta["tool_calls"]):
            idx = int(tc.get("index", pos))
            slot = tc_acc.setdefault(idx, ["", "", ""])
            if tc.get("id"):
                slot[0] = str(tc["id"])
            fn = tc.get("function") or {}
            if fn.get("name"):
                slot[1] += str(fn["name"])
            if fn.get("arguments"):
                slot[2] += str(fn["arguments"])


class LlmClient:
    def __init__(self, cfg: LlmConfig, session_id: str) -> None:
        self.cfg = cfg
        self.session_id = session_id
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(connect=30.0, read=float(max(60, cfg.timeout_secs)), write=60.0, pool=30.0)
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    def model_for(self, tier: ModelTier) -> str:
        return self.cfg.model if tier == ModelTier.PRIMARY else self.cfg.fast_or_primary()

    async def chat(
        self,
        tier: ModelTier,
        messages: list[dict[str, Any]],
        tools: Optional[list[dict[str, Any]]] = None,
        json_mode: bool = False,
    ) -> ChatResponse:
        url = f"{self.cfg.base_url.rstrip('/')}/chat/completions"
        body: dict[str, Any] = {
            "model": self.model_for(tier),
            "messages": messages,
            "temperature": self.cfg.temperature,
            "max_tokens": self.cfg.max_output_tokens,
            "stream": True,
            "stream_options": {"include_usage": True},
        }
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        elif json_mode:
            body["response_format"] = {"type": "json_object"}

        headers = {"Content-Type": "application/json"}
        if self.cfg.api_key.strip():
            headers["Authorization"] = f"Bearer {self.cfg.api_key.strip()}"
        for k, v in self.cfg.headers.items():
            headers[k] = v.replace("{session_id}", self.session_id)

        last_err: Optional[Exception] = None
        for attempt in range(6):
            retry_after: Optional[float] = None
            try:
                async with self._client.stream("POST", url, headers=headers, json=body) as resp:
                    if resp.status_code == 200:
                        ct = (resp.headers.get("content-type") or "").lower()
                        if "application/json" in ct:
                            raw = (await resp.aread()).decode("utf-8", errors="replace")
                            return _parse_non_stream(raw)
                        return await _read_sse(resp)

                    err_text = (await resp.aread()).decode("utf-8", errors="replace")
                    low = err_text.lower()
                    if resp.status_code == 400:
                        if "stream_options" in body and "stream_options" in low:
                            body.pop("stream_options", None)
                            continue
                        if "response_format" in body and "response_format" in low:
                            body.pop("response_format", None)
                            continue
                    ra = resp.headers.get("retry-after")
                    if ra and ra.strip().isdigit():
                        retry_after = float(min(60, int(ra.strip())))
                    last_err = RuntimeError(f"HTTP {resp.status_code}: {err_text[:400]}")
                    if resp.status_code != 429 and resp.status_code < 500:
                        break
            except Exception as exc:
                last_err = exc
            delay = retry_after if retry_after is not None else min(45.0, float(2 ** (attempt + 1)))
            await asyncio.sleep(delay)

        raise last_err or RuntimeError("LLM request failed")


async def _read_sse(resp: httpx.Response) -> ChatResponse:
    content_parts: list[str] = []
    tc_acc: dict[int, list[str]] = {}
    usage = [0, 0]
    raw_fallback: list[str] = []

    async for line in resp.aiter_lines():
        line = line.strip()
        if not line or line.startswith(":"):
            continue
        if line.startswith("data:"):
            data = line[5:].strip()
            if data == "[DONE]":
                continue
            apply_sse_chunk(data, content_parts, tc_acc, usage)
        else:
            raw_fallback.append(line)

    if not content_parts and not tc_acc and raw_fallback:
        joined = "\n".join(raw_fallback).strip()
        if joined.startswith("{"):
            return _parse_non_stream(joined)

    tool_calls = [
        ToolCall(
            id=slot[0] or f"call_{slot[1]}",
            name=slot[1],
            arguments=slot[2] if slot[2].strip() else "{}",
        )
        for _, slot in sorted(tc_acc.items())
        if slot[1]
    ]
    return ChatResponse(
        content="".join(content_parts),
        tool_calls=tool_calls,
        prompt_tokens=usage[0],
        completion_tokens=usage[1],
    )


def _parse_non_stream(raw: str) -> ChatResponse:
    v = json.loads(raw)
    msg = v["choices"][0]["message"]
    content = msg.get("content") or ""
    tcs = []
    for tc in msg.get("tool_calls") or []:
        fn = tc.get("function") or {}
        args = fn.get("arguments", "{}")
        if not isinstance(args, str):
            args = json.dumps(args)
        if fn.get("name"):
            tcs.append(ToolCall(id=tc.get("id") or f"call_{fn['name']}", name=fn["name"], arguments=args))
    u = v.get("usage") or {}
    return ChatResponse(
        content=content,
        tool_calls=tcs,
        prompt_tokens=int(u.get("prompt_tokens") or 0),
        completion_tokens=int(u.get("completion_tokens") or 0),
    )
