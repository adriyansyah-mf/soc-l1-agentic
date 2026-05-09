"""Shared LLM client contract (Ollama, Gemini, …)."""

from __future__ import annotations

from typing import Protocol


class LLMChatClient(Protocol):
    """Minimal async completion API used by triage/narrator/investigate."""

    async def generate(
        self,
        *,
        system: str,
        user: str,
        stream: bool | None = None,
        format_json: bool = True,
    ) -> str: ...
