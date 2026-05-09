"""Async Ollama client with streaming, timeouts, retries, strict JSON helpers."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

import httpx

from soc_agent.core.exceptions import OllamaError
from soc_agent.core.retry import async_retry
from soc_agent.config.settings import Settings


class OllamaClient:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._base = str(settings.ollama_url).rstrip("/")

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self._base,
            timeout=httpx.Timeout(self._settings.ollama_timeout_seconds),
            verify=self._settings.http_verify_tls,
        )

    async def generate(
        self,
        *,
        system: str,
        user: str,
        stream: bool | None = None,
        format_json: bool = True,
    ) -> str:
        use_stream = self._settings.ollama_stream_chunks if stream is None else stream
        body: dict[str, Any] = {
            "model": self._settings.ollama_model,
            "system": system,
            "prompt": user,
            "stream": use_stream,
        }
        if format_json:
            body["format"] = "json"

        async def _once() -> str:
            async with self._client() as client:
                if not use_stream:
                    r = await client.post("/api/generate", json=body)
                    r.raise_for_status()
                    payload = r.json()
                    return str(payload.get("response", ""))

                # Streaming: concatenate message chunks
                acc: list[str] = []
                async with client.stream("POST", "/api/generate", json=body) as resp:
                    resp.raise_for_status()
                    async for line in resp.aiter_lines():
                        if not line.strip():
                            continue
                        try:
                            chunk = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        acc.append(str(chunk.get("response", "")))
                return "".join(acc)

        try:
            return await async_retry(_once, attempts=3)
        except httpx.HTTPError as e:
            raise OllamaError("Ollama HTTP error", details=str(e)) from e
        except Exception as e:  # noqa: BLE001
            raise OllamaError("Ollama request failed", details=str(e)) from e

    async def stream_generate(
        self,
        *,
        system: str,
        user: str,
        format_json: bool = True,
    ) -> AsyncIterator[str]:
        body: dict[str, Any] = {
            "model": self._settings.ollama_model,
            "system": system,
            "prompt": user,
            "stream": True,
        }
        if format_json:
            body["format"] = "json"
        async with self._client() as client:
            try:
                async with client.stream("POST", "/api/generate", json=body) as resp:
                    resp.raise_for_status()
                    async for line in resp.aiter_lines():
                        if not line.strip():
                            continue
                        try:
                            chunk = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        piece = str(chunk.get("response", ""))
                        if piece:
                            yield piece
            except httpx.HTTPError as e:
                raise OllamaError("Ollama stream HTTP error", details=str(e)) from e
