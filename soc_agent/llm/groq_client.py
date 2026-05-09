"""Groq Cloud API via OpenAI-compatible ``/v1/chat/completions``."""

from __future__ import annotations

import asyncio
import json
import random
import re
from typing import Any

import httpx

from soc_agent.config.settings import Settings
from soc_agent.core.exceptions import GroqError


class GroqClient:
    """https://console.groq.com/ — bearer key, JSON mode when requested."""

    def __init__(self, settings: Settings) -> None:
        self._s = settings
        self._key = settings.groq_api_key.get_secret_value() if settings.groq_api_key else ""

    async def generate(
        self,
        *,
        system: str,
        user: str,
        stream: bool | None = None,
        format_json: bool = True,
    ) -> str:
        _ = stream  # non-stream completions only for triage payloads
        if not self._key:
            raise GroqError("GROQ_API_KEY missing")

        base = str(self._s.groq_api_base).rstrip("/")
        url = f"{base}/chat/completions"
        messages: list[dict[str, str]] = [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ]
        body: dict[str, Any] = {
            "model": self._s.groq_model.strip(),
            "messages": messages,
            "temperature": 0.15,
        }
        if format_json:
            body["response_format"] = {"type": "json_object"}

        headers = {
            "Authorization": f"Bearer {self._key}",
            "Content-Type": "application/json",
        }

        async def _once() -> str:
            timeout = httpx.Timeout(self._s.groq_timeout_seconds)
            async with httpx.AsyncClient(timeout=timeout, verify=self._s.http_verify_tls) as c:
                r = await c.post(url, headers=headers, json=body)
                if r.status_code >= 400:
                    detail = ""
                    try:
                        err = r.json()
                        detail = json.dumps(err, default=str)[:900]
                    except Exception:  # noqa: BLE001
                        detail = (r.text or "")[:900]
                    retry_after_s: float | None = None
                    if r.status_code == 429:
                        ra = r.headers.get("Retry-After")
                        if ra:
                            try:
                                retry_after_s = float(ra)
                            except ValueError:
                                pass
                        if retry_after_s is None and detail:
                            m = re.search(r"try again in ([\d.]+)\s*s", detail, re.I)
                            if m:
                                retry_after_s = float(m.group(1)) + 0.75
                    raise GroqError(
                        f"Groq HTTP {r.status_code}",
                        details=detail,
                        retry_after_s=retry_after_s,
                    )
                data = r.json()

            choices = data.get("choices")
            if not isinstance(choices, list) or not choices:
                raise GroqError(
                    "Groq returned no choices",
                    details=json.dumps(data, default=str)[:1200],
                )
            first = choices[0]
            if not isinstance(first, dict):
                raise GroqError("Groq choice malformed", details=str(first)[:500])
            msg = first.get("message") or {}
            content = msg.get("content") if isinstance(msg, dict) else None
            if not isinstance(content, str) or not content.strip():
                raise GroqError(
                    "Groq returned empty content",
                    details=json.dumps(data, default=str)[:1200],
                )
            return content.strip()

        try:
            last_err: GroqError | None = None
            for attempt in range(6):
                try:
                    return await _once()
                except GroqError as e:
                    last_err = e
                    if "429" not in e.message:
                        raise
                    if attempt == 5:
                        raise
                    base_wait = e.retry_after_s
                    if base_wait is None:
                        base_wait = min(55.0, 4.0 * (2**attempt))
                    await asyncio.sleep(min(90.0, base_wait + random.uniform(0.15, 1.25)))
            assert last_err is not None
            raise last_err
        except GroqError:
            raise
        except Exception as e:  # noqa: BLE001
            raise GroqError("Groq request failed", details=str(e)) from e
