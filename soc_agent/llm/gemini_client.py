"""Google Gemini (Generative Language API) REST client."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

import httpx

from soc_agent.core.exceptions import GeminiError
from soc_agent.core.retry import async_retry
from soc_agent.config.settings import Settings


def _candidate_text(payload: dict[str, Any]) -> str | None:
    cand = payload.get("candidates")
    if not isinstance(cand, list) or not cand:
        return None
    first = cand[0]
    if not isinstance(first, dict):
        return None
    content = first.get("content") or {}
    parts = content.get("parts") or []
    chunks: list[str] = []
    for p in parts:
        if isinstance(p, dict) and isinstance(p.get("text"), str):
            chunks.append(p["text"])
    return "".join(chunks).strip() or None


class GeminiClient:
    """Call `generateContent` on AI Studio / Gemini API developer endpoint."""

    def __init__(self, settings: Settings) -> None:
        self._s = settings
        key = settings.gemini_api_key.get_secret_value() if settings.gemini_api_key else ""
        self._key = key
        self._model = settings.gemini_model.strip()

    async def generate(
        self,
        *,
        system: str,
        user: str,
        stream: bool | None = None,
        format_json: bool = True,
    ) -> str:
        if not self._key:
            raise GeminiError("GEMINI_API_KEY missing")
        _ = stream  # Gemini: non-streaming generateContent only

        api_base = str(self._s.gemini_api_base).rstrip("/")
        encoded_model = quote(self._model, safe="")
        url = f"{api_base}/models/{encoded_model}:generateContent"

        cfg: dict[str, Any] = {"temperature": 0.15}
        if format_json:
            cfg["responseMimeType"] = "application/json"

        body: dict[str, Any] = {
            "system_instruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": cfg,
        }

        async def _once() -> str:
            params = {"key": self._key}
            timeout = httpx.Timeout(self._s.gemini_timeout_seconds)
            async with httpx.AsyncClient(timeout=timeout, verify=self._s.http_verify_tls) as c:
                r = await c.post(url, params=params, json=body)
                if r.status_code >= 400:
                    detail = ""
                    try:
                        err = r.json()
                        detail = json.dumps(err)[:900]
                    except Exception:  # noqa: BLE001
                        detail = (r.text or "")[:900]
                    raise GeminiError(
                        f"Gemini HTTP {r.status_code}",
                        details=detail,
                    )
                data = r.json()
            text = _candidate_text(data)
            if text is None:
                raise GeminiError(
                    "Gemini returned no usable text",
                    details=json.dumps(data, default=str)[:1200],
                )
            return text

        try:
            return await async_retry(_once, attempts=3)
        except GeminiError:
            raise
        except Exception as e:  # noqa: BLE001
            raise GeminiError("Gemini request failed", details=str(e)) from e
