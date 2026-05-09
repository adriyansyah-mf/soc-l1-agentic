"""SIRPNexus (SIRP) API client — targets API gateway routes from upstream docs."""

from __future__ import annotations

import json
from typing import Any

import httpx

from soc_agent.config.settings import SIRPNexusCaseMode, SIRPNexusJWTDelivery, Settings
from soc_agent.core.exceptions import SIRPNexusError


def _normalized_gateway_prefix(settings: Settings) -> str:
    return "/".join(
        seg
        for seg in settings.sirpnexus_alerts_api_prefix.replace("\\", "/").strip("/").split("/")
        if seg.strip()
    )


def _gateway_path(settings: Settings, *segments: str) -> str:
    """``/``, ``/sirp-api/cases/cases``, etc. Slash-safe fragment join."""
    pref = _normalized_gateway_prefix(settings)
    chunks = ([pref] if pref else []) + [s.strip("/") for s in segments if s.strip("/")]
    return "/" + "/".join(chunks)


def _jwt_auth_headers(settings: Settings, raw_token: str) -> dict[str, str]:
    h: dict[str, str] = {}
    delivery = settings.sirpnexus_jwt_delivery
    if delivery in (SIRPNexusJWTDelivery.bearer, SIRPNexusJWTDelivery.both):
        h["Authorization"] = f"Bearer {raw_token}"
    if delivery in (SIRPNexusJWTDelivery.cookie, SIRPNexusJWTDelivery.both):
        h["Cookie"] = f"sirp_token={raw_token}"
    return h


def _cases_create_body(
    *,
    title: str,
    description: str,
    severity: str,
    tags: list[str] | None,
    alert_id: str,
    extra: dict[str, Any] | None,
) -> dict[str, Any]:
    chunks: list[str] = [(description or "").strip(), f"Source alert id: {alert_id}"]
    if extra:
        chunks.append(
            "Compact triage fields (confidence / FP / MITRE):\n"
            + json.dumps(extra, indent=2, default=str)[:8000],
        )
    desc = "\n\n".join(c for c in chunks if c)[:49000]
    return {
        "title": title,
        "description": desc,
        "severity": severity,
        "owner": "",
        "tags": list(tags or []),
    }


class SIRPNexusClient:
    """
    Minimal REST client for https://github.com/adriyansyah-mf/SIRPNexus .

    Authenticated calls use ``Authorization: Bearer`` and/or browser-style
    ``Cookie: sirp_token=…`` depending on ``SIRPNEXUS_JWT_DELIVERY``.
    Paths are relative to the gateway base URL (``SIRPNEXUS_URL``).

    Paths under ``SIRPNEXUS_ALERTS_PREFIX`` (default empty: bare ``/cases/…`` ;
    typical UI gateway: ``sirp-api`` → ``/sirp-api/cases/cases``).
    """

    def __init__(self, settings: Settings) -> None:
        self._s = settings
        self._base = str(settings.sirpnexus_base_url).rstrip("/")
        token = settings.sirpnexus_jwt.get_secret_value().strip() if settings.sirpnexus_jwt else ""
        headers: dict[str, str] = dict(_jwt_auth_headers(settings, token)) if token else {}
        if settings.sirpnexus_internal_token:
            headers["x-internal-token"] = settings.sirpnexus_internal_token.get_secret_value()
        self._headers = headers

    @property
    def settings(self) -> Settings:
        return self._s

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self._base,
            headers=self._headers,
            verify=self._s.http_verify_tls,
            timeout=httpx.Timeout(60.0),
        )

    @staticmethod
    def _maybe_json_payload(r: httpx.Response, *, alert_id_for_echo: str) -> dict[str, Any]:
        if not r.content:
            return {"ok": True, "alert_id": alert_id_for_echo, "detail": r.reason_phrase}
        ct = r.headers.get("content-type", "").split(";")[0].strip().lower()
        if "application/json" in ct or ct.endswith("+json"):
            try:
                return r.json()
            except Exception:  # noqa: BLE001
                return {"alert_id": alert_id_for_echo, "raw_text": r.text[:3000]}
        try:
            return r.json()
        except Exception:  # noqa: BLE001
            return {"ok": True, "alert_id": alert_id_for_echo, "raw_text": r.text[:3000]}

    async def create_case_from_alert(
        self,
        *,
        alert_id: str,
        title: str,
        description: str,
        severity: str = "medium",
        tags: list[str] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        ``SIRPNEXUS_CASE_MODE``:

        - ``cases_create``: ``POST …/cases/cases`` (UI-shaped JSON body; ``owner`` ``""``).
        - ``alert_escalate``: ``POST …/alerts/alerts/{id}/escalate`` (empty body).
        - ``cases_from_alert``: ``POST …/cases/cases/from-alert`` (bulk JSON incl. ``alert_id``).
        """
        if self._s.sirpnexus_case_mode == SIRPNexusCaseMode.alert_escalate:
            path = _gateway_path(self._s, "alerts", "alerts", alert_id, "escalate")
            async with self._client() as c:
                try:
                    r = await c.post(path)
                    r.raise_for_status()
                    base = self._maybe_json_payload(r, alert_id_for_echo=alert_id)
                    out = dict(base)
                    meta = {
                        "soc_agent_via": "alert_escalate",
                        "severity": severity,
                        "tags": tags or [],
                        "title": title,
                        "description": description[:4000],
                    }
                    if extra:
                        meta["extra"] = extra
                    out.setdefault("soc_agent_meta", meta)
                    return out
                except httpx.HTTPError as e:
                    raise SIRPNexusError(
                        "Failed to escalate alert (escalate route)",
                        details=str(e),
                    ) from e

        if self._s.sirpnexus_case_mode == SIRPNexusCaseMode.cases_create:
            path = _gateway_path(self._s, "cases", "cases")
            body = _cases_create_body(
                title=title,
                description=description,
                severity=severity,
                tags=tags,
                alert_id=alert_id,
                extra=extra,
            )
            async with self._client() as c:
                try:
                    r = await c.post(path, json=body)
                    r.raise_for_status()
                    try:
                        return r.json()
                    except Exception:  # noqa: BLE001
                        return {"ok": True, "alert_id": alert_id, "raw_text": r.text[:3000]}
                except httpx.HTTPError as e:
                    raise SIRPNexusError(
                        "Failed to create case (POST …/cases/cases)",
                        details=str(e),
                    ) from e

        merged = dict(extra or {})
        body = {
            "alert_id": alert_id,
            "title": title,
            "description": description,
            "severity": severity,
            "tags": tags or [],
            **merged,
        }
        body["alert_id"] = alert_id
        path = _gateway_path(self._s, "cases", "cases", "from-alert")
        async with self._client() as c:
            try:
                r = await c.post(path, json=body)
                r.raise_for_status()
                return r.json()
            except httpx.HTTPError as e:
                raise SIRPNexusError(
                    "Failed to create case from alert",
                    details=str(e),
                ) from e

    async def create_case_manual(
        self,
        *,
        title: str,
        description: str = "",
        severity: str = "medium",
        tags: list[str] | None = None,
        owner: str | None = None,
    ) -> dict[str, Any]:
        body = {
            "title": title,
            "description": description,
            "severity": severity,
            "tags": tags or [],
            "owner": owner.strip() if (owner is not None and owner.strip()) else "",
        }
        path = _gateway_path(self._s, "cases", "cases")
        async with self._client() as c:
            try:
                r = await c.post(path, json=body)
                r.raise_for_status()
                return r.json()
            except httpx.HTTPError as e:
                raise SIRPNexusError(
                    "Failed to create case",
                    details=str(e),
                ) from e

    async def add_case_note(self, case_id: str, body_md: str) -> dict[str, Any]:
        """
        Append analyst note — tries comment endpoint variants (version-dependent).
        TODO SOAR: standardize when OpenAPI pinned.
        """
        to_try: list[tuple[str, dict[str, Any]]] = [
            (_gateway_path(self._s, "cases", "cases", case_id, "comments"), {"body": body_md}),
            (_gateway_path(self._s, "cases", "cases", case_id, "timeline"), {"text": body_md}),
        ]
        if _normalized_gateway_prefix(self._s):
            to_try.extend(
                [
                    (f"/cases/cases/{case_id}/comments", {"body": body_md}),
                    (f"/cases/cases/{case_id}/timeline", {"text": body_md}),
                ],
            )

        last_err: str | None = None
        async with self._client() as c:
            for path, data in to_try:
                try:
                    r = await c.post(path, json=data)
                    if r.status_code < 400:
                        try:
                            return r.json()
                        except Exception:  # noqa: BLE001
                            return {"status": r.status_code, "raw": r.text[:2000]}
                except httpx.HTTPError as e:
                    last_err = str(e)
                    continue
        raise SIRPNexusError(
            "Could not append case note via known routes",
            details=last_err,
        )

    async def update_case_status(self, case_id: str, status: str) -> dict[str, Any]:
        paths = [_gateway_path(self._s, "cases", "cases", case_id, "status")]
        if _normalized_gateway_prefix(self._s):
            paths.append(f"/cases/cases/{case_id}/status")
        payload = {"status": status}
        last_err: str | None = None
        async with self._client() as c:
            for path in paths:
                try:
                    r = await c.post(path, json=payload)
                    r.raise_for_status()
                    return r.json()
                except httpx.HTTPError as e:
                    last_err = str(e)
                    continue
        raise SIRPNexusError(
            "Failed to update status",
            details=last_err,
        )

    async def add_case_task(
        self,
        case_id: str,
        *,
        title: str,
        assigned_to: str = "",
    ) -> dict[str, Any]:
        """
        POST ``…/cases/cases/{case_id}/tasks`` — UI-shaped body
        ``{"title": "…", "assigned_to": ""}``.
        """
        body = {"title": (title or "").strip(), "assigned_to": (assigned_to or "").strip()}
        paths = [_gateway_path(self._s, "cases", "cases", case_id.strip(), "tasks")]
        if _normalized_gateway_prefix(self._s):
            paths.append(f"/cases/cases/{case_id.strip()}/tasks")
        last_err: str | None = None
        async with self._client() as c:
            for path in paths:
                try:
                    r = await c.post(path, json=body)
                    r.raise_for_status()
                    try:
                        return r.json()
                    except Exception:  # noqa: BLE001
                        return {"ok": True, "status": r.status_code, "raw": r.text[:2000]}
                except httpx.HTTPError as e:
                    last_err = str(e)
                    continue
        raise SIRPNexusError(
            "Failed to create case task (POST …/tasks)",
            details=last_err,
        )

    async def get_case(self, case_id: str) -> dict[str, Any]:
        """GET ``…/cases/cases/{id}`` — refresh local view / audit."""
        cid = case_id.strip()
        paths = [_gateway_path(self._s, "cases", "cases", cid)]
        if _normalized_gateway_prefix(self._s):
            paths.append(f"/cases/cases/{cid}")
        last_err: str | None = None
        async with self._client() as c:
            for path in paths:
                try:
                    r = await c.get(path)
                    r.raise_for_status()
                    try:
                        return r.json()
                    except Exception:  # noqa: BLE001
                        return {"ok": True, "raw": r.text[:2000]}
                except httpx.HTTPError as e:
                    last_err = str(e)
                    continue
        raise SIRPNexusError(
            "Failed to fetch case (GET …/cases/cases/{id})",
            details=last_err,
        )
