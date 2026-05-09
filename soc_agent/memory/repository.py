"""Repositories for SOC memory: IOC stats, correlations, naive TI cache."""

from __future__ import annotations

import json
import time

from soc_agent.config.settings import Settings
from soc_agent.core.utils import json_dumps, utc_now_iso
from soc_agent.memory.database import connect
from soc_agent.models.alerts import NormalizedAlert


def rule_key_from_alert(alert: NormalizedAlert) -> str:
    """Normalize rule name / id for learning lookups."""
    name = (alert.rule_name or "").strip().lower()
    rid = (str(alert.rule_id or "")).strip().lower()
    if name:
        return name[:240]
    if rid:
        return f"id:{rid}"[:240]
    return "_unknown"


class MemoryRepository:
    def __init__(self, settings: Settings) -> None:
        self._conn = connect(settings.database_path)

    def close(self) -> None:
        self._conn.close()

    def upsert_alert_context(
        self,
        *,
        alert_id: str,
        hostname: str | None,
        severity: str,
        summary: str | None,
        triage_json: str | None,
        rule_name: str | None = None,
        classification: str | None = None,
        fp_probability: float | None = None,
        enrichment_risk: float | None = None,
    ) -> None:
        ts = utc_now_iso()
        self._conn.execute(
            """
            INSERT INTO investigations (
                alert_id, created_at, summary, triage_json,
                rule_name, classification, fp_probability, enrichment_risk
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                ts,
                summary,
                triage_json,
                rule_name,
                classification,
                fp_probability,
                enrichment_risk,
            ),
        )
        if hostname:
            self._conn.execute(
                """
                INSERT INTO host_history (hostname, alert_id, severity, seen_at)
                VALUES (?, ?, ?, ?)
                """,
                (hostname, alert_id, severity, ts),
            )
        self._conn.commit()

    def upsert_sirp_case_snapshot(
        self,
        *,
        case_id: str,
        payload_json: str,
        source_alert_id: str | None = None,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO sirp_case_sync (case_id, json, fetched_at, source_alert_id)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(case_id) DO UPDATE SET
                json=excluded.json,
                fetched_at=excluded.fetched_at,
                source_alert_id=COALESCE(excluded.source_alert_id, sirp_case_sync.source_alert_id)
            """,
            (case_id.strip(), payload_json, utc_now_iso(), source_alert_id),
        )
        self._conn.commit()

    def get_sirp_case_snapshot(self, case_id: str) -> tuple[str, str] | None:
        cur = self._conn.execute(
            "SELECT json, fetched_at FROM sirp_case_sync WHERE case_id = ?",
            (case_id.strip(),),
        )
        row = cur.fetchone()
        if not row:
            return None
        return str(row[0]), str(row[1])

    def append_analyst_feedback(
        self,
        *,
        alert_id: str,
        rule_key: str,
        verdict: str,
        note: str | None = None,
        ai_classification: str | None = None,
    ) -> int:
        v = verdict.strip().lower()
        allowed = {"tp", "fp", "benign", "inconclusive"}
        if v not in allowed:
            raise ValueError(f"verdict must be one of {allowed}")
        rk = (rule_key or "_unknown").strip().lower()[:240] or "_unknown"
        cur = self._conn.execute(
            """
            INSERT INTO analyst_feedback (
                created_at, alert_id, rule_key, ai_classification, verdict, note
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                utc_now_iso(),
                alert_id.strip(),
                rk,
                (ai_classification or "").strip() or None,
                v,
                (note or "").strip() or None,
            ),
        )
        self._conn.commit()
        return int(cur.lastrowid)

    def learning_hints_for_prompt(self, alert: NormalizedAlert, *, max_hints: int) -> str:
        if max_hints <= 0:
            return ""
        rk = rule_key_from_alert(alert)
        cur = self._conn.execute(
            """
            SELECT verdict, note, ai_classification, created_at, rule_key
            FROM analyst_feedback
            WHERE rule_key = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (rk, max_hints),
        )
        rows = list(cur.fetchall())
        if len(rows) < max_hints:
            cur2 = self._conn.execute(
                """
                SELECT verdict, note, ai_classification, created_at, rule_key
                FROM analyst_feedback
                WHERE rule_key != ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (rk, max_hints - len(rows)),
            )
            rows.extend(cur2.fetchall())
        if not rows:
            return ""
        lines: list[str] = [
            "Prior analyst labels (from this SOC team — soft hints only, not ground truth):",
        ]
        for verdict, note, ai_cls, created_at, row_rk in rows[:max_hints]:
            bit = f"- [{created_at}] rule_key={row_rk} verdict={verdict}"
            if ai_cls:
                bit += f" prior_model_class={ai_cls}"
            if note:
                bit += f" note={note[:400]}"
            lines.append(bit)
        return "\n".join(lines)

    def list_feedback(self, *, limit: int = 30) -> list[tuple]:
        cur = self._conn.execute(
            """
            SELECT id, created_at, alert_id, rule_key, ai_classification, verdict, note
            FROM analyst_feedback
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        return cur.fetchall()

    def last_triage_classification_for_alert(self, alert_id: str) -> str | None:
        cur = self._conn.execute(
            """
            SELECT triage_json FROM investigations
            WHERE alert_id = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (alert_id.strip(),),
        )
        row = cur.fetchone()
        if not row or not row[0]:
            return None
        try:
            data = json.loads(row[0])
            c = data.get("classification")
            return str(c).strip() if c else None
        except json.JSONDecodeError:
            return None

    def investigations_since(self, *, since_iso: str) -> list[tuple]:
        cur = self._conn.execute(
            """
            SELECT alert_id, created_at, summary, rule_name, classification,
                   fp_probability, enrichment_risk, triage_json
            FROM investigations
            WHERE created_at >= ?
            ORDER BY created_at ASC
            """,
            (since_iso,),
        )
        return cur.fetchall()

    def correlation_counts_since(self, *, since_iso: str) -> list[tuple[str, int]]:
        cur = self._conn.execute(
            """
            SELECT kind, COUNT(*) FROM correlation_events
            WHERE created_at >= ?
            GROUP BY kind
            ORDER BY COUNT(*) DESC
            """,
            (since_iso,),
        )
        return [(str(r[0]), int(r[1])) for r in cur.fetchall()]

    def touch_ioc(self, ioc: str, ioc_type: str) -> int:
        """Increment hit counter; returns new count."""
        ts = utc_now_iso()
        cur = self._conn.execute(
            "SELECT hit_count FROM ioc_history WHERE ioc = ? AND ioc_type = ?",
            (ioc, ioc_type),
        )
        row = cur.fetchone()
        if row:
            new = int(row[0]) + 1
            self._conn.execute(
                "UPDATE ioc_history SET hit_count = ?, last_seen = ? WHERE ioc = ? AND ioc_type = ?",
                (new, ts, ioc, ioc_type),
            )
            self._conn.commit()
            return new
        self._conn.execute(
            """
            INSERT INTO ioc_history (ioc, ioc_type, first_seen, last_seen, hit_count)
            VALUES (?, ?, ?, ?, 1)
            """,
            (ioc, ioc_type, ts, ts),
        )
        self._conn.commit()
        return 1

    def correlate(
        self,
        kind: str,
        key: str,
        alert_id: str,
        payload: dict,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO correlation_events (kind, key, alert_id, payload, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (kind, key, alert_id, json_dumps(payload), utc_now_iso()),
        )
        self._conn.commit()

    def recent_correlations_for(
        self,
        kind: str,
        key: str,
        limit: int = 20,
    ) -> list[tuple[str, str, str]]:
        cur = self._conn.execute(
            """
            SELECT alert_id, payload, created_at
            FROM correlation_events
            WHERE kind = ? AND key = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (kind, key, limit),
        )
        return [(r[0], r[1], r[2]) for r in cur.fetchall()]

    def cached_provider_json(self, provider: str, cache_key: str, ttl_seconds: float) -> dict | None:
        row_key = f"{provider}:{cache_key}"
        cur = self._conn.execute(
            "SELECT json, fetched_at FROM ioc_cache WHERE key = ?",
            (row_key,),
        )
        row = cur.fetchone()
        if not row:
            return None
        data, fetched = row
        if time.time() - float(fetched) > ttl_seconds:
            return None
        try:
            obj = json.loads(data)
            return obj if isinstance(obj, dict) else None
        except json.JSONDecodeError:
            return None

    def put_cached_provider_json(self, provider: str, cache_key: str, obj: dict) -> None:
        row_key = f"{provider}:{cache_key}"
        self._conn.execute(
            """
            INSERT INTO ioc_cache (key, provider, json, fetched_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET json=excluded.json, fetched_at=excluded.fetched_at
            """,
            (
                row_key,
                provider,
                json.dumps(obj, separators=(",", ":"), default=str),
                time.time(),
            ),
        )
        self._conn.commit()
