"""Operational queue helpers: dedupe and priority ordering."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime

from soc_agent.models.alerts import NormalizedAlert

_SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _ts(a: NormalizedAlert) -> datetime:
    if a.timestamp is not None:
        if a.timestamp.tzinfo is None:
            return a.timestamp.replace(tzinfo=UTC)
        return a.timestamp
    return datetime.min.replace(tzinfo=UTC)


def _group_key(a: NormalizedAlert) -> tuple[str, str]:
    host = (a.agent_name or "").strip().lower() or "_"
    rule = (a.rule_name or a.rule_id or "_").strip().lower()
    return host, rule


def prioritized_alerts(
    items: Iterable[NormalizedAlert],
    *,
    dedupe: bool,
) -> list[tuple[NormalizedAlert, int]]:
    """
    Return (representative alert, duplicate_count) sorted for L1 triage.

    When ``dedupe`` is True, alerts sharing host+rule keep the newest by
    timestamp and report how many were merged in the fetched window.
    """
    raw = list(items)
    if not dedupe:
        ranked = sorted(
            raw,
            key=lambda a: (-_SEV_RANK.get((a.severity or "medium").lower(), 2), -_ts(a).timestamp()),
        )
        return [(a, 1) for a in ranked]

    groups: dict[tuple[str, str], list[NormalizedAlert]] = defaultdict(list)
    for a in raw:
        groups[_group_key(a)].append(a)

    out: list[tuple[NormalizedAlert, int]] = []
    for _key, group in groups.items():
        group_sorted = sorted(group, key=_ts, reverse=True)
        best = group_sorted[0]
        out.append((best, len(group)))

    out.sort(
        key=lambda t: (
            -_SEV_RANK.get((t[0].severity or "medium").lower(), 2),
            -t[1],
            -_ts(t[0]).timestamp(),
        ),
    )
    return out


def dedupe_partition(
    items: Iterable[NormalizedAlert],
) -> list[tuple[NormalizedAlert, int, list[str]]]:
    """
    Group by host+rule; return rows ``(newest alert, group size, all alert ids)``,
    sorted like :func:`prioritized_alerts` with ``dedupe=True``.

    Callers should mark every id in the third element as processed (e.g. ``seen``).
    """
    raw = list(items)
    groups: dict[tuple[str, str], list[NormalizedAlert]] = defaultdict(list)
    for a in raw:
        groups[_group_key(a)].append(a)

    out: list[tuple[NormalizedAlert, int, list[str]]] = []
    for group in groups.values():
        group_sorted = sorted(group, key=_ts, reverse=True)
        best = group_sorted[0]
        ids = [a.id for a in group_sorted]
        out.append((best, len(group_sorted), ids))

    out.sort(
        key=lambda t: (
            -_SEV_RANK.get((t[0].severity or "medium").lower(), 2),
            -t[1],
            -_ts(t[0]).timestamp(),
        ),
    )
    return out
