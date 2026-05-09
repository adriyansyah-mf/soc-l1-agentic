"""Alert queue dedupe."""

from datetime import UTC, datetime

from soc_agent.models.alerts import NormalizedAlert
from soc_agent.workflows.queue import prioritized_alerts


def _alert(
    i: str,
    *,
    sev: str = "medium",
    host: str = "h1",
    rule: str = "r1",
    ts_minute: int = 0,
) -> NormalizedAlert:
    return NormalizedAlert(
        id=i,
        timestamp=datetime(2026, 5, 8, 12, ts_minute, tzinfo=UTC),
        rule_name=rule,
        agent_name=host,
        severity=sev,
    )


def test_dedupe_keeps_newest_and_counts():
    items = [
        _alert("a1", ts_minute=1, sev="medium"),
        _alert("a2", ts_minute=5, sev="medium"),
        _alert("b1", host="h2", ts_minute=3),
    ]
    rows = prioritized_alerts(items, dedupe=True)
    assert len(rows) == 2
    by_id = {t[0].id: t[1] for t in rows}
    assert by_id["a2"] == 2
    assert by_id["b1"] == 1


def test_dedupe_partition_newest_rep_and_ids():
    from soc_agent.workflows.queue import dedupe_partition

    items = [
        _alert("a1", ts_minute=1, sev="medium"),
        _alert("a2", ts_minute=5, sev="medium"),
        _alert("b1", host="h2", ts_minute=3),
    ]
    parts = dedupe_partition(items)
    assert len(parts) == 2
    all_ids = {i for p in parts for i in p[2]}
    assert all_ids == {"a1", "a2", "b1"}
    dup_group = next(p for p in parts if p[1] == 2)
    assert dup_group[0].id == "a2"
    assert dup_group[2][0] == "a2"


def test_no_dedupe_preserves_all():
    items = [_alert("a1"), _alert("a2")]
    rows = prioritized_alerts(items, dedupe=False)
    assert len(rows) == 2
    assert all(d == 1 for _, d in rows)
