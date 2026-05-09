"""SQLite schema and connection management for SOC memory."""

from __future__ import annotations

import sqlite3
from pathlib import Path


SCHEMA = """
CREATE TABLE IF NOT EXISTS investigations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    summary TEXT,
    triage_json TEXT
);

CREATE TABLE IF NOT EXISTS ioc_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc TEXT NOT NULL,
    ioc_type TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS host_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS correlation_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ioc_cache (
    key TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    json TEXT NOT NULL,
    fetched_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ioc_history ON ioc_history (ioc, ioc_type);
CREATE INDEX IF NOT EXISTS idx_hosts ON host_history (hostname);
CREATE INDEX IF NOT EXISTS idx_corr ON correlation_events (kind, key);

CREATE TABLE IF NOT EXISTS sirp_case_sync (
    case_id TEXT PRIMARY KEY,
    json TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    source_alert_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_sirp_sync_fetched ON sirp_case_sync (fetched_at);

CREATE TABLE IF NOT EXISTS analyst_feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    rule_key TEXT NOT NULL,
    ai_classification TEXT,
    verdict TEXT NOT NULL,
    note TEXT
);

CREATE INDEX IF NOT EXISTS idx_feedback_rule ON analyst_feedback (rule_key);
CREATE INDEX IF NOT EXISTS idx_feedback_created ON analyst_feedback (created_at);
"""


def connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.executescript(SCHEMA)
    conn.commit()
    _migrate_schema(conn)
    return conn


def _migrate_schema(conn: sqlite3.Connection) -> None:
    """Add columns / tables for existing deployments."""
    cur = conn.execute("PRAGMA table_info(investigations)")
    cols = {row[1] for row in cur.fetchall()}
    alters: list[str] = []
    if "rule_name" not in cols:
        alters.append("ALTER TABLE investigations ADD COLUMN rule_name TEXT")
    if "classification" not in cols:
        alters.append("ALTER TABLE investigations ADD COLUMN classification TEXT")
    if "fp_probability" not in cols:
        alters.append("ALTER TABLE investigations ADD COLUMN fp_probability REAL")
    if "enrichment_risk" not in cols:
        alters.append("ALTER TABLE investigations ADD COLUMN enrichment_risk REAL")
    for stmt in alters:
        conn.execute(stmt)
    conn.commit()
