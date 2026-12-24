from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import duckdb


@dataclass
class AuditEvent:
    role: str
    classification: str
    decision: str
    reason: str
    categories_detected: list[str]
    redaction_count: int
    tier_used: str | None
    model_used: str | None
    fallback_triggered: bool
    latency_ms: float
    prompt_chars: int
    response_chars: int
    estimated_cost_usd: float
    baseline_cost_usd: float


class AuditLedger:
    def __init__(self, db_path: str | Path = "data/audit_ledger.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp_utc TEXT NOT NULL,
                    role TEXT NOT NULL,
                    classification TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    categories_json TEXT NOT NULL,
                    redaction_count INTEGER NOT NULL,
                    tier_used TEXT,
                    model_used TEXT,
                    fallback_triggered INTEGER NOT NULL,
                    latency_ms REAL NOT NULL,
                    prompt_chars INTEGER NOT NULL,
                    response_chars INTEGER NOT NULL,
                    estimated_cost_usd REAL NOT NULL,
                    baseline_cost_usd REAL NOT NULL,
                    prev_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def _latest_hash(self, conn: sqlite3.Connection) -> str:
        row = conn.execute(
            "SELECT record_hash FROM audit_events ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        return row["record_hash"] if row else "GENESIS"

    def append(self, event: AuditEvent) -> str:
        event_id = str(uuid.uuid4())
        timestamp_utc = datetime.now(timezone.utc).isoformat()
        categories_json = json.dumps(sorted(event.categories_detected))

        with self._connect() as conn:
            prev_hash = self._latest_hash(conn)
            payload = {
                "event_id": event_id,
                "timestamp_utc": timestamp_utc,
                "role": event.role,
                "classification": event.classification,
                "decision": event.decision,
                "reason": event.reason,
                "categories_json": categories_json,
                "redaction_count": event.redaction_count,
                "tier_used": event.tier_used,
                "model_used": event.model_used,
                "fallback_triggered": int(event.fallback_triggered),
                "latency_ms": round(event.latency_ms, 3),
                "prompt_chars": event.prompt_chars,
                "response_chars": event.response_chars,
                "estimated_cost_usd": round(event.estimated_cost_usd, 8),
                "baseline_cost_usd": round(event.baseline_cost_usd, 8),
                "prev_hash": prev_hash,
            }
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
            record_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

            conn.execute(
                """
                INSERT INTO audit_events (
                    event_id, timestamp_utc, role, classification, decision, reason,
                    categories_json, redaction_count, tier_used, model_used,
                    fallback_triggered, latency_ms, prompt_chars, response_chars,
                    estimated_cost_usd, baseline_cost_usd, prev_hash, record_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    timestamp_utc,
                    event.role,
                    event.classification,
                    event.decision,
                    event.reason,
                    categories_json,
                    event.redaction_count,
                    event.tier_used,
                    event.model_used,
                    int(event.fallback_triggered),
                    event.latency_ms,
                    event.prompt_chars,
                    event.response_chars,
                    event.estimated_cost_usd,
                    event.baseline_cost_usd,
                    prev_hash,
                    record_hash,
                ),
            )
            conn.commit()
        return event_id

    def verify_chain(self) -> tuple[bool, int]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY rowid ASC"
            ).fetchall()

        expected_prev = "GENESIS"
        for idx, row in enumerate(rows):
            if row["prev_hash"] != expected_prev:
                return False, idx
            payload = {
                "event_id": row["event_id"],
                "timestamp_utc": row["timestamp_utc"],
                "role": row["role"],
                "classification": row["classification"],
                "decision": row["decision"],
                "reason": row["reason"],
                "categories_json": row["categories_json"],
                "redaction_count": row["redaction_count"],
                "tier_used": row["tier_used"],
                "model_used": row["model_used"],
                "fallback_triggered": row["fallback_triggered"],
                "latency_ms": round(row["latency_ms"], 3),
                "prompt_chars": row["prompt_chars"],
                "response_chars": row["response_chars"],
                "estimated_cost_usd": round(row["estimated_cost_usd"], 8),
                "baseline_cost_usd": round(row["baseline_cost_usd"], 8),
                "prev_hash": row["prev_hash"],
            }
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
            computed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if computed != row["record_hash"]:
                return False, idx
            expected_prev = row["record_hash"]

        return True, len(rows)

    def query_analytics(self, sql: str) -> list[dict[str, Any]]:
        con = duckdb.connect(":memory:")
        con.execute("INSTALL sqlite; LOAD sqlite;")
        con.execute(
            f"CREATE VIEW audit_events AS SELECT * FROM sqlite_scan('{self.db_path}', 'audit_events')"
        )
        cur = con.execute(sql)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]

