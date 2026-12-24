from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any


class ComplianceInvestigator:
    def __init__(self, db_path: str | Path = "data/audit_ledger.db") -> None:
        self.db_path = Path(db_path)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def summary(self) -> dict[str, Any]:
        if not self.db_path.exists():
            return {"total_events": 0, "by_decision": {}, "total_redactions": 0, "estimated_savings_usd": 0.0}

        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) AS c FROM audit_events").fetchone()["c"]
            decisions = conn.execute(
                "SELECT decision, COUNT(*) AS c FROM audit_events GROUP BY decision"
            ).fetchall()
            totals = conn.execute(
                """
                SELECT
                    COALESCE(SUM(redaction_count), 0) AS redactions,
                    COALESCE(SUM(baseline_cost_usd), 0.0) AS baseline_usd,
                    COALESCE(SUM(estimated_cost_usd), 0.0) AS actual_usd
                FROM audit_events
                """
            ).fetchone()

        baseline = float(totals["baseline_usd"])
        actual = float(totals["actual_usd"])
        return {
            "total_events": total,
            "by_decision": {r["decision"]: r["c"] for r in decisions},
            "total_redactions": int(totals["redactions"]),
            "baseline_cost_usd": round(baseline, 6),
            "estimated_cost_usd": round(actual, 6),
            "estimated_savings_usd": round(max(0.0, baseline - actual), 6),
        }

    def ask(self, question: str) -> dict[str, Any]:
        q = question.lower()
        if not self.db_path.exists():
            return {"question": question, "rows": [], "note": "Audit ledger does not exist yet."}

        if "block" in q or "denied" in q or "violat" in q:
            sql = """
                SELECT timestamp_utc, role, classification, reason, categories_json
                FROM audit_events
                WHERE decision = 'BLOCK'
                ORDER BY rowid DESC
                LIMIT 25
            """
        elif "redact" in q or "pii" in q or "phi" in q:
            sql = """
                SELECT timestamp_utc, role, classification, redaction_count, categories_json, tier_used
                FROM audit_events
                WHERE redaction_count > 0
                ORDER BY rowid DESC
                LIMIT 25
            """
        elif "cost" in q or "saving" in q or "finops" in q or "tier" in q:
            sql = """
                SELECT
                    COALESCE(tier_used, 'NONE') AS tier,
                    COUNT(*) AS requests,
                    ROUND(SUM(baseline_cost_usd), 6) AS baseline_usd,
                    ROUND(SUM(estimated_cost_usd), 6) AS actual_usd,
                    SUM(fallback_triggered) AS fallbacks
                FROM audit_events
                GROUP BY tier_used
                ORDER BY requests DESC
            """
        else:
            sql = """
                SELECT timestamp_utc, role, classification, decision, tier_used, latency_ms
                FROM audit_events
                ORDER BY rowid DESC
                LIMIT 20
            """

        with self._connect() as conn:
            rows = [dict(r) for r in conn.execute(sql).fetchall()]

        return {"question": question, "row_count": len(rows), "rows": rows}

