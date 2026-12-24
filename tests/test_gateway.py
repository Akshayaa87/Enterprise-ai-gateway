import sqlite3
from src.audit_ledger import AuditEvent, AuditLedger


def _seed_ledger(db_path, count: int = 3) -> AuditLedger:
    ledger = AuditLedger(str(db_path))
    for i in range(count):
        event = AuditEvent(
            role="service_worker",
            classification="PHI_RESTRICTED",
            decision="REDACT_AND_ALLOW",
            reason="synthetic_test_event",
            categories_detected={"SSN"} if i == 1 else set(),
            redaction_count=1 if i == 1 else 0,
            tier_used="free",
            model_used="gemini-test",
            fallback_triggered=0,
            latency_ms=12.5,
            prompt_chars=120,
            response_chars=240,
            estimated_cost_usd=0.001,
            baseline_cost_usd=0.002,
        )
        ledger.append(event)
    return ledger


def test_verify_chain_valid_baseline(tmp_path):
    ledger = _seed_ledger(tmp_path / "audit.db", count=3)
    ok, _ = ledger.verify_chain()
    assert ok is True


def test_verify_chain_detects_payload_mutation(tmp_path):
    db_path = tmp_path / "audit.db"
    ledger = _seed_ledger(db_path, count=3)

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "UPDATE audit_events SET redaction_count = 99 WHERE rowid = 2"
        )
        conn.commit()

    ok, _ = ledger.verify_chain()
    assert ok is False


def test_verify_chain_detects_hash_link_corruption(tmp_path):
    db_path = tmp_path / "audit.db"
    ledger = _seed_ledger(db_path, count=3)

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "UPDATE audit_events SET prev_hash = 'deadbeef' WHERE rowid = 2"
        )
        conn.commit()

    ok, _ = ledger.verify_chain()
    assert ok is False


def test_verify_chain_detects_middle_row_deletion(tmp_path):
    db_path = tmp_path / "audit.db"
    ledger = _seed_ledger(db_path, count=3)

    with sqlite3.connect(db_path) as conn:
        conn.execute("DELETE FROM audit_events WHERE rowid = 2")
        conn.commit()

    ok, _ = ledger.verify_chain()
    assert ok is False

