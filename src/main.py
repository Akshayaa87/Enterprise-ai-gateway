from __future__ import annotations

import os
import time
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from src.audit_ledger import AuditEvent, AuditLedger
from src.investigator import ComplianceInvestigator
from src.policy_engine import PolicyEngine
from src.router import ComplexityRouter

load_dotenv()

app = FastAPI(title="Enterprise AI Governance & FinOps Gateway", version="0.1.0")

policy_engine = PolicyEngine("config/policies.yaml")
router = ComplexityRouter()
ledger = AuditLedger(os.getenv("AUDIT_DB_PATH", "data/audit_ledger.db"))
investigator = ComplianceInvestigator(os.getenv("AUDIT_DB_PATH", "data/audit_ledger.db"))


class ChatRequest(BaseModel):
    role: str = Field(..., examples=["clinician"])
    classification: str = Field(..., examples=["PHI_RESTRICTED"])
    prompt: str = Field(..., min_length=1)


class ChatResponse(BaseModel):
    event_id: str
    decision: str
    reason: str
    categories_detected: list[str]
    redaction_count: int
    tier_used: str | None
    model_used: str | None
    fallback_triggered: bool
    latency_ms: float
    response_text: str | None = None


@app.post("/v1/chat", response_model=ChatResponse)
def chat_gateway(req: ChatRequest) -> ChatResponse:
    start = time.perf_counter()
    decision = policy_engine.evaluate(
        role=req.role,
        classification=req.classification,
        prompt=req.prompt,
    )

    if decision.decision == "BLOCK":
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        event_id = ledger.append(
            AuditEvent(
                role=req.role,
                classification=req.classification,
                decision="BLOCK",
                reason=decision.reason,
                categories_detected=decision.redaction.categories_detected,
                redaction_count=decision.redaction.total_redactions,
                tier_used=None,
                model_used=None,
                fallback_triggered=False,
                latency_ms=elapsed_ms,
                prompt_chars=len(req.prompt),
                response_chars=0,
                estimated_cost_usd=0.0,
                baseline_cost_usd=0.0,
            )
        )
        raise HTTPException(
            status_code=403,
            detail={
                "event_id": event_id,
                "decision": "BLOCK",
                "reason": decision.reason,
                "categories_detected": decision.redaction.categories_detected,
            },
        )

    prompt_to_send = decision.redaction.sanitized_text
    try:
        routed = router.route(prompt=prompt_to_send, allowed_tiers=decision.allowed_tiers)
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        ledger.append(
            AuditEvent(
                role=req.role,
                classification=req.classification,
                decision="ERROR",
                reason=str(exc),
                categories_detected=decision.redaction.categories_detected,
                redaction_count=decision.redaction.total_redactions,
                tier_used=None,
                model_used=None,
                fallback_triggered=True,
                latency_ms=elapsed_ms,
                prompt_chars=len(prompt_to_send),
                response_chars=0,
                estimated_cost_usd=0.0,
                baseline_cost_usd=0.0,
            )
        )
        raise HTTPException(status_code=503, detail=f"Upstream routing failed: {exc}")

    event_id = ledger.append(
        AuditEvent(
            role=req.role,
            classification=req.classification,
            decision=decision.decision,
            reason=decision.reason,
            categories_detected=decision.redaction.categories_detected,
            redaction_count=decision.redaction.total_redactions,
            tier_used=routed.tier_used,
            model_used=routed.model_used,
            fallback_triggered=routed.fallback_triggered,
            latency_ms=routed.latency_ms,
            prompt_chars=len(prompt_to_send),
            response_chars=len(routed.response_text),
            estimated_cost_usd=routed.estimated_cost_usd,
            baseline_cost_usd=routed.baseline_cost_usd,
        )
    )

    return ChatResponse(
        event_id=event_id,
        decision=decision.decision,
        reason=decision.reason,
        categories_detected=decision.redaction.categories_detected,
        redaction_count=decision.redaction.total_redactions,
        tier_used=routed.tier_used,
        model_used=routed.model_used,
        fallback_triggered=routed.fallback_triggered,
        latency_ms=routed.latency_ms,
        response_text=routed.response_text,
    )


@app.get("/v1/audit/summary")
def audit_summary() -> dict[str, Any]:
    return investigator.summary()


@app.get("/v1/audit/verify")
def audit_verify() -> dict[str, Any]:
    valid, count = ledger.verify_chain()
    return {"chain_valid": valid, "events_verified": count}


class InvestigateRequest(BaseModel):
    question: str


@app.post("/v1/audit/investigate")
def audit_investigate(req: InvestigateRequest) -> dict[str, Any]:
    return investigator.ask(req.question)

