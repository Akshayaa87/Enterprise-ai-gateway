from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import yaml

from src.redactor import PIIRedactor, RedactionResult


@dataclass
class PolicyDecision:
    decision: str  # "ALLOW" | "REDACT_AND_ALLOW" | "BLOCK"
    role: str
    classification: str
    reason: str
    allowed_tiers: list[str]
    redaction: RedactionResult


class PolicyEngine:
    def __init__(self, policy_path: str | Path = "config/policies.yaml") -> None:
        self.policy_path = Path(policy_path)
        with self.policy_path.open("r", encoding="utf-8") as f:
            self.config = yaml.safe_load(f)

        self.classifications: dict[str, int] = self.config.get("classifications", {})
        self.roles: dict[str, dict] = self.config.get("roles", {})
        self.default_decision: str = self.config.get("default_decision", "BLOCK")
        self.redactor = PIIRedactor()

    def evaluate(self, role: str, classification: str, prompt: str) -> PolicyDecision:
        redaction = self.redactor.redact(prompt)
        role_cfg = self.roles.get(role)

        if not role_cfg:
            return PolicyDecision(
                decision="BLOCK",
                role=role,
                classification=classification,
                reason=f"Unknown role '{role}'; fail-closed.",
                allowed_tiers=[],
                redaction=redaction,
            )

        max_level = self.classifications.get(role_cfg.get("max_classification", ""), -1)
        req_level = self.classifications.get(classification, 999)
        allowed_tiers = list(role_cfg.get("allowed_tiers", []))

        if req_level > max_level:
            return PolicyDecision(
                decision="BLOCK",
                role=role,
                classification=classification,
                reason=f"Classification '{classification}' exceeds max allowed for '{role}'.",
                allowed_tiers=allowed_tiers,
                redaction=redaction,
            )

        blocked_categories = set(role_cfg.get("blocked_categories", []))
        detected = set(redaction.categories_detected)
        forbidden_hits = sorted(blocked_categories.intersection(detected))

        if forbidden_hits:
            return PolicyDecision(
                decision="BLOCK",
                role=role,
                classification=classification,
                reason=f"Forbidden sensitive categories detected: {', '.join(forbidden_hits)}.",
                allowed_tiers=allowed_tiers,
                redaction=redaction,
            )

        if redaction.total_redactions > 0:
            if not role_cfg.get("allow_redacted_egress", False):
                return PolicyDecision(
                    decision="BLOCK",
                    role=role,
                    classification=classification,
                    reason=f"Role '{role}' cannot send redacted payloads externally.",
                    allowed_tiers=allowed_tiers,
                    redaction=redaction,
                )

            return PolicyDecision(
                decision="REDACT_AND_ALLOW",
                role=role,
                classification=classification,
                reason=f"Redacted {redaction.total_redactions} sensitive span(s) prior to egress.",
                allowed_tiers=allowed_tiers,
                redaction=redaction,
            )

        return PolicyDecision(
            decision="ALLOW",
            role=role,
            classification=classification,
            reason="No policy violations or sensitive spans detected.",
            allowed_tiers=allowed_tiers,
            redaction=redaction,
        )

