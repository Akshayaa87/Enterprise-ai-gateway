from __future__ import annotations

import os
import time
import urllib.request
import json
from dataclasses import dataclass
from typing import Callable

from google import genai
from groq import Groq


@dataclass
class RouteResult:
    response_text: str
    tier_used: str
    model_used: str
    fallback_triggered: bool
    latency_ms: float
    estimated_cost_usd: float
    baseline_cost_usd: float


class ComplexityRouter:
    def __init__(self, cooldown_seconds: float = 30.0) -> None:
        self.cooldown_seconds = cooldown_seconds
        self._open_until: dict[str, float] = {}

        self.groq_model = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")
        self.gemini_model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
        self.ollama_model = os.getenv("OLLAMA_MODEL", "llama3.1:8b")
        self.ollama_url = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")

    @staticmethod
    def estimate_complexity(prompt: str) -> str:
        complex_markers = ("audit", "reconcil", "differential", "policy", "architecture", "sql", "multi-step")
        lowered = prompt.lower()
        if len(prompt) > 650 or any(k in lowered for k in complex_markers):
            return "HIGH"
        return "LOW"

    @staticmethod
    def _estimate_costs(tier: str, prompt_chars: int, response_chars: int) -> tuple[float, float]:
        # Approximate blended token proxy (4 chars/token) for FinOps reporting
        tokens = (prompt_chars + response_chars) / 4.0
        baseline_frontier_per_1k = 0.005
        tier_rates = {
            "local_ollama": 0.0,
            "groq_fast": 0.0004,
            "gemini_pro": 0.0015,
        }
        baseline = (tokens / 1000.0) * baseline_frontier_per_1k
        actual = (tokens / 1000.0) * tier_rates.get(tier, 0.0015)
        return actual, baseline

    def _is_circuit_open(self, tier: str) -> bool:
        return time.monotonic() < self._open_until.get(tier, 0.0)

    def _trip_circuit(self, tier: str) -> None:
        self._open_until[tier] = time.monotonic() + self.cooldown_seconds

    def _call_groq(self, prompt: str) -> tuple[str, str]:
        api_key = os.getenv("GROQ_API_KEY")
        if not api_key:
            raise RuntimeError("GROQ_API_KEY not configured")
        client = Groq(api_key=api_key)
        resp = client.chat.completions.create(
            model=self.groq_model,
            messages=[{"role": "user", "content": prompt}],
            temperature=0.2,
        )
        text = resp.choices[0].message.content or ""
        return text, self.groq_model

    def _call_gemini(self, prompt: str) -> tuple[str, str]:
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            raise RuntimeError("GEMINI_API_KEY not configured")
        client = genai.Client(api_key=api_key)
        resp = client.models.generate_content(
            model=self.gemini_model,
            contents=prompt,
        )
        text = resp.text or ""
        return text, self.gemini_model

    def _call_ollama(self, prompt: str) -> tuple[str, str]:
        payload = json.dumps(
            {"model": self.ollama_model, "prompt": prompt, "stream": False}
        ).encode("utf-8")
        req = urllib.request.Request(
            self.ollama_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=20) as r:
            body = json.loads(r.read().decode("utf-8"))
        return body.get("response", ""), self.ollama_model

    def route(self, prompt: str, allowed_tiers: list[str]) -> RouteResult:
        complexity = self.estimate_complexity(prompt)
        preferred_order = (
            ["gemini_pro", "groq_fast", "local_ollama"]
            if complexity == "HIGH"
            else ["groq_fast", "gemini_pro", "local_ollama"]
        )
        candidates = [t for t in preferred_order if t in allowed_tiers]
        if not candidates:
            raise RuntimeError("No permitted routing tiers for this role.")

        providers: dict[str, Callable[[str], tuple[str, str]]] = {
            "groq_fast": self._call_groq,
            "gemini_pro": self._call_gemini,
            "local_ollama": self._call_ollama,
        }

        start = time.perf_counter()
        last_err: Exception | None = None

        for idx, tier in enumerate(candidates):
            if self._is_circuit_open(tier):
                continue
            try:
                text, model_used = providers[tier](prompt)
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                actual_cost, baseline_cost = self._estimate_costs(
                    tier, len(prompt), len(text)
                )
                return RouteResult(
                    response_text=text,
                    tier_used=tier,
                    model_used=model_used,
                    fallback_triggered=idx > 0,
                    latency_ms=elapsed_ms,
                    estimated_cost_usd=actual_cost,
                    baseline_cost_usd=baseline_cost,
                )
            except Exception as exc:
                last_err = exc
                self._trip_circuit(tier)

        raise RuntimeError(f"All permitted tiers failed; last error: {last_err}")

