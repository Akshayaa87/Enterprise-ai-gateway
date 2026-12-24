# Enterprise AI Governance & FinOps Control Plane

Synchronous Finance/HIPAA-style AI gateway built with FastAPI, deterministic pre-egress PII/PHI redaction, YAML RBAC policies, complexity-aware routing (Groq, Gemini, Ollama), a SHA-256 hash-chained SQLite audit ledger, and a Streamlit observability console.

## Architecture Split

- **Local Boundary (Ubuntu venv):** `src/redactor.py`, `src/policy_engine.py`, `src/audit_ledger.py`, `src/investigator.py`, `src/main.py`, `dashboard/app.py`.
- **External Free Tiers (only after RBAC + redaction):** Groq (`groq_fast`), Google AI Studio (`gemini_pro`), optional Ollama (`local_ollama`).

## Run Locally

Terminal 1 (API Gateway):
```bash
source .venv/bin/activate
PYTHONPATH=. uvicorn src.main:app --reload --port 8000

