from __future__ import annotations

import os
import pandas as pd
import requests
import streamlit as st

API_BASE = os.getenv("GATEWAY_API_URL", "http://127.0.0.1:8000")

st.set_page_config(
    page_title="Enterprise AI Governance & FinOps Control Plane",
    layout="wide",
)

st.title("Enterprise AI Governance & FinOps Control Plane")
st.caption("Finance / HIPAA-style RBAC, pre-egress PII/PHI redaction, multi-tier routing, and hash-chained audit logs.")

# Top KPI row
try:
    summary = requests.get(f"{API_BASE}/v1/audit/summary", timeout=5).json()
    verify = requests.get(f"{API_BASE}/v1/audit/verify", timeout=5).json()
except Exception as exc:
    st.error(f"Cannot reach FastAPI gateway at {API_BASE}: {exc}")
    st.stop()

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Total Events", summary.get("total_events", 0))
c2.metric("Blocked Requests", summary.get("by_decision", {}).get("BLOCK", 0))
c3.metric("Redacted Spans", summary.get("total_redactions", 0))
c4.metric("Est. Savings (USD)", f"${summary.get('estimated_savings_usd', 0.0):.6f}")
c5.metric("Audit Chain", "VALID" if verify.get("chain_valid") else "BROKEN")

st.divider()

left, right = st.columns([1.15, 1])

with left:
    st.subheader("Live Synchronous Gateway Tester")
    role = st.selectbox(
        "Role",
        ["external_contractor", "junior_analyst", "clinician", "compliance_officer", "intern_guest"],
        index=2,
    )
    classification = st.selectbox(
        "Data Classification",
        ["PUBLIC", "INTERNAL", "FINANCIAL_CONFIDENTIAL", "PHI_RESTRICTED"],
        index=3,
    )
    prompt = st.text_area(
        "Prompt",
        value="Summarize discharge note for MRN-9876543 and verify billing contact clinician@hospital.org.",
        height=120,
    )

    if st.button("Send Through Gateway", type="primary"):
        resp = requests.post(
            f"{API_BASE}/v1/chat",
            json={"role": role, "classification": classification, "prompt": prompt},
            timeout=30,
        )
        st.write(f"HTTP Status: `{resp.status_code}`")
        st.json(resp.json())

with right:
    st.subheader("Compliance Investigator")
    question = st.text_input(
        "Audit Query",
        value="Show blocked requests and PII violations",
    )
    if st.button("Run Audit Query"):
        res = requests.post(
            f"{API_BASE}/v1/audit/investigate",
            json={"question": question},
            timeout=10,
        ).json()
        rows = res.get("rows", [])
        if rows:
            st.dataframe(pd.DataFrame(rows), use_container_width=True)
        else:
            st.info("No matching audit rows found.")

