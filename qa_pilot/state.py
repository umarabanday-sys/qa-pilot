# qa_pilot/state.py
import operator
from typing import Annotated, Any, Dict, List, TypedDict


class QAState(TypedDict, total=False):
    """Unified state schema shared across all 6 LangGraph agents, FastAPI, and Streamlit HITL."""

    # --- Input & Run Configuration ---
    target_url: str
    test_scope: str
    csv_path: str

    # --- Agent Artifacts & Tool Outputs ---
    test_plan: List[str]
    synthetic_data: List[Dict[str, Any]]
    data_findings: Annotated[List[str], operator.add]
    unit_test_results: List[Dict[str, Any]]
    api_results: List[Dict[str, Any]]
    ui_results: List[Dict[str, Any]]
    api_findings: List[str]
    compliance_findings: List[str]
    compliance_breaches: List[str]
    compliance_summary: str
    regression_script: str
    triage_completed: bool
    audit_status: str
    current_selector: str
    ui_status: str
    ui_retry_count: int
    healed_selectors: Dict[str, str]
    isolated_crash_field: str

    # --- Accumulated Audit Findings & Execution Trace ---
    findings: Annotated[List[str], operator.add]
    logs: Annotated[List[str], operator.add]

    # --- Routing, Retry Loop & HITL Control ---
    retry_count: int
    next_step: str
    needs_hitl: bool
    hitl_approved: bool
    reviewer_identity: str
    reviewer_notes: str