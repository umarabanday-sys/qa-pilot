import logging
import sqlite3
import time
import uuid
from datetime import date, datetime
from typing import Any, Dict, Literal

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field, field_validator

from qa_pilot.graph import build_graph
from backend.schemas import RunAuditRequest
from backend.security import verify_api_token
from backend.hitl_audit import (
    HitlDecisionConflict,
    collect_critical_findings,
    get_hitl_decision,
    initialize_hitl_audit_store,
    list_hitl_decisions,
    record_hitl_decision,
)

load_dotenv()

# Structured Observability Logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("qa-pilot-backend")

app = FastAPI(
    title="QA-Pilot Autonomous Compliance & QA Backend",
    version="1.0.0",
    description="FastAPI wrapper for the 6-agent LangGraph QA & PII Compliance system.",
)

# Compile the graph once at startup with its SQLite checkpointer.
qa_graph = build_graph()
initialize_hitl_audit_store()


class CriticalFinding(BaseModel):
    category: str
    description: str


class HitlAuditRecord(BaseModel):
    thread_id: str
    target_url: str
    decision: Literal["approved", "rejected"]
    decision_at_utc: datetime
    reviewer_identity: str
    rationale: str
    critical_findings: list[CriticalFinding]


class ResumeHitlRequest(BaseModel):
    thread_id: str = Field(..., description="LangGraph checkpoint thread_id")
    approved: bool = Field(..., description="Human reviewer decision")
    reviewer_identity: str = Field(
        ..., min_length=1, max_length=120, description="Self-reported reviewer name or email"
    )
    reviewer_notes: str = Field(
        default="", max_length=2000, description="Reviewer rationale"
    )

    @field_validator("reviewer_identity")
    @classmethod
    def reviewer_identity_must_not_be_blank(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("Reviewer identity is required.")
        return normalized

    @field_validator("reviewer_notes")
    @classmethod
    def normalize_reviewer_notes(cls, value: str) -> str:
        return value.strip()


class AuditResponse(BaseModel):
    thread_id: str
    status: str  # "awaiting_hitl" | "completed" | "rejected"
    next_nodes: list[str]
    execution_time_sec: float
    state: Dict[str, Any]
    critical_findings: list[CriticalFinding] = Field(default_factory=list)
    hitl_audit: HitlAuditRecord | None = None


def _serialize_snapshot(thread_id: str, elapsed: float) -> AuditResponse:
    config = {"configurable": {"thread_id": thread_id}}
    snapshot = qa_graph.get_state(config)
    next_nodes = list(snapshot.next) if snapshot.next else []
    if "hitl_gate" in next_nodes:
        run_status = "awaiting_hitl"
    elif snapshot.values.get("audit_status") == "rejected":
        run_status = "rejected"
    else:
        run_status = "completed"

    response_state = dict(snapshot.values)
    response_state.pop("auth_token", None)

    return AuditResponse(
        thread_id=thread_id,
        status=run_status,
        next_nodes=next_nodes,
        execution_time_sec=round(elapsed, 2),
        state=response_state,
        critical_findings=collect_critical_findings(snapshot.values),
        hitl_audit=get_hitl_decision(thread_id),
    )


@app.get("/health")
def health_check():
    return {"status": "healthy", "service": "qa-pilot-backend"}


@app.post("/api/v1/run", response_model=AuditResponse, dependencies=[Depends(verify_api_token)])
def start_qa_run(payload: RunAuditRequest):
    thread_id = f"qa-{uuid.uuid4().hex[:8]}"
    config = {"configurable": {"thread_id": thread_id}}

    initial_state = {
        "target_url": payload.target_url,
        "test_scope": payload.test_scope,
        "csv_path": payload.csv_path,
        "ui_status": "PENDING",
        "ui_retry_count": 0,
        "needs_hitl": payload.require_hitl,
        "hitl_approved": False,
        "reviewer_identity": "",
        "reviewer_notes": "",
        "triage_completed": False,
        "audit_status": "pending_triage",
        "logs": [f"Initiated audit against {payload.target_url} (thread={thread_id})"],
    }

    logger.info("Starting LangGraph run | thread_id=%s | target=%s", thread_id, payload.target_url)
    start_time = time.perf_counter()

    try:
        qa_graph.invoke(initial_state, config=config)
    except Exception as exc:
        logger.exception("Graph execution failed for thread_id=%s", thread_id)
        raise HTTPException(status_code=500, detail=f"Agent pipeline error: {str(exc)}")

    elapsed = time.perf_counter() - start_time
    response = _serialize_snapshot(thread_id, elapsed)
    logger.info("Run paused/finished | thread_id=%s | status=%s | time=%.2fs", thread_id, response.status, elapsed)
    return response


@app.get(
    "/api/v1/run/{thread_id}",
    response_model=AuditResponse,
    dependencies=[Depends(verify_api_token)],
)
def read_qa_run_snapshot(thread_id: str) -> AuditResponse:
    snapshot = qa_graph.get_state({"configurable": {"thread_id": thread_id}})
    if not snapshot.values:
        raise HTTPException(status_code=404, detail=f"Run '{thread_id}' was not found.")
    return _serialize_snapshot(thread_id, 0.0)


@app.post("/api/v1/resume", response_model=AuditResponse, dependencies=[Depends(verify_api_token)])
def resume_hitl_gate(payload: ResumeHitlRequest):
    config = {"configurable": {"thread_id": payload.thread_id}}
    snapshot = qa_graph.get_state(config)

    if not snapshot.values:
        raise HTTPException(status_code=404, detail=f"Thread '{payload.thread_id}' not found.")

    if "hitl_gate" not in (snapshot.next or ()):
        raise HTTPException(status_code=400, detail="Thread is not currently paused at the HITL gate.")

    critical_findings = collect_critical_findings(snapshot.values)
    if not payload.approved and not payload.reviewer_notes:
        raise HTTPException(
            status_code=422,
            detail="A rationale is required to reject a run.",
        )
    if payload.approved and critical_findings and not payload.reviewer_notes:
        raise HTTPException(
            status_code=422,
            detail="A rationale is required to approve a run with critical findings.",
        )

    decision_label = "APPROVED" if payload.approved else "REJECTED"
    logger.info("Resuming HITL gate | thread_id=%s | decision=%s", payload.thread_id, decision_label)

    target_url = snapshot.values.get("target_url")
    if not target_url:
        raise HTTPException(
            status_code=500,
            detail="Run state is missing target_url; cannot persist the HITL decision.",
        )
    try:
        record_hitl_decision(
            thread_id=payload.thread_id,
            target_url=target_url,
            decision="approved" if payload.approved else "rejected",
            reviewer_identity=payload.reviewer_identity,
            rationale=payload.reviewer_notes,
            critical_findings=critical_findings,
        )
    except HitlDecisionConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except sqlite3.Error as exc:
        logger.exception("Could not persist HITL audit record for thread_id=%s", payload.thread_id)
        raise HTTPException(
            status_code=500,
            detail="Could not persist the HITL audit record.",
        ) from exc

    # Update graph checkpoint state with the human reviewer's decision
    qa_graph.update_state(
        config,
        {
            "hitl_approved": payload.approved,
            "reviewer_identity": payload.reviewer_identity,
            "reviewer_notes": payload.reviewer_notes,
            "logs": [
                f"HITL Gate {decision_label} by {payload.reviewer_identity}. "
                f"Rationale: {payload.reviewer_notes or 'Not provided'}"
            ],
        },
    )

    start_time = time.perf_counter()
    # Passing None resumes execution from the interrupted checkpoint
    qa_graph.invoke(None, config=config)
    elapsed = time.perf_counter() - start_time

    return _serialize_snapshot(payload.thread_id, elapsed)


@app.get(
    "/api/v1/hitl-audit",
    response_model=list[HitlAuditRecord],
    dependencies=[Depends(verify_api_token)],
)
def list_hitl_audit_records(start_date: date, end_date: date) -> list[HitlAuditRecord]:
    if end_date < start_date:
        raise HTTPException(
            status_code=422,
            detail="end_date must be on or after start_date.",
        )
    return [
        HitlAuditRecord(**record)
        for record in list_hitl_decisions(start_date, end_date)
    ]


@app.get(
    "/api/v1/hitl-audit/{thread_id}",
    response_model=HitlAuditRecord,
    dependencies=[Depends(verify_api_token)],
)
def read_hitl_audit_record(thread_id: str) -> HitlAuditRecord:
    record = get_hitl_decision(thread_id)
    if record is None:
        raise HTTPException(
            status_code=404,
            detail=f"No HITL audit record exists for run '{thread_id}'.",
        )
    return HitlAuditRecord(**record)