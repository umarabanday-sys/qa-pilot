import os
import sqlite3
from datetime import date, datetime
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

os.environ.setdefault("GOOGLE_API_KEY", "test-dummy-key-for-pytest")
os.environ["LANGCHAIN_TRACING_V2"] = "false"

from backend import main
from backend.hitl_audit import (
    HitlDecisionConflict,
    collect_critical_findings,
    get_hitl_decision,
    list_hitl_decisions,
    record_hitl_decision,
)


class FakeGraph:
    def __init__(self):
        self.values = {
            "target_url": "http://target_app:8000",
            "compliance_findings": ["[PII VIOLATION - EMAIL] Unmasked email detected."],
            "api_results": [
                {
                    "endpoint": "POST /api/orders",
                    "status_code": 500,
                    "severity": "high",
                }
            ],
            "unit_test_results": [
                {
                    "test": "test_negative_quantity_is_rejected",
                    "passed": False,
                    "details": "Negative quantity was accepted.",
                }
            ],
            "ui_status": "PASSED using selector '#btn-confirm-purchase-v2'",
            "logs": [],
        }
        self.next = ("hitl_gate",)

    def get_state(self, config):
        return SimpleNamespace(values=dict(self.values), next=self.next)

    def update_state(self, config, values):
        self.values.update(values)

    def invoke(self, value, config):
        approved = self.values.get("hitl_approved", False)
        self.values["audit_status"] = "complete" if approved else "rejected"
        self.values["triage_completed"] = approved
        self.next = ()


def test_critical_findings_include_pii_high_api_unit_and_ui_failures():
    findings = collect_critical_findings(
        {
            "compliance_findings": ["PII exposed"],
            "api_results": [
                {"endpoint": "POST /orders", "status_code": 500, "severity": "high"},
                {"endpoint": "GET /health", "status_code": 200, "severity": "info"},
            ],
            "unit_test_results": [
                {"test": "test_contract", "passed": False, "details": "Assertion failed"}
            ],
            "ui_status": "FAILED: Checkout button was not found.",
            "data_findings": ["CSV age is negative."],
        }
    )

    assert [finding["category"] for finding in findings] == [
        "PII",
        "API",
        "Unit test",
        "UI",
    ]
    assert all("negative" not in finding["description"].lower() for finding in findings)


def test_csv_privacy_findings_are_critical_but_data_quality_is_not():
    findings = collect_critical_findings(
        {
            "data_findings": [
                "[PII VIOLATION - EMAIL] Unmasked email in sample_users.csv.",
                "[CSV DATA QUALITY] Invalid age in sample_users.csv.",
            ]
        }
    )

    assert findings == [
        {
            "category": "PII",
            "description": "[PII VIOLATION - EMAIL] Unmasked email in sample_users.csv.",
        }
    ]


def test_approval_with_critical_findings_requires_rationale(monkeypatch, tmp_path):
    monkeypatch.setenv("CHECKPOINT_DB_PATH", str(tmp_path / "checkpoints.sqlite"))
    graph = FakeGraph()
    monkeypatch.setattr(main, "qa_graph", graph)
    payload = main.ResumeHitlRequest(
        thread_id="qa-1234abcd",
        approved=True,
        reviewer_identity="QA Reviewer",
    )

    with pytest.raises(HTTPException) as exc_info:
        main.resume_hitl_gate(payload)

    assert exc_info.value.status_code == 422
    assert graph.next == ("hitl_gate",)
    assert get_hitl_decision("qa-1234abcd") is None


def test_hitl_decision_is_persisted_and_retrievable(monkeypatch, tmp_path):
    monkeypatch.setenv("CHECKPOINT_DB_PATH", str(tmp_path / "checkpoints.sqlite"))
    graph = FakeGraph()
    monkeypatch.setattr(main, "qa_graph", graph)
    payload = main.ResumeHitlRequest(
        thread_id="qa-1234abcd",
        approved=True,
        reviewer_identity="QA Reviewer",
        reviewer_notes="Reviewed the PII and API findings; remediation is tracked.",
    )

    response = main.resume_hitl_gate(payload)
    audit = response.hitl_audit

    assert response.status == "completed"
    assert audit is not None
    assert audit.decision == "approved"
    assert audit.reviewer_identity == "QA Reviewer"
    assert audit.rationale == payload.reviewer_notes
    assert audit.target_url == "http://target_app:8000"
    assert len(audit.critical_findings) == 3
    assert datetime.fromisoformat(audit.decision_at_utc.isoformat()).utcoffset().total_seconds() == 0

    retrieved = main.read_hitl_audit_record("qa-1234abcd")
    assert retrieved == audit


def test_reject_without_rationale_is_rejected(monkeypatch, tmp_path):
    monkeypatch.setenv("CHECKPOINT_DB_PATH", str(tmp_path / "checkpoints.sqlite"))
    graph = FakeGraph()
    monkeypatch.setattr(main, "qa_graph", graph)
    payload = main.ResumeHitlRequest(
        thread_id="qa-1234abcd",
        approved=False,
        reviewer_identity="QA Reviewer",
    )

    with pytest.raises(HTTPException) as exc_info:
        main.resume_hitl_gate(payload)

    assert exc_info.value.status_code == 422
    assert "rationale is required to reject" in exc_info.value.detail
    assert graph.next == ("hitl_gate",)
    assert get_hitl_decision("qa-1234abcd") is None


def test_reject_with_rationale_is_recorded(monkeypatch, tmp_path):
    monkeypatch.setenv("CHECKPOINT_DB_PATH", str(tmp_path / "checkpoints.sqlite"))
    graph = FakeGraph()
    monkeypatch.setattr(main, "qa_graph", graph)
    payload = main.ResumeHitlRequest(
        thread_id="qa-1234abcd",
        approved=False,
        reviewer_identity="QA Reviewer",
        reviewer_notes="Rejected because the API authorization check failed.",
    )

    response = main.resume_hitl_gate(payload)

    assert response.status == "rejected"
    assert response.hitl_audit is not None
    assert response.hitl_audit.decision == "rejected"
    assert response.hitl_audit.rationale == payload.reviewer_notes


def test_audit_record_is_immutable_for_a_run(monkeypatch, tmp_path):
    monkeypatch.setenv("CHECKPOINT_DB_PATH", str(tmp_path / "checkpoints.sqlite"))
    record_hitl_decision(
        thread_id="qa-1234abcd",
        target_url="http://target_app:8000",
        decision="approved",
        reviewer_identity="QA Reviewer",
        rationale="Reviewed.",
        critical_findings=[],
    )

    with pytest.raises(HitlDecisionConflict):
        record_hitl_decision(
            thread_id="qa-1234abcd",
            target_url="http://target_app:8000",
            decision="rejected",
            reviewer_identity="QA Reviewer",
            rationale="Changed decision.",
            critical_findings=[],
        )


def test_hitl_decisions_are_filtered_by_inclusive_utc_dates(monkeypatch, tmp_path):
    database_path = tmp_path / "checkpoints.sqlite"
    monkeypatch.setenv("CHECKPOINT_DB_PATH", str(database_path))
    timestamps = {
        "before": "2025-01-01T23:59:59+00:00",
        "start": "2025-01-02T00:00:00+00:00",
        "end": "2025-01-02T23:59:59+00:00",
        "after": "2025-01-03T00:00:00+00:00",
    }
    for thread_id in timestamps:
        record_hitl_decision(
            thread_id=thread_id,
            target_url="http://target_app:8000",
            decision="approved",
            reviewer_identity="QA Reviewer",
            rationale="Reviewed.",
            critical_findings=[],
        )

    with sqlite3.connect(database_path) as connection:
        for thread_id, decision_at in timestamps.items():
            connection.execute(
                "UPDATE hitl_audit_records SET decision_at_utc = ? WHERE thread_id = ?",
                (decision_at, thread_id),
            )

    records = list_hitl_decisions(date(2025, 1, 2), date(2025, 1, 2))

    assert [record["thread_id"] for record in records] == ["start", "end"]


def test_hitl_audit_endpoint_rejects_reversed_date_range():
    with pytest.raises(HTTPException) as exc_info:
        main.list_hitl_audit_records(date(2025, 1, 3), date(2025, 1, 2))

    assert exc_info.value.status_code == 422


def test_reload_run_endpoint_returns_current_paused_snapshot(monkeypatch, tmp_path):
    monkeypatch.setenv("CHECKPOINT_DB_PATH", str(tmp_path / "checkpoints.sqlite"))
    graph = FakeGraph()
    monkeypatch.setattr(main, "qa_graph", graph)

    response = main.read_qa_run_snapshot("qa-1234abcd")

    assert response.thread_id == "qa-1234abcd"
    assert response.status == "awaiting_hitl"
    assert response.state["target_url"] == "http://target_app:8000"


def test_reload_run_endpoint_returns_404_for_missing_run(monkeypatch):
    monkeypatch.setattr(
        main,
        "qa_graph",
        SimpleNamespace(
            get_state=lambda config: SimpleNamespace(values={}, next=())
        ),
    )

    with pytest.raises(HTTPException) as exc_info:
        main.read_qa_run_snapshot("qa-missing")

    assert exc_info.value.status_code == 404


def test_snapshot_response_redacts_token_from_legacy_checkpoint(monkeypatch):
    monkeypatch.setattr(
        main,
        "qa_graph",
        SimpleNamespace(
            get_state=lambda config: SimpleNamespace(
                values={"auth_token": "legacy-secret", "audit_status": "complete"},
                next=(),
            )
        ),
    )
    monkeypatch.setattr(main, "get_hitl_decision", lambda thread_id: None)

    response = main._serialize_snapshot("qa-legacy", 0.1)

    assert "auth_token" not in response.state
