import json
import os
import sqlite3
from contextlib import closing
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping


class HitlDecisionConflict(ValueError):
    """Raised when a run already has a different recorded HITL decision."""


def _database_path() -> Path:
    return Path(os.getenv("CHECKPOINT_DB_PATH", "data/checkpoints.sqlite"))


def initialize_hitl_audit_store() -> None:
    path = _database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=30)) as connection:
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS hitl_audit_records (
                    thread_id TEXT PRIMARY KEY,
                    target_url TEXT NOT NULL,
                    decision TEXT NOT NULL CHECK (decision IN ('approved', 'rejected')),
                    decision_at_utc TEXT NOT NULL,
                    reviewer_identity TEXT NOT NULL,
                    rationale TEXT NOT NULL,
                    critical_findings_json TEXT NOT NULL
                )
                """
            )


def collect_critical_findings(state: Mapping[str, Any]) -> list[dict[str, str]]:
    """Classify PII, high-severity API, failed unit, and failed UI checks as critical."""
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(category: str, description: str) -> None:
        key = (category, description)
        if description and key not in seen:
            seen.add(key)
            findings.append({"category": category, "description": description})

    compliance_findings = state.get("compliance_findings") or state.get(
        "compliance_breaches"
    ) or []
    for finding in compliance_findings:
        add("PII", str(finding))

    for finding in state.get("data_findings") or []:
        if str(finding).startswith("[PII VIOLATION"):
            add("PII", str(finding))

    for result in state.get("api_results") or []:
        status_code = result.get("status_code")
        severity = str(result.get("severity") or "").lower()
        if severity == "high" or (
            isinstance(status_code, int) and status_code >= 500
        ):
            endpoint = result.get("endpoint", "API request")
            status = f"HTTP {status_code}" if status_code is not None else "no response"
            add("API", f"{endpoint} returned {status} (severity: {severity or 'high'}).")

    for result in state.get("unit_test_results") or []:
        if result.get("passed") is False:
            test_name = result.get("test", "Unit test")
            details = result.get("details", "failed")
            add("Unit test", f"{test_name}: {details}")

    ui_status = str(state.get("ui_status") or "")
    if ui_status.startswith("FAILED"):
        add("UI", ui_status)

    return findings


def _record_from_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "thread_id": row["thread_id"],
        "target_url": row["target_url"],
        "decision": row["decision"],
        "decision_at_utc": row["decision_at_utc"],
        "reviewer_identity": row["reviewer_identity"],
        "rationale": row["rationale"],
        "critical_findings": json.loads(row["critical_findings_json"]),
    }


def record_hitl_decision(
    *,
    thread_id: str,
    target_url: str,
    decision: str,
    reviewer_identity: str,
    rationale: str,
    critical_findings: list[dict[str, str]],
) -> dict[str, Any]:
    initialize_hitl_audit_store()
    findings_json = json.dumps(critical_findings, sort_keys=True)
    with closing(sqlite3.connect(_database_path(), timeout=30)) as connection:
        connection.row_factory = sqlite3.Row
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT * FROM hitl_audit_records WHERE thread_id = ?",
                (thread_id,),
            ).fetchone()
            if existing is not None:
                record = _record_from_row(existing)
                same_decision = (
                    record["target_url"] == target_url
                    and record["decision"] == decision
                    and record["reviewer_identity"] == reviewer_identity
                    and record["rationale"] == rationale
                    and record["critical_findings"] == critical_findings
                )
                if same_decision:
                    return record
                raise HitlDecisionConflict(
                    "A different HITL decision is already recorded for this run."
                )

            decision_at_utc = datetime.now(timezone.utc).isoformat()
            connection.execute(
                """
                INSERT INTO hitl_audit_records (
                    thread_id, target_url, decision, decision_at_utc,
                    reviewer_identity, rationale, critical_findings_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    thread_id,
                    target_url,
                    decision,
                    decision_at_utc,
                    reviewer_identity,
                    rationale,
                    findings_json,
                ),
            )
            row = connection.execute(
                "SELECT * FROM hitl_audit_records WHERE thread_id = ?",
                (thread_id,),
            ).fetchone()
            return _record_from_row(row)


def get_hitl_decision(thread_id: str) -> dict[str, Any] | None:
    initialize_hitl_audit_store()
    with closing(sqlite3.connect(_database_path(), timeout=30)) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            "SELECT * FROM hitl_audit_records WHERE thread_id = ?",
            (thread_id,),
        ).fetchone()
    return _record_from_row(row) if row is not None else None


def list_hitl_decisions(start_date: date, end_date: date) -> list[dict[str, Any]]:
    if end_date < start_date:
        raise ValueError("End date must be on or after start date.")

    initialize_hitl_audit_store()
    start_utc = datetime.combine(start_date, time.min, tzinfo=timezone.utc)
    end_exclusive_utc = datetime.combine(
        end_date + timedelta(days=1), time.min, tzinfo=timezone.utc
    )
    with closing(sqlite3.connect(_database_path(), timeout=30)) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """
            SELECT * FROM hitl_audit_records
            WHERE decision_at_utc >= ? AND decision_at_utc < ?
            ORDER BY decision_at_utc ASC, thread_id ASC
            """,
            (start_utc.isoformat(), end_exclusive_utc.isoformat()),
        ).fetchall()
    return [_record_from_row(row) for row in rows]
