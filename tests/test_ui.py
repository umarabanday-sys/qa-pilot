from pathlib import Path

from streamlit.testing.v1 import AppTest


APP_PATH = Path(__file__).resolve().parents[1] / "ui" / "app.py"


def _render_with_status(status: str) -> AppTest:
    app = AppTest.from_file(str(APP_PATH)).run()
    app.session_state["audit_result"] = {
        "thread_id": "qa-ui-test",
        "status": status,
        "execution_time_sec": 0.1,
        "state": {"logs": [], "triage_completed": False},
        "critical_findings": [],
        "hitl_audit": None,
    }
    return app.run()


def test_awaiting_review_shows_form_in_the_review_panel():
    app = _render_with_status("awaiting_hitl")

    assert not app.exception
    metrics = {metric.label: metric.value for metric in app.metric}
    assert metrics["Critical"] == "0"
    assert metrics["Warnings"] == "0"
    assert metrics["Checks passed"] == "0"
    assert any("Review the findings" in item.value for item in app.warning)
    assert any(
        item.label == "Reviewer name or email (self-reported)"
        for item in app.text_input
    )
    assert not any("A rationale is required" in item.value for item in app.info)


def test_rejected_review_shows_confirmation_instead_of_form():
    app = _render_with_status("rejected")

    assert not app.exception
    assert any(
        "Run rejected. No final report or follow-up checks were created." in item.value
        for item in app.error
    )
    assert not any(
        item.label == "Reviewer name or email (self-reported)"
        for item in app.text_input
    )


def test_start_new_audit_clears_completed_result():
    app = AppTest.from_file(str(APP_PATH)).run()
    app.session_state["audit_result"] = {
        "thread_id": "qa-ui-test",
        "status": "completed",
        "execution_time_sec": 0.1,
        "state": {"logs": [], "triage_completed": True},
        "critical_findings": [],
        "hitl_audit": None,
    }
    app.query_params["run_id"] = "qa-ui-test"
    app.run()

    assert any(item.label == "Start a new audit" for item in app.button)
    next(item for item in app.button if item.label == "Start a new audit").click().run()

    assert not app.exception
    assert app.session_state["audit_result"] is None
    assert app.query_params.get("run_id") is None
    assert any("Enter the app you want to test" in item.value for item in app.info)


def test_refresh_restores_run_from_url_query_parameter(monkeypatch):
    requested_urls = []

    class RunResponse:
        status_code = 200
        text = ""

        def json(self):
            return {
                "thread_id": "qa-refresh-test",
                "status": "awaiting_hitl",
                "execution_time_sec": 0.0,
                "state": {"logs": ["Run restored."], "triage_completed": False},
                "critical_findings": [],
                "hitl_audit": None,
            }

    def fake_get(url, **kwargs):
        requested_urls.append(url)
        return RunResponse()

    monkeypatch.setattr("requests.get", fake_get)
    app = AppTest.from_file(str(APP_PATH))
    app.query_params["run_id"] = "qa-refresh-test"
    app.run()

    assert not app.exception
    assert requested_urls == ["http://127.0.0.1:8001/api/v1/run/qa-refresh-test"]
    assert app.session_state["audit_result"]["status"] == "awaiting_hitl"
    assert any("Review the findings" in item.value for item in app.warning)
    assert any(
        item.label == "Reviewer name or email (self-reported)"
        for item in app.text_input
    )


def test_long_run_id_and_status_render_without_metric_truncation():
    app = AppTest.from_file(str(APP_PATH)).run()
    run_id = "qa-396dc4a71234567890abcdef"
    app.session_state["audit_result"] = {
        "thread_id": run_id,
        "status": "awaiting_hitl",
        "execution_time_sec": 40.2,
        "state": {"logs": [], "triage_completed": False},
        "critical_findings": [],
        "hitl_audit": None,
    }
    app.run()

    assert not app.exception
    assert any(item.value == run_id for item in app.code)
    assert any("Awaiting review" in item.value for item in app.markdown)
    assert {metric.label for metric in app.metric}.issuperset({"Time", "Steps"})
    assert "Thread ID" not in {metric.label for metric in app.metric}
    assert "Pipeline Status" not in {metric.label for metric in app.metric}


def test_audit_summary_groups_critical_warnings_and_csv_quality():
    app = AppTest.from_file(str(APP_PATH)).run()
    app.session_state["audit_result"] = {
        "thread_id": "qa-summary-test",
        "status": "completed",
        "execution_time_sec": 0.1,
        "critical_findings": [
            {"category": "PII", "description": "[PII VIOLATION - EMAIL] Email exposure 1."},
            {"category": "PII", "description": "[PII VIOLATION - EMAIL] Email exposure 2."},
            {"category": "PII", "description": "[PII VIOLATION - CNIC] CNIC exposure 1."},
            {"category": "PII", "description": "[PII VIOLATION - CNIC] CNIC exposure 2."},
        ],
        "state": {
            "logs": [],
            "triage_completed": True,
            "audit_status": "complete",
            "ui_status": "PASSED",
            "csv_path": "/app/target_app/sample_users.csv",
            "data_findings": [
                "[CSV DATA QUALITY] Invalid email in target_app/sample_users.csv (row 2, column 'email').",
                "[PII VIOLATION - EMAIL] Email exposure 1.",
                "[PII VIOLATION - EMAIL] Email exposure 2.",
                "[PII VIOLATION - CNIC] CNIC exposure 1.",
                "[PII VIOLATION - CNIC] CNIC exposure 2.",
            ],
            "api_results": [
                {
                    "endpoint": "GET /users",
                    "status_code": 200,
                    "passed": True,
                    "severity": "info",
                },
                {
                    "endpoint": "GET /private",
                    "status_code": 401,
                    "passed": False,
                    "severity": "medium",
                    "error": "Access was denied.",
                },
            ],
            "unit_test_results": [
                {"test": "positive quantity", "passed": True, "details": "Passed"},
                {
                    "test": "negative quantity rejected",
                    "passed": True,
                    "details": "Rejected with a clear validation message.",
                },
            ],
        },
        "hitl_audit": None,
    }
    app.run()

    assert not app.exception
    metrics = {metric.label: metric.value for metric in app.metric}
    assert metrics["Critical"] == "4"
    assert metrics["Warnings"] == "2"
    assert metrics["Checks passed"] == "4"
    assert any(
        expander.label == "1 data-quality issue in sample_users.csv"
        for expander in app.expander
    )
    assert len(app.error) == 1
    assert app.error[0].value == "4 personal-data exposure(s) (CNIC, email)"
    assert not any("CSV DATA QUALITY" in error.value for error in app.error)
    assert any(expander.label == "Show details" for expander in app.expander)
    assert len(
        [item for item in app.text if item.value.startswith("[PII VIOLATION")]
    ) == 4
    api_table, rule_table = [table.value for table in app.dataframe]
    assert api_table["Result"].tolist() == ["✅ Pass", "❌ Fail"]
    assert "Access was denied." in api_table.iloc[1]["Details"]
    assert rule_table["Result"].tolist() == ["✅ Pass", "✅ Pass"]
    assert "clear validation message" in rule_table.iloc[1]["Details"]


def test_audit_export_loads_when_open_and_shows_only_download(monkeypatch):
    requests = []

    class EmptyAuditResponse:
        status_code = 200
        text = ""

        def json(self):
            return []

    def fake_get(url, **kwargs):
        requests.append((url, kwargs))
        return EmptyAuditResponse()

    monkeypatch.setattr("requests.get", fake_get)
    app = AppTest.from_file(str(APP_PATH)).run()

    assert not app.exception
    assert requests == []

    app.session_state["human_review_audit_expander"] = True
    app.run()

    assert not app.exception
    assert len(requests) == 1
    assert len(app.download_button) == 1
    assert app.download_button[0].label == "Download .txt"
    assert not any(button.label == "Prepare .txt export" for button in app.button)


def test_review_lookup_prefills_run_id_and_formats_record(monkeypatch):
    class EmptyAuditResponse:
        status_code = 200
        text = ""

        def json(self):
            return []

    monkeypatch.setattr("requests.get", lambda *args, **kwargs: EmptyAuditResponse())
    app = AppTest.from_file(str(APP_PATH)).run()
    app.session_state["audit_result"] = {
        "thread_id": "qa-current-run",
        "status": "completed",
        "execution_time_sec": 1.0,
        "critical_findings": [],
        "state": {
            "logs": [
                "HITL Gate APPROVED by reviewer@example.com. Rationale: Reviewed."
            ],
            "triage_completed": True,
        },
        "hitl_audit": {
            "thread_id": "qa-current-run",
            "target_url": "http://target_app:8000",
            "decision": "approved",
            "decision_at_utc": "2025-12-05T17:26:31.059820Z",
            "reviewer_identity": "reviewer@example.com",
            "rationale": "Reviewed.",
            "critical_findings": [],
        },
    }
    app.session_state["hitl_audit_lookup"] = app.session_state["audit_result"]["hitl_audit"]
    app.session_state["human_review_audit_expander"] = True
    app.run()

    assert not app.exception
    assert next(item for item in app.text_input if item.label == "Run ID").value == "qa-current-run"
    assert any(
        item.value == "Reviewer: reviewer@example.com (self-reported)"
        for item in app.text
    )
    assert any(
        "reviewer@example.com" in item.value for item in app.text
    )
    assert any(
        "Decision time: 5 Dec 2025, 17:26 UTC" in item.value
        for item in app.markdown
    )
    assert not any("Retrieved decision" in item.value for item in app.markdown)


def test_rationale_error_shows_only_after_approval_attempt():
    app = AppTest.from_file(str(APP_PATH)).run()
    app.session_state["audit_result"] = {
        "thread_id": "qa-rationale-test",
        "status": "awaiting_hitl",
        "execution_time_sec": 0.1,
        "critical_findings": [{"category": "PII", "description": "Sensitive data found."}],
        "state": {"logs": [], "triage_completed": False},
        "hitl_audit": None,
    }
    app.run()

    assert not app.exception
    assert not any("A rationale is required" in item.value for item in app.info)
    reviewer = next(
        item
        for item in app.text_input
        if item.label == "Reviewer name or email (self-reported)"
    )
    reviewer.set_value("Reviewer")
    approve_button = next(
        item
        for item in app.form_submit_button
        if item.label == "✅ Approve & Complete Release"
    )
    approve_button.click().run()

    assert not app.exception
    assert any(
        "A rationale is required to approve while critical findings remain."
        in item.value
        for item in app.error
    )


def test_reject_requires_rationale_before_confirmation():
    app = _render_with_status("awaiting_hitl")
    next(
        item
        for item in app.text_input
        if item.label == "Reviewer name or email (self-reported)"
    ).set_value("Reviewer")

    next(
        item for item in app.form_submit_button if item.label == ":red[Reject]"
    ).click().run()

    assert not app.exception
    assert any("A rationale is required to reject a run." in item.value for item in app.error)
    assert not any(item.label == "Confirm" for item in app.button)


def test_reject_requires_rationale_before_confirmation():
    app = _render_with_status("awaiting_hitl")
    reviewer = next(
        item
        for item in app.text_input
        if item.label == "Reviewer name or email (self-reported)"
    )
    reviewer.set_value("Reviewer")
    reject_button = next(
        item for item in app.form_submit_button if item.label == ":red[Reject]"
    )

    reject_button.click().run()

    assert not app.exception
    assert any("A rationale is required to reject a run." in item.value for item in app.error)
    assert not any(item.label == "Confirm" for item in app.button)


def test_decision_requires_confirmation_before_api_submission(monkeypatch):
    requests = []

    class RejectedResponse:
        status_code = 200
        text = ""

        def json(self):
            return {
                "thread_id": "qa-ui-test",
                "status": "rejected",
                "execution_time_sec": 0.1,
                "state": {"logs": ["Decision logged."], "triage_completed": False},
                "critical_findings": [],
                "hitl_audit": None,
            }

    def fake_post(url, **kwargs):
        requests.append((url, kwargs))
        return RejectedResponse()

    monkeypatch.setattr("requests.post", fake_post)
    app = _render_with_status("awaiting_hitl")
    next(
        item
        for item in app.text_input
        if item.label == "Reviewer name or email (self-reported)"
    ).set_value("Reviewer")
    next(item for item in app.text_area if item.label == "Reviewer rationale").set_value(
        "Rejected because a required API check failed."
    )
    next(
        item for item in app.form_submit_button if item.label == ":red[Reject]"
    ).click().run()

    assert not app.exception
    assert requests == []
    assert any("about to **reject** this run" in item.value for item in app.markdown)
    assert any(item.label == "Confirm" for item in app.button)
    assert any(item.label == "Cancel" for item in app.button)

    next(item for item in app.button if item.label == "Confirm").click().run()

    assert not app.exception
    assert len(requests) == 1
    assert requests[0][1]["json"]["approved"] is False
    assert requests[0][1]["json"]["reviewer_notes"] == (
        "Rejected because a required API check failed."
    )