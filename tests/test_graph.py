import os
import socket
import threading
import time
from unittest.mock import MagicMock, patch

import pytest
import uvicorn
from playwright.sync_api import sync_playwright

os.environ.setdefault("GOOGLE_API_KEY", "test-dummy-key-for-pytest")
os.environ.setdefault("LANGCHAIN_TRACING_V2", "false")

import qa_pilot.agents as agents_module
import qa_pilot.graph as graph_module
from target_app.main import app as target_app


def _build_fake_llm():
    """Returns a mock LLM whose .invoke() returns valid structured/JSON-safe text."""
    fake_response = MagicMock()
    fake_response.content = '{"plan": ["test_api", "test_ui"], "summary": "Mocked agent output"}'
    fake_response.text = fake_response.content
    fake_llm = MagicMock()
    fake_llm.invoke.return_value = fake_response
    fake_llm.with_structured_output.return_value = fake_llm
    return fake_llm


def _build_fake_httpx_client(*args, **kwargs):
    """Returns a mock httpx.Client context manager for offline API probing tests."""
    fake_resp = MagicMock()
    fake_resp.status_code = 200
    fake_resp.text = '{"status": "ok", "token": "mock-jwt-token", "users": [{"email": "ayesha@example.com"}]}'
    fake_resp.json.return_value = {
        "status": "ok",
        "access_token": "mock-jwt-token",
        "token": "mock-jwt-token",
        "users": [],
    }

    client = MagicMock()
    client.get.return_value = fake_resp
    client.post.return_value = fake_resp
    client.put.return_value = fake_resp
    client.delete.return_value = fake_resp

    cm = MagicMock()
    cm.__enter__.return_value = client
    cm.__exit__.return_value = False
    return cm


@pytest.fixture
def target_app_url():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    port = listener.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(target_app, log_level="critical", lifespan="off")
    )
    thread = threading.Thread(
        target=server.run,
        kwargs={"sockets": [listener]},
        daemon=True,
    )
    thread.start()

    deadline = time.monotonic() + 10
    while not server.started and thread.is_alive() and time.monotonic() < deadline:
        time.sleep(0.05)

    if not server.started:
        server.should_exit = True
        thread.join(timeout=5)
        listener.close()
        pytest.fail("Target app server did not start for the end-to-end test.")

    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5)
        listener.close()


def _chromium_launch_available() -> bool:
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            browser.close()
    except Exception:
        return False
    return True


CHROMIUM_AVAILABLE = _chromium_launch_available()


def _assert_real_target_graph_pipeline(
    monkeypatch, tmp_path, target_app_url, *, stub_browser: bool
) -> None:
    pro_prompts = []

    def fake_pro_invoke(prompt):
        pro_prompts.append(prompt)
        if "Test Architect" in prompt:
            response_text = '```json\n["Audit data", "Probe API", "Check UI", "Triage"]\n```'
        elif "Triage Synthesizer" in prompt:
            response_text = "import os\nBASE_URL = os.getenv('TARGET_APP_URL')"
        else:
            raise AssertionError(f"Unexpected pro-model prompt: {prompt}")
        return MagicMock(text=response_text)

    def fake_flash_invoke(prompt):
        assert "Accessibility Tree" in prompt
        return MagicMock(text="#btn-confirm-purchase-v2")

    monkeypatch.setattr(agents_module, "llm_pro", MagicMock(invoke=fake_pro_invoke))
    monkeypatch.setattr(agents_module, "llm_flash", MagicMock(invoke=fake_flash_invoke))
    if stub_browser:
        browser_results = [
            {
                "success": False,
                "passed": False,
                "status_code": 200,
                "error": "Selector '#submit-order-btn' not found.",
                "a11y_tree": "button 'Confirm purchase'",
                "html": '<button id="btn-confirm-purchase-v2">Confirm purchase</button>',
                "a11y_issues": [],
                "a11y_violations": [],
            },
            {
                "success": True,
                "passed": True,
                "status_code": 200,
                "table_rows_rendered": 3,
                "visible_text": "FinCorp Portal",
                "a11y_passed": True,
                "a11y_issues": [],
                "a11y_violations": [],
            },
        ]
        monkeypatch.setattr(
            agents_module,
            "run_playwright_with_a11y",
            lambda *_args, **_kwargs: browser_results.pop(0),
        )

    app = graph_module.build_graph(checkpoint_db_path=tmp_path / "e2e-checkpoints.sqlite")
    config = {"configurable": {"thread_id": "real-target-e2e"}}
    initial_state = {
        "target_url": target_app_url,
        "csv_path": os.path.abspath("target_app/sample_users.csv"),
        "test_scope": "full_compliance_and_api",
        "ui_status": "PENDING",
        "ui_retry_count": 0,
        "needs_hitl": True,
        "hitl_approved": False,
        "reviewer_notes": "",
        "triage_completed": False,
        "audit_status": "pending_triage",
        "logs": [],
    }

    app.invoke(initial_state, config=config)
    paused = app.get_state(config)

    assert "hitl_gate" in paused.next
    assert len(paused.values["synthetic_data"]) == 3
    assert paused.values["isolated_crash_field"] == "quantity"
    assert any("[PII VIOLATION - EMAIL]" in finding for finding in paused.values["compliance_findings"])
    assert any("[PII VIOLATION - CNIC]" in finding for finding in paused.values["compliance_findings"])
    assert any("row 2, column 'age'" in finding for finding in paused.values["data_findings"])
    assert paused.values["healed_selectors"] == {
        "#submit-order-btn": "#btn-confirm-purchase-v2"
    }
    assert paused.values["logs"].count("Run awaiting human review before triage.") == 1
    unit_test_names = [item["test"] for item in paused.values["unit_test_results"]]
    assert len(unit_test_names) == len(set(unit_test_names))
    assert any(result["passed"] for result in paused.values["unit_test_results"])

    app.update_state(
        config,
        {"hitl_approved": True, "reviewer_notes": "Approved in end-to-end test."},
    )
    app.invoke(None, config=config)

    completed = app.get_state(config)
    assert completed.next == ()
    assert completed.values["triage_completed"] is True
    assert completed.values["regression_script"] == (
        "import os\nBASE_URL = os.getenv('TARGET_APP_URL')"
    )
    triage_prompt = next(prompt for prompt in pro_prompts if "Triage Synthesizer" in prompt)
    assert "'#submit-order-btn': '#btn-confirm-purchase-v2'" in triage_prompt
    assert "Isolated API Crash Field: quantity" in triage_prompt


@pytest.mark.skipif(
    not CHROMIUM_AVAILABLE,
    reason="Chromium could not be launched in this environment.",
)
def test_graph_runs_against_real_target_app_with_only_llms_stubbed(
    monkeypatch, tmp_path, target_app_url
):
    _assert_real_target_graph_pipeline(
        monkeypatch, tmp_path, target_app_url, stub_browser=False
    )


def test_graph_runs_against_real_target_app_with_browser_stubbed(
    monkeypatch, tmp_path, target_app_url
):
    _assert_real_target_graph_pipeline(
        monkeypatch, tmp_path, target_app_url, stub_browser=True
    )


@pytest.mark.parametrize(
    ("require_hitl", "approved", "expected_status", "triage_expected"),
    [
        (True, True, "complete", True),
        (True, False, "rejected", False),
        (False, False, "complete", True),
    ],
)
def test_graph_honors_hitl_decision_and_requirement(
    monkeypatch, tmp_path, require_hitl, approved, expected_status, triage_expected
):
    # 1. Mock all ChatGoogleGenerativeAI instances in qa_pilot.agents
    for attr_name in dir(agents_module):
        attr_val = getattr(agents_module, attr_name)
        if hasattr(attr_val, "invoke") and "ChatGoogleGenerativeAI" in type(attr_val).__name__:
            monkeypatch.setattr(agents_module, attr_name, _build_fake_llm())

    # 2. Mock Playwright and httpx.Client so tests run 100% offline
    with (
        patch.object(
            agents_module,
            "run_playwright_with_a11y",
            return_value={
                "success": True,
                "passed": True,
                "status_code": 200,
                "table_rows_rendered": 3,
                "visible_text": "FinCorp Portal",
                "a11y_passed": True,
                "a11y_issues": [],
                "a11y_violations": [],
            },
        ),
        patch("httpx.Client", side_effect=_build_fake_httpx_client),
    ):
        checkpoint_db_path = tmp_path / "checkpoints.sqlite"
        app = graph_module.build_graph(checkpoint_db_path=checkpoint_db_path)
        config = {"configurable": {"thread_id": "pytest-hitl-triage-001"}}

        initial_state = {
            "target_url": "http://127.0.0.1:8000",
            "csv_path": "target_app/sample_users.csv",
            "test_scope": "full_compliance_and_api",
            "ui_status": "PENDING",
            "ui_retry_count": 0,
            "needs_hitl": require_hitl,
            "hitl_approved": False,
            "reviewer_notes": "",
            "triage_completed": False,
            "audit_status": "pending_triage",
            "logs": [],
        }

        # Required HITL runs pause at the decision node; disabled HITL bypasses it.
        app.invoke(initial_state, config=config)
        rebuilt_app = graph_module.build_graph(checkpoint_db_path=checkpoint_db_path)

        if require_hitl:
            paused_snapshot = rebuilt_app.get_state(config)
            assert "hitl_gate" in paused_snapshot.next
            assert paused_snapshot.values["api_results"]
            assert paused_snapshot.values["compliance_findings"]
            assert "auth_token" not in paused_snapshot.values
            assert len(paused_snapshot.values["synthetic_data"]) == 3
            assert paused_snapshot.values["unit_test_results"]
            unit_test_names = [
                item["test"] for item in paused_snapshot.values["unit_test_results"]
            ]
            assert len(unit_test_names) == len(set(unit_test_names))
            assert any(
                result["test"] == "test_valid_order_payload_and_total"
                and result["passed"]
                for result in paused_snapshot.values["unit_test_results"]
            )
            assert any(
                result["test"] == "test_negative_quantity_is_rejected"
                and not result["passed"]
                for result in paused_snapshot.values["unit_test_results"]
            )
            assert paused_snapshot.values["triage_completed"] is False
            assert paused_snapshot.values["audit_status"] == "pending_triage"
            assert any("Test architect created a plan" in entry for entry in paused_snapshot.values["logs"])
            assert any("structured synthetic order payloads" in entry for entry in paused_snapshot.values["logs"])
            assert any("Unit test passed:" in entry for entry in paused_snapshot.values["logs"])
            assert any("API probe completed" in entry for entry in paused_snapshot.values["logs"])
            assert any("Playwright UI check passed" in entry for entry in paused_snapshot.values["logs"])
            assert any("awaiting human review" in entry for entry in paused_snapshot.values["logs"])
            assert paused_snapshot.values["logs"].count(
                "Run awaiting human review before triage."
            ) == 1

            rebuilt_app.update_state(
                config,
                {
                    "hitl_approved": approved,
                    "reviewer_notes": "Reviewer decision.",
                    "logs": [f"HITL decision: {approved}"],
                },
            )
            rebuilt_app.invoke(None, config=config)

        final_snapshot = rebuilt_app.get_state(config)

        assert final_snapshot.next == ()
        assert final_snapshot.values["hitl_approved"] is approved
        assert final_snapshot.values["triage_completed"] is triage_expected
        assert final_snapshot.values["audit_status"] == expected_status
        assert not any(
            "Human review decision received" in entry
            for entry in final_snapshot.values["logs"]
        )
        assert bool(final_snapshot.values.get("regression_script")) is triage_expected
        if triage_expected:
            assert any(
                "Triage completed; generated regression test script" in entry
                for entry in final_snapshot.values["logs"]
            )
        if triage_expected:
            assert final_snapshot.values["compliance_summary"]


def test_triage_prompt_uses_run_context_and_omits_placeholder_pii_checks():
    response = MagicMock()
    response.text = (
        "```python\n"
        "import os\n"
        "BASE_URL = os.getenv('TARGET_APP_URL', 'http://target_app:8000')\n"
        "```"
    )
    llm = MagicMock()
    llm.invoke.return_value = response
    state = {
        "target_url": "http://target_app:8000",
        "api_results": [
            {
                "endpoint": "POST /api/orders (negative quantity)",
                "status_code": 500,
                "passed": False,
                "severity": "high",
            }
        ],
        "compliance_findings": [],
        "healed_selectors": {"#submit-order-btn": "#btn-confirm-purchase-v2"},
        "isolated_crash_field": "quantity",
    }

    with patch.object(agents_module, "llm_pro", llm):
        result = agents_module.triage_synthesizer_node(state)

    prompt = llm.invoke.call_args.args[0]
    assert 'os.getenv("TARGET_APP_URL", "http://target_app:8000")' in prompt
    assert '"status_code": 500' in prompt
    assert "Healed UI Selectors: {'#submit-order-btn': '#btn-confirm-purchase-v2'}" in prompt
    assert "Isolated API Crash Field: quantity" in prompt
    normalized_prompt = " ".join(prompt.split())
    assert "omit all PII tests when that list is empty" in normalized_prompt
    assert "Do not add placeholder email, SSN, credit-card" in normalized_prompt
    assert result["regression_script"] == (
        "import os\nBASE_URL = os.getenv('TARGET_APP_URL', 'http://target_app:8000')"
    )


def test_strip_markdown_fence_preserves_code_and_unfenced_text():
    fenced = "```python\nprint('python')\n```"
    unfenced = "python = 'code'\n"

    assert agents_module.strip_markdown_fence(fenced) == "print('python')"
    assert agents_module.strip_markdown_fence(unfenced) == unfenced


def test_triage_prompt_includes_detected_pii_patterns():
    response = MagicMock()
    response.text = "import os"
    llm = MagicMock()
    llm.invoke.return_value = response
    state = {
        "target_url": "https://qa.example.test",
        "compliance_findings": [
            "[PII VIOLATION - EMAIL] Found 1 unmasked occurrence(s) in users."
        ],
    }

    with patch.object(agents_module, "llm_pro", llm):
        agents_module.triage_synthesizer_node(state)

    prompt = " ".join(llm.invoke.call_args.args[0].split())
    assert '"[PII VIOLATION - EMAIL] Found 1 unmasked occurrence(s) in users."' in prompt
    assert 'os.getenv("TARGET_APP_URL", "https://qa.example.test")' in prompt


def test_api_prober_retries_connection_reset_and_isolates_crashing_field():
    login_response = MagicMock()
    login_response.status_code = 200
    login_response.json.return_value = {"access_token": "mock-jwt-token"}
    order_error_response = MagicMock(status_code=500)
    successful_probe_response = MagicMock(status_code=200)

    client = MagicMock()
    client.post.side_effect = [
        login_response,
        order_error_response,
        agents_module.httpx.ReadError("connection reset by peer"),
        order_error_response,
        successful_probe_response,
    ]
    client.get.return_value = MagicMock(status_code=200, text='{"email":"ayesha@example.com"}')

    http_client = MagicMock()
    http_client.__enter__.return_value = client
    http_client.__exit__.return_value = False

    with patch.object(agents_module.httpx, "Client", return_value=http_client):
        result = agents_module.api_prober_node({"target_url": "http://target_app:8000"})

    assert result["api_findings"][0] == "HTTP 500 Crash detected on /api/orders with adversarial payload."
    assert result["isolated_crash_field"] == "quantity"
    assert "Root-Cause Isolated: Field 'quantity=-5' alone triggers HTTP 500." in result["api_findings"]
    assert result["api_results"][2]["status_code"] == 500
    assert result["api_results"][2]["severity"] == "high"
    assert result["api_results"][3]["status_code"] == 500
    assert result["api_results"][3]["attempts"] == 2
    assert any("succeeded on attempt 2" in entry for entry in result["logs"])
    assert result["compliance_findings"]
    assert "auth_token" not in result


def test_api_prober_reports_inconclusive_field_after_repeated_connection_resets():
    login_response = MagicMock()
    login_response.status_code = 200
    login_response.json.return_value = {"access_token": "mock-jwt-token"}
    order_error_response = MagicMock(status_code=500)
    successful_probe_response = MagicMock(status_code=200)

    client = MagicMock()
    client.post.side_effect = [
        login_response,
        order_error_response,
        agents_module.httpx.ReadError("connection reset by peer"),
        agents_module.httpx.ReadError("connection reset by peer"),
        successful_probe_response,
    ]
    client.get.return_value = MagicMock(status_code=200, text="{}")

    http_client = MagicMock()
    http_client.__enter__.return_value = client
    http_client.__exit__.return_value = False

    with patch.object(agents_module.httpx, "Client", return_value=http_client):
        result = agents_module.api_prober_node({"target_url": "http://target_app:8000"})

    assert result["isolated_crash_field"] == ""
    assert any("Could not isolate field 'quantity' after 2" in finding for finding in result["api_findings"])
    assert result["api_results"][3]["status_code"] is None
    assert result["api_results"][3]["attempts"] == 2
    assert result["api_results"][4]["status_code"] == 200


def test_ui_failure_skips_selector_retries_and_enters_hitl_gate():
    assert graph_module.route_ui_healing(
        {"ui_status": "FAILED: browser connection error", "ui_retry_count": 0}
    ) == "hitl_gate"


def test_ui_explorer_rejects_unvalidated_llm_selector():
    result = {
        "success": False,
        "status_code": 200,
        "a11y_tree": "button Submit",
        "html": '<button id="submit-btn">Submit</button>',
    }

    with (
        patch.object(agents_module, "run_playwright_with_a11y", return_value=result),
        patch.object(
            agents_module,
            "llm_flash",
            MagicMock(invoke=MagicMock(return_value=MagicMock(text="body, #submit-btn"))),
        ),
    ):
        output = agents_module.ui_explorer_node(
            {
                "target_url": "http://127.0.0.1:8000",
                "current_selector": "#old-selector",
                "needs_hitl": False,
            }
        )

    assert output["ui_status"].startswith("FAILED:")
    assert "current_selector" not in output
    assert "healed_selectors" not in output