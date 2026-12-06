# qa_pilot/agents.py
import io
import json
import os
import re
import unittest

import httpx
from faker import Faker
from langchain_google_genai import ChatGoogleGenerativeAI
from pydantic import ValidationError
from target_app.main import OrderPayload, create_order
from qa_pilot.state import QAState
from qa_pilot.tools import (
    audit_text_for_pii,
    audit_csv_dataset,
    is_valid_button_selector,
    run_playwright_with_a11y,
)

fake = Faker()
MARKDOWN_FENCE_PATTERN = re.compile(
    r"\A(?P<fence>`{3,}|~{3,})[^\r\n]*\r?\n(?P<body>.*?)"
    r"\r?\n[ \t]*(?P=fence)[ \t]*\Z",
    re.DOTALL,
)


def strip_markdown_fence(text: str) -> str:
    """Remove one complete outer Markdown fence, preserving unfenced text."""
    candidate = text.strip()
    match = MARKDOWN_FENCE_PATTERN.fullmatch(candidate)
    return match.group("body") if match else text

# Dual-model configuration per your architecture
from dotenv import load_dotenv

load_dotenv()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
llm_pro = ChatGoogleGenerativeAI(
    model=GEMINI_MODEL, temperature=0, retries=2, request_timeout=30
)
llm_flash = ChatGoogleGenerativeAI(
    model=GEMINI_MODEL, temperature=0, retries=2, request_timeout=30
)

# 1. Test Architect & Dependency Planner
def test_architect_node(state: QAState) -> dict:
    prompt = f"""
    You are the QA-Pilot Test Architect. Target URL: {state['target_url']}. CSV: {state['csv_path']}.
    Decompose testing into 4 ordered steps across Data, API, UI, and Triage layers.
    Return ONLY a JSON list of 4 concise task strings.
    """
    res = llm_pro.invoke(prompt)
    try:
        plan = json.loads(strip_markdown_fence(res.text))
    except Exception:
        plan = ["1. Audit CSV & Generate Adversarial Data", "2. Stateful API & PII Probe", "3. Self-Healing UI Checkout", "4. Cross-Layer Triage"]
    return {
        "test_plan": plan,
        "current_selector": "#submit-order-btn",
        "ui_retry_count": 0,
        "logs": [f"Test architect created a plan with {len(plan)} step(s)."],
    }

# 2. Synthetic Data & Compliance Agent
def synthetic_data_node(state: QAState) -> dict:
    csv_issues = audit_csv_dataset(state["csv_path"])
    synthetic_data = [
        {
            "item_id": "LAPTOP-PRO",
            "quantity": fake.random_int(min=1, max=5),
            "promo_code": None,
        },
        {"item_id": "LAPTOP-PRO", "quantity": 0, "promo_code": None},
        {"item_id": "LAPTOP-PRO", "quantity": -1, "promo_code": None},
    ]
    return {
        "synthetic_data": synthetic_data,
        "data_findings": csv_issues,
        "logs": [f"Generated {len(synthetic_data)} structured synthetic order payloads."],
    }

# 3. Unit & Backend Code Runner Agent
def unit_runner_node(state: QAState) -> dict:
    synthetic_data = state.get("synthetic_data", [])
    valid_payload = next(
        (payload for payload in synthetic_data if payload.get("quantity", 0) > 0),
        None,
    )
    negative_payload = next(
        (payload for payload in synthetic_data if payload.get("quantity", 0) < 0),
        None,
    )
    if valid_payload is None or negative_payload is None:
        raise ValueError(
            "Unit checks require synthetic data with positive and negative quantities."
        )

    class OrderPayloadUnitTests(unittest.TestCase):
        def test_valid_order_payload_and_total(self):
            order = OrderPayload.model_validate(valid_payload)
            self.assertEqual(
                create_order(order)["total"],
                order.quantity * 100,
            )

        def test_negative_quantity_is_rejected(self):
            with self.assertRaises(ValidationError):
                OrderPayload.model_validate(negative_payload)

    test_cases = list(
        unittest.defaultTestLoader.loadTestsFromTestCase(OrderPayloadUnitTests)
    )
    result = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(
        unittest.TestSuite(test_cases)
    )
    failures = {
        test.id(): details
        for test, details in [*result.failures, *result.errors]
    }
    test_results = []
    data_findings = []
    logs = []
    for test in test_cases:
        failure = failures.get(test.id())
        passed = failure is None
        details = (
            failure.strip().splitlines()[-1]
            if failure
            else "Passed"
        )
        test_name = test.id().rsplit(".", 1)[-1]
        test_results.append(
            {"test": test_name, "passed": passed, "details": details}
        )
        logs.append(
            f"Unit test {'passed' if passed else 'failed'}: {test_name} — {details}"
        )
        if not passed:
            data_findings.append(f"Unit test failed: {test_name} — {details}")

    return {
        "unit_test_results": test_results,
        "data_findings": data_findings,
        "logs": logs,
    }

# 4. Stateful API Prober & Mutator Agent
def api_prober_node(state: QAState) -> dict:
    base = state["target_url"].rstrip("/")
    findings = []
    breaches = []
    api_results = []
    isolated_field = ""
    probe_logs = []

    with httpx.Client(base_url=base) as client:
        # Step A: Chain JWT token
        login_res = client.post("/api/login")
        api_results.append({
            "endpoint": "POST /api/login",
            "status_code": login_res.status_code,
            "passed": login_res.status_code == 200,
            "severity": "info" if login_res.status_code == 200 else "high",
        })
        token = login_res.json().get("access_token", "")
        headers = {"Authorization": f"Bearer {token}"}

        # Step B: Check 200 OK endpoint for silent PII leaks (Benchmark 2)
        users_res = client.get("/api/users", headers=headers)
        api_results.append({
            "endpoint": "GET /api/users",
            "status_code": users_res.status_code,
            "passed": users_res.status_code == 200,
            "severity": "medium" if users_res.status_code != 200 else "info",
        })
        if users_res.status_code == 200:
            pii_hits = audit_text_for_pii(users_res.text)
            breaches.extend(pii_hits)

        # Step C: Adversarial Probe & Hypothesis-Driven Field Isolation (Benchmark 3)
        adversarial_payload = {"item_id": "LAPTOP-PRO", "quantity": -5, "promo_code": "' OR 1=1--"}
        order_res = client.post("/api/orders", json=adversarial_payload, headers=headers)
        api_results.append({
            "endpoint": "POST /api/orders (negative quantity)",
            "status_code": order_res.status_code,
            "passed": order_res.status_code < 500,
            "severity": "high" if order_res.status_code >= 500 else "info",
        })
        if order_res.status_code == 500:
            findings.append("HTTP 500 Crash detected on /api/orders with adversarial payload.")
            # Field-by-field mutation loop to isolate minimal crashing input
            for field, bad_val in [("quantity", -5), ("promo_code", "' OR 1=1--")]:
                test_body = {"item_id": "LAPTOP-PRO", "quantity": 1, "promo_code": None}
                test_body[field] = bad_val
                probe = None
                probe_errors = []
                attempts = 2
                for attempt in range(1, attempts + 1):
                    try:
                        with httpx.Client(base_url=base, timeout=10.0) as probe_client:
                            probe = probe_client.post(
                                "/api/orders",
                                json=test_body,
                                headers=headers,
                            )
                        if attempt > 1:
                            probe_logs.append(
                                f"Field isolation retry for '{field}' succeeded on attempt {attempt}."
                            )
                        break
                    except httpx.RequestError as exc:
                        probe_errors.append(str(exc))

                if probe is None:
                    error_summary = "; ".join(probe_errors)
                    findings.append(
                        f"Could not isolate field '{field}' after {attempts} fresh-connection attempts."
                    )
                    api_results.append({
                        "endpoint": f"POST /api/orders (isolate {field})",
                        "status_code": None,
                        "passed": False,
                        "severity": "medium",
                        "attempts": attempts,
                        "error": error_summary,
                    })
                    continue
                api_results.append({
                    "endpoint": f"POST /api/orders (isolate {field})",
                    "status_code": probe.status_code,
                    "passed": probe.status_code < 500,
                    "severity": "high" if probe.status_code >= 500 else "info",
                    "attempts": attempt,
                })
                if probe.status_code == 500:
                    isolated_field = field
                    findings.append(f"Root-Cause Isolated: Field '{field}={bad_val}' alone triggers HTTP 500.")
                    break

    return {
        "api_findings": findings,
        "findings": findings + breaches,
        "api_results": api_results,
        "compliance_findings": breaches,
        "compliance_breaches": breaches,
        "isolated_crash_field": isolated_field,
        "logs": [
            f"API probe completed {len(api_results)} request(s); "
            f"{len(findings)} API finding(s), {len(breaches)} PII finding(s)."
        ] + probe_logs + (
            [f"API crash isolated to field '{isolated_field}'."]
            if isolated_field
            else []
        ),
    }

# 5. Self-Healing UI Explorer Agent
def ui_explorer_node(state: QAState) -> dict:
    selector = state["current_selector"]
    result = run_playwright_with_a11y(state["target_url"], selector)
    review_log = (
        ["Run awaiting human review before triage."]
        if state.get("needs_hitl", True)
        else []
    )

    if result["success"]:
        return {
            "ui_status": f"PASSED ({result.get('heading', '')}) using selector '{selector}'",
            "logs": [f"Playwright UI check passed using selector '{selector}'.", *review_log],
        }

    if result.get("status_code") != 200:
        return {
            "ui_status": f"FAILED: {result['error']}",
            "logs": [f"Playwright UI check failed: {result['error']}", *review_log],
        }

    # Failure -> Inspect Accessibility Tree & DOM to heal selector (Benchmark 1)
    heal_prompt = f"""
    Playwright failed to click '{selector}' for the checkout submit button.
    Inspect the Accessibility Tree and HTML below and return ONLY the exact valid CSS selector for the submit button (e.g., #btn-id).
    Accessibility Tree: {result['a11y_tree']}
    HTML: {result['html']}
    """
    healed = strip_markdown_fence(llm_flash.invoke(heal_prompt).text).strip()
    if not is_valid_button_selector(healed, result.get("html", "")):
        return {
            "ui_status": "FAILED: LLM-proposed selector is not a unique button ID in the page DOM.",
            "logs": [
                "Rejected LLM-proposed selector because it did not match a unique button in the page DOM.",
                *review_log,
            ],
        }

    healed_map = dict(state.get("healed_selectors", {}))
    healed_map[selector] = healed

    return {
        "current_selector": healed,
        "healed_selectors": healed_map,
        "ui_retry_count": state.get("ui_retry_count", 0) + 1,
        "ui_status": f"HEALING_REQUIRED: '{selector}' -> '{healed}'",
        "logs": [f"Playwright selector healing proposed '{selector}' -> '{healed}'."],
    }

# 6. Cross-Layer Triage & Audit Synthesizer
def triage_synthesizer_node(state: QAState) -> dict:
    active_target_url = state.get("target_url") or os.getenv(
        "TARGET_APP_URL", "http://target_app:8000"
    )
    api_results = state.get("api_results") or []
    compliance_findings = state.get("compliance_findings") or []
    triage_prompt = f"""
    You are the QA-Pilot Triage Synthesizer. Generate a standalone, runnable Pytest regression file
    covering these verified findings:
    - Healed UI Selectors: {state.get('healed_selectors')}
    - API Execution Results (observed endpoints and responses): {json.dumps(api_results, indent=2)}
    - Compliance Findings (detected PII patterns): {json.dumps(compliance_findings, indent=2)}
    - Isolated API Crash Field: {state.get('isolated_crash_field')}
    - API Findings: {state.get('api_findings')}

    Requirements:
    - Import os and set BASE_URL = os.getenv("TARGET_APP_URL", {json.dumps(active_target_url)}).rstrip("/")
    - Assert only endpoints, status codes, and PII patterns present in the run context above.
    - Add PII assertions only for patterns explicitly present in Compliance Findings; omit all PII tests
      when that list is empty. Do not add placeholder email, SSN, credit-card, or other generic PII checks.
    - Do not guess endpoint paths, expected responses, or localhost ports.

    Return ONLY clean Python pytest code.
    """
    regression_code = strip_markdown_fence(llm_pro.invoke(triage_prompt).text).strip()
    findings = state.get("findings", [])
    api_failures = [
        result
        for result in state.get("api_results", [])
        if result.get("status_code") is not None and result["status_code"] >= 500
    ]
    compliance_summary = (
        f"Compliance audit completed with {len(findings)} finding(s) and "
        f"{len(api_failures)} API server error(s): "
        + ", ".join(
            f"{result['endpoint']} returned {result['status_code']} ({result['severity']} severity)"
            for result in api_failures
        )
        if findings or api_failures
        else "Compliance audit completed with no reported findings or API server errors."
    )
    return {
        "regression_script": regression_code,
        "compliance_summary": compliance_summary,
        "triage_completed": True,
        "audit_status": "complete",
        "logs": [
            f"Triage completed; generated regression test script ({len(regression_code)} characters)."
        ],
    }