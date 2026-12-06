import calendar
import os
from datetime import date, datetime, timedelta, timezone
from urllib.parse import quote

import requests
import streamlit as st
from dotenv import load_dotenv

load_dotenv()

BACKEND_URL = os.getenv("BACKEND_URL", "http://127.0.0.1:8001")
DEFAULT_TOKEN = os.getenv("API_ACCESS_TOKEN", "")
AUDIT_SCOPE_CODES = {
    "Full compliance and API check": "full_compliance_and_api",
    "Check only for personal data leaks": "pii_leak_audit_only",
    "Check API response format": "api_schema_validation",
}

st.set_page_config(
    page_title="QA-Pilot | Autonomous Compliance & QA",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ QA-Pilot")
st.write("Autonomous Synthetic Test & Compliance Agent")
st.write("Automated checks for privacy, APIs, and the user interface, with optional human review.")

# Session state initialization
if "audit_result" not in st.session_state:
    st.session_state.audit_result = None
if "hitl_audit_lookup" not in st.session_state:
    st.session_state.hitl_audit_lookup = None
if "hitl_audit_export" not in st.session_state:
    st.session_state.hitl_audit_export = None
if "pending_review_decision" not in st.session_state:
    st.session_state.pending_review_decision = None


def audit_period_bounds(period: str, selected_date: date) -> tuple[date, date]:
    if period == "Weekly":
        start_date = selected_date - timedelta(days=selected_date.weekday())
        return start_date, start_date + timedelta(days=6)

    quarter_start_month = ((selected_date.month - 1) // 3) * 3 + 1
    start_date = date(selected_date.year, quarter_start_month, 1)
    end_month = quarter_start_month + 2
    end_date = date(
        selected_date.year,
        end_month,
        calendar.monthrange(selected_date.year, end_month)[1],
    )
    return start_date, end_date


def format_hitl_audit_export(
    records: list[dict], period: str, start_date: date, end_date: date
) -> str:
    def single_line(value: object) -> str:
        return str(value).replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\\n")

    lines = [
        "Human review audit log",
        f"Period: {period} ({start_date.isoformat()} through {end_date.isoformat()}, UTC)",
        f"Generated at (UTC): {datetime.now(timezone.utc).isoformat()}",
        f"Records: {len(records)}",
        "",
    ]
    if not records:
        lines.append("No human review decisions were recorded for this period.")
        return "\n".join(lines) + "\n"

    for record in records:
        lines.extend(
            [
                "---",
                f"Run ID: {single_line(record['thread_id'])}",
                f"Target URL: {single_line(record['target_url'])}",
                f"Decision: {single_line(record['decision']).upper()}",
                f"Decision time (UTC): {single_line(record['decision_at_utc'])}",
                f"Reviewer: {single_line(record['reviewer_identity'])}",
                f"Rationale: {single_line(record['rationale']) or 'Not provided'}",
                "Critical findings:",
            ]
        )
        findings = record.get("critical_findings", [])
        if findings:
            lines.extend(
                f"- {single_line(item['category'])}: {single_line(item['description'])}"
                for item in findings
            )
        else:
            lines.append("- None")
        lines.append("")
    return "\n".join(lines)


def format_decision_time(value: str) -> str:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return value
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    utc_time = parsed.astimezone(timezone.utc)
    return f"{utc_time.day} {utc_time.strftime('%b %Y, %H:%M')} UTC"


def format_api_result_rows(results: list[dict]) -> list[dict[str, str]]:
    rows = []
    for api_result in results:
        details = []
        severity = str(api_result.get("severity") or "").lower()
        if severity not in ("", "info", "low"):
            details.append(f"Severity: {severity}")
        attempts = api_result.get("attempts")
        if attempts is not None:
            details.append(f"Attempts: {attempts}")
        if api_result.get("error"):
            details.append(str(api_result["error"]))
        passed = api_result.get("passed")
        rows.append(
            {
                "Endpoint": str(api_result.get("endpoint", "API check")),
                "Status": (
                    f"HTTP {api_result['status_code']}"
                    if api_result.get("status_code") is not None
                    else "No response"
                ),
                "Result": "✅ Pass" if passed is True else "❌ Fail" if passed is False else "—",
                "Details": "; ".join(details) or "—",
            }
        )
    return rows


def format_rule_result_rows(results: list[dict]) -> list[dict[str, str]]:
    return [
        {
            "Rule check": str(result.get("test", "Order rule check")),
            "Result": (
                "✅ Pass"
                if result.get("passed") is True
                else "❌ Fail"
                if result.get("passed") is False
                else "—"
            ),
            "Details": str(result.get("details") or "—"),
        }
        for result in results
    ]


def display_hitl_audit_record(
    record: dict, heading: str, *, show_findings: bool = True
) -> None:
    st.markdown(f"**{heading}**")
    st.write(f"Run ID: {record['thread_id']}")
    st.write(f"Target app: {record['target_url']}")
    st.write(f"Decision: {record['decision'].title()}")
    st.write(f"Decision time: {format_decision_time(record['decision_at_utc'])}")
    st.text(f"Reviewer: {record['reviewer_identity']} (self-reported)")
    st.write(f"Rationale: {record['rationale'] or 'Not provided'}")
    critical_findings = record.get("critical_findings", [])
    if show_findings:
        pii_findings = [
            finding
            for finding in critical_findings
            if str(finding.get("category", "")).upper() == "PII"
        ]
        other_findings = [finding for finding in critical_findings if finding not in pii_findings]
        st.markdown("**Critical findings at decision time:**")
        if pii_findings:
            st.text(f"{len(pii_findings)} personal-data exposure(s)")
            st.text("\n".join(item["description"] for item in pii_findings))
        for finding in other_findings:
            st.text(f"{finding['category']}: {finding['description']}")
        if not critical_findings:
            st.write("None")
    else:
        st.caption("Critical findings are listed in the Findings tab.")
    st.caption(
        "Reviewer identity is self-reported; the shared API token does not "
        "verify individual identities."
    )


@st.dialog("Confirm your decision", dismissible=False)
def confirm_review_decision() -> None:
    pending = st.session_state.pending_review_decision
    if not pending:
        return

    decision_label = "approve" if pending["approved"] else "reject"
    st.write(
        f"You are about to **{decision_label}** this run. "
        "This is recorded and can't be changed."
    )
    confirm_col, cancel_col = st.columns(2)
    if confirm_col.button("Confirm", type="primary", width="stretch"):
        with st.spinner("Recording decision and resuming workflow..."):
            try:
                resume_resp = requests.post(
                    f"{backend_url}/api/v1/resume",
                    json=pending,
                    headers=headers,
                    timeout=60,
                )
                if resume_resp.status_code == 200:
                    st.session_state.audit_result = resume_resp.json()
                    st.session_state.pending_review_decision = None
                    st.toast("Decision recorded")
                    st.rerun()
                else:
                    st.error(
                        f"Failed to submit the reviewer decision "
                        f"({resume_resp.status_code}): {resume_resp.text}"
                    )
            except requests.RequestException as err:
                st.error(f"Could not submit the reviewer decision: {err}")
    elif cancel_col.button("Cancel", width="stretch"):
        st.session_state.pending_review_decision = None
        st.rerun()

# --- Sidebar Configuration ---
with st.sidebar:
    st.header("⚙️ Audit settings")
    backend_url = st.text_input(
        "FastAPI Backend URL",
        value=BACKEND_URL,
        help="Where QA-Pilot's API server runs.",
    )
    api_token = st.text_input("API Bearer Token", value=DEFAULT_TOKEN, type="password")
    target_url = st.text_input(
        "Target Portal URL",
        value=os.getenv("TARGET_APP_URL", "http://target_app:8000"),
        help="The app URL you want to test.",
    )
    selected_audit_scope = st.selectbox(
        "Checks to run",
        list(AUDIT_SCOPE_CODES),
    )
    test_scope = AUDIT_SCOPE_CODES[selected_audit_scope]
    require_hitl = st.toggle("Require human review before sign-off", value=True)
    st.write(
        "A reviewer checks the findings before results are finalized."
        if require_hitl
        else "Results are finalized automatically."
    )

    run_clicked = st.button("Start audit", type="primary", width="stretch")

    st.divider()
    with st.expander("How it works (6 steps)", expanded=False):
        st.markdown(
            "1. **Planner**: builds the audit plan\n"
            "2. **Data checker**: checks the CSV and creates test orders\n"
            "3. **Rule tester**: tests the order rules with sample cases\n"
            "4. **API tester**: checks app responses, looks for personal data, and finds failures\n"
            "5. **Page tester**: checks the app in a browser and identifies buttons that need fixing\n"
            "6. **Reporter**: summarizes findings and creates checks to catch the same issues on future runs"
        )

headers = {"Authorization": f"Bearer {api_token}", "Content-Type": "application/json"}

# Restore the active run after a page refresh from its shareable URL parameter.
query_run_id = st.query_params.get("run_id")
current_run_id = (st.session_state.audit_result or {}).get("thread_id")
if query_run_id and query_run_id != current_run_id and not run_clicked:
    try:
        run_resp = requests.get(
            f"{backend_url}/api/v1/run/{quote(query_run_id, safe='')}",
            headers=headers,
            timeout=15,
        )
        if run_resp.status_code == 200:
            st.session_state.audit_result = run_resp.json()
        else:
            st.error(f"Could not restore run {query_run_id}: {run_resp.text}")
    except requests.RequestException as err:
        st.error(f"Could not restore run {query_run_id}: {err}")

# --- Trigger New Run ---
if run_clicked:
    if not api_token.strip():
        st.error("API_ACCESS_TOKEN is required. Set it in .env or enter it in the sidebar.")
    else:
        with st.spinner("Running the automated checks..."):
            try:
                resp = requests.post(
                    f"{backend_url}/api/v1/run",
                    json={
                        "target_url": target_url,
                        "require_hitl": require_hitl,
                        "test_scope": test_scope,
                    },
                    headers=headers,
                    timeout=120,
                )
                if resp.status_code == 200:
                    st.session_state.audit_result = resp.json()
                    st.query_params["run_id"] = st.session_state.audit_result["thread_id"]
                else:
                    st.error(f"Backend Error ({resp.status_code}): {resp.text}")
            except requests.RequestException as err:
                st.error(f"Could not connect to FastAPI backend at {backend_url}: {err}")

# --- Render Results & HITL Controls ---
result = st.session_state.audit_result

if not result:
    st.info("Enter the app you want to test in the sidebar, then click **Start audit**.")
else:
    state_data = result.get("state", {})
    status = result.get("status", "unknown")
    logs = state_data.get("logs", [])
    critical_findings = result.get("critical_findings", [])
    api_results = state_data.get("api_results", [])
    unit_test_results = state_data.get("unit_test_results", [])
    data_findings = state_data.get("data_findings", [])
    csv_findings = [
        finding
        for finding in data_findings
        if finding.startswith(("[CSV DATA QUALITY]", "[CSV AUDIT ERROR]"))
    ]
    csv_quality_count = sum(
        finding.startswith("[CSV DATA QUALITY]") for finding in csv_findings
    )
    other_data_warnings = [
        finding
        for finding in data_findings
        if finding not in csv_findings
        and not finding.startswith("[PII VIOLATION")
        and not finding.startswith("Unit test failed:")
    ]
    api_warnings = []
    for api_result in api_results:
        if api_result.get("passed") is not False:
            continue
        status_code = api_result.get("status_code")
        severity = str(api_result.get("severity") or "").lower()
        if severity == "high" or (
            isinstance(status_code, int) and status_code >= 500
        ):
            continue
        status_text = f"HTTP {status_code}" if status_code is not None else "no response"
        warning = f"{api_result.get('endpoint', 'API check')} returned {status_text}."
        if api_result.get("error"):
            warning += f" {api_result['error']}"
        api_warnings.append(warning)
    warnings = list(dict.fromkeys(csv_findings + other_data_warnings + api_warnings))
    checks_passed = sum(
        check.get("passed") is True for check in api_results + unit_test_results
    )
    if str(state_data.get("ui_status") or "").startswith("PASSED"):
        checks_passed += 1
    triage_completed = (
        state_data.get("triage_completed") is True
        or state_data.get("audit_status") == "complete"
    )

    col1, col2, col3, col4 = st.columns([2, 2, 1, 1])
    col1.caption("Run ID")
    col1.code(result.get("thread_id", "N/A"), language=None)
    pipeline_status = {
        "awaiting_hitl": "⏸️ Awaiting review",
        "rejected": "❌ Rejected",
        "completed": "✅ Completed",
    }.get(status, status)
    col2.caption("Status")
    col2.markdown(f"**{pipeline_status}**")
    col3.metric("Time", f"{float(result.get('execution_time_sec') or 0):.1f}s")
    col4.metric("Steps", len(logs))

    st.divider()
    critical_count = len(critical_findings)
    warning_count = len(warnings)
    critical_label = "finding" if critical_count == 1 else "findings"
    warning_label = "warning" if warning_count == 1 else "warnings"
    st.write(
        f"Audit summary: {critical_count} critical {critical_label}, "
        f"{warning_count} {warning_label}, {checks_passed} checks passed."
    )
    critical_col, warning_col, passed_col = st.columns(3)
    critical_col.metric("Critical", critical_count)
    warning_col.metric("Warnings", warning_count)
    passed_col.metric("Checks passed", checks_passed)
    st.divider()

    if status == "rejected":
        st.error(
            "Run rejected. No final report or follow-up checks were created.",
            title="Review decision recorded",
        )
    elif (
        status == "completed"
        and (result.get("hitl_audit") or {}).get("decision") == "approved"
    ):
        st.success(
            "Run approved. Final results are ready.",
            title="Review decision recorded",
        )
    elif status == "awaiting_hitl":
        with st.container(border=True):
            st.warning(
                "Review the findings and record your decision.",
                title="Human review required",
            )
            if critical_findings:
                st.markdown("**Critical findings at this decision point:**")
                for finding in critical_findings:
                    st.error(f"{finding['category']}: {finding['description']}")

            with st.form("hitl_approval_form"):
                reviewer_identity = st.text_input(
                    "Reviewer name or email (self-reported)",
                    max_chars=120,
                )
                reviewer_notes = st.text_area(
                    "Reviewer rationale",
                    placeholder="Explain the decision, especially if approving with critical findings.",
                    max_chars=2000,
                )
                btn_col1, btn_col2 = st.columns(2)
                approve_btn = btn_col1.form_submit_button("✅ Approve & Complete Release", type="primary", width="stretch")
                reject_btn = btn_col2.form_submit_button(":red[Reject]", width="stretch")

            if approve_btn or reject_btn:
                validation_error = None
                if not reviewer_identity.strip():
                    validation_error = "Enter your name or email before submitting a decision."
                elif reject_btn and not reviewer_notes.strip():
                    validation_error = "A rationale is required to reject a run."
                elif approve_btn and critical_findings and not reviewer_notes.strip():
                    validation_error = (
                        "A rationale is required to approve while critical findings remain."
                    )

                if validation_error:
                    st.error(validation_error)
                else:
                    st.session_state.pending_review_decision = {
                        "thread_id": result["thread_id"],
                        "approved": bool(approve_btn),
                        "reviewer_identity": reviewer_identity.strip(),
                        "reviewer_notes": reviewer_notes.strip(),
                    }

    if st.session_state.pending_review_decision:
        confirm_review_decision()

    findings_tab, checks_tab, run_log_tab, raw_json_tab = st.tabs(
        ["Findings", "API & rule checks", "Run log", "Raw JSON"]
    )

    with findings_tab:
        st.subheader("Compliance & QA findings")
        if triage_completed and state_data.get("compliance_summary"):
            st.write(state_data["compliance_summary"])

        st.markdown("**Critical findings**")
        pii_findings = [
            finding
            for finding in critical_findings
            if str(finding.get("category", "")).upper() == "PII"
        ]
        other_critical_findings = [
            finding for finding in critical_findings if finding not in pii_findings
        ]
        if pii_findings:
            pii_types = set()
            for finding in pii_findings:
                description = finding["description"]
                marker = "[PII VIOLATION - "
                if marker in description and "]" in description:
                    pii_type = description.split(marker, 1)[1].split("]", 1)[0]
                    pii_types.add(
                        "CNIC" if pii_type == "CNIC" else pii_type.replace("_", " ").lower()
                    )
            pii_type_summary = f" ({', '.join(sorted(pii_types))})" if pii_types else ""
            st.error(
                f"🔒 {len(pii_findings)} personal-data exposure(s){pii_type_summary}"
            )
            with st.expander("Show details"):
                for finding in pii_findings:
                    st.text(finding["description"])
        if other_critical_findings:
            for finding in other_critical_findings:
                st.error(f"{finding['category']}: {finding['description']}")
        elif not pii_findings:
            st.success("No critical findings.")

        st.markdown("**Warnings**")
        non_csv_warnings = [finding for finding in warnings if finding not in csv_findings]
        for warning in non_csv_warnings:
            st.warning(warning)
        if csv_findings:
            csv_filename = os.path.basename(state_data.get("csv_path") or "sample_users.csv")
            if csv_quality_count:
                issue_word = "issue" if csv_quality_count == 1 else "issues"
                csv_expander_label = (
                    f"{csv_quality_count} data-quality {issue_word} in {csv_filename}"
                )
            else:
                csv_expander_label = f"CSV audit notes for {csv_filename}"
            with st.expander(csv_expander_label):
                for warning in csv_findings:
                    st.warning(warning)
        elif not non_csv_warnings:
            st.success("No warnings.")

    with checks_tab:
        if api_results:
            st.subheader("API check results")
            st.dataframe(
                format_api_result_rows(api_results),
                hide_index=True,
                width="stretch",
                row_height=64,
                column_config={
                    "Endpoint": st.column_config.TextColumn(width="large"),
                    "Status": st.column_config.TextColumn(width="small"),
                    "Result": st.column_config.TextColumn(width="small"),
                    "Details": st.column_config.TextColumn(width="large"),
                },
                alt="API check results, status, and details",
            )

        if unit_test_results:
            st.subheader("Order rule check results")
            st.dataframe(
                format_rule_result_rows(unit_test_results),
                hide_index=True,
                width="stretch",
                row_height=64,
                column_config={
                    "Rule check": st.column_config.TextColumn(width="medium"),
                    "Result": st.column_config.TextColumn(width="small"),
                    "Details": st.column_config.TextColumn(width="large"),
                },
                alt="Order rule check results and details",
            )

        if state_data.get("regression_script"):
            st.subheader("Repeatable check for future runs")
            st.code(state_data["regression_script"], language="python")

    with run_log_tab:
        st.subheader("Run progress")
        for idx, entry in enumerate(logs, start=1):
            st.text(f"Step {idx} — {entry}")

    with raw_json_tab:
        st.json(state_data)

    if status in {"completed", "rejected"}:
        if st.button("Start a new audit", type="primary"):
            st.session_state.audit_result = None
            if "run_id" in st.query_params:
                del st.query_params["run_id"]
            st.rerun()

st.write("Look up a saved review decision or download a weekly or quarterly audit log.")
with st.expander(
    "Human review records and audit exports",
    expanded=False,
    on_change="rerun",
    key="human_review_audit_expander",
) as audit_section:
    if result and result.get("hitl_audit"):
        display_hitl_audit_record(
            result["hitl_audit"],
            "Current run decision",
            show_findings=False,
        )

    st.subheader("Look up a saved decision")
    with st.form("hitl_audit_lookup_form"):
        audit_lookup_thread_id = st.text_input(
            "Run ID",
            value=(result or {}).get("thread_id", ""),
            placeholder="qa-1234abcd",
            max_chars=64,
            key=f"audit_lookup_thread_id_{(result or {}).get('thread_id', 'none')}",
        )
        audit_lookup_clicked = st.form_submit_button("Look up decision")

    if audit_lookup_clicked:
        st.session_state.hitl_audit_lookup = None
        thread_id = audit_lookup_thread_id.strip()
        if not thread_id:
            st.error("Enter a run ID to look up its review decision.")
        else:
            try:
                audit_resp = requests.get(
                    f"{backend_url}/api/v1/hitl-audit/{quote(thread_id, safe='')}",
                    headers=headers,
                    timeout=15,
                )
                if audit_resp.status_code == 200:
                    st.session_state.hitl_audit_lookup = audit_resp.json()
                else:
                    st.error(
                        f"Audit lookup failed ({audit_resp.status_code}): {audit_resp.text}"
                    )
            except requests.RequestException as err:
                st.error(f"Could not retrieve the audit record: {err}")

    if (
        st.session_state.hitl_audit_lookup
        and st.session_state.hitl_audit_lookup.get("thread_id")
        != (result or {}).get("thread_id")
    ):
        display_hitl_audit_record(
            st.session_state.hitl_audit_lookup,
            "Retrieved decision",
        )

    if audit_section.open:
        st.divider()
        st.subheader("Export decisions by period")
        export_period = st.selectbox(
            "Period",
            ["Weekly", "Quarterly"],
            key="hitl_export_period",
        )
        selected_date = st.date_input(
            "Choose a date in the period",
            value=datetime.now(timezone.utc).date(),
            key="hitl_export_date",
        )
        period_start, period_end = audit_period_bounds(export_period, selected_date)
        st.caption(
            f"Calendar period in UTC: {period_start.isoformat()} to {period_end.isoformat()}"
        )
        export_selection = (
            backend_url,
            period_start.isoformat(),
            period_end.isoformat(),
        )
        audit_export = st.session_state.hitl_audit_export
        if not audit_export or audit_export.get("selection") != export_selection:
            st.session_state.hitl_audit_export = None
            try:
                export_resp = requests.get(
                    f"{backend_url}/api/v1/hitl-audit",
                    params={
                        "start_date": period_start.isoformat(),
                        "end_date": period_end.isoformat(),
                    },
                    headers=headers,
                    timeout=30,
                )
                if export_resp.status_code == 200:
                    records = export_resp.json()
                    quarter = (selected_date.month - 1) // 3 + 1
                    if export_period == "Weekly":
                        filename = (
                            f"human-review-audit-week-{period_start.isoformat()}-"
                            f"{period_end.isoformat()}.txt"
                        )
                    else:
                        filename = f"human-review-audit-{selected_date.year}-Q{quarter}.txt"
                    st.session_state.hitl_audit_export = {
                        "selection": export_selection,
                        "filename": filename,
                        "record_count": len(records),
                        "text": format_hitl_audit_export(
                            records, export_period, period_start, period_end
                        ),
                    }
                    audit_export = st.session_state.hitl_audit_export
                else:
                    st.error(
                        f"Audit export failed ({export_resp.status_code}): {export_resp.text}"
                    )
            except requests.RequestException as err:
                st.error(f"Could not retrieve audit records: {err}")

        if audit_export:
            st.caption(f"{audit_export['record_count']} audit record(s) in this period.")
            st.download_button(
                "Download .txt",
                data=audit_export["text"],
                file_name=audit_export["filename"],
                mime="text/plain",
                width="content",
                on_click="ignore",
            )