from pathlib import Path

from qa_pilot.tools import (
    audit_csv_dataset,
    audit_text_for_pii,
    is_valid_button_selector,
)


def test_audit_detects_unmasked_ssn_and_redacts_sample():
    sample_payload = '{"user_id": 101, "ssn": "123-45-6789"}'
    violations = audit_text_for_pii(sample_payload, source_label="GET /api/users")

    assert len(violations) == 1
    assert "US_SSN" in violations[0]
    assert "GET /api/users" in violations[0]
    # Ensure the raw SSN is masked in the violation log
    assert "123-45-6789" not in violations[0]
    assert "123***89" in violations[0]


def test_audit_detects_multiple_pii_types():
    html_snippet = "Contact: amina.tariq@example-qa.org | Phone: +1-555-014-8821"
    violations = audit_text_for_pii(html_snippet, source_label="HTML Portal")

    joined = " ".join(violations)
    assert len(violations) == 2
    assert "EMAIL" in joined
    assert "PHONE_US" in joined


def test_audit_passes_clean_masked_payload():
    clean_payload = '{"status": "accepted", "masked_ssn": "***-**-6789", "user": "Amina"}'
    violations = audit_text_for_pii(clean_payload, source_label="payload")

    assert violations == []


def test_cnic_is_reported_as_cnic_not_credit_card():
    violations = audit_text_for_pii('{"cnic": "61101-1234567-1"}')

    assert len(violations) == 1
    assert "[PII VIOLATION - CNIC]" in violations[0]
    assert "CREDIT_CARD" not in violations[0]


def test_healed_selector_must_be_a_unique_button_id():
    html = (
        '<button id="submit-btn">Submit</button>'
        '<div id="container"></div>'
        '<button id="duplicate"></button><a id="duplicate"></a>'
    )

    assert is_valid_button_selector("#submit-btn", html)
    assert not is_valid_button_selector("#container", html)
    assert not is_valid_button_selector("#duplicate", html)
    assert not is_valid_button_selector("#submit-btn, body", html)
    assert not is_valid_button_selector("button", html)


def test_csv_audit_finds_dirty_fields_without_misclassifying_valid_row(tmp_path):
    csv_path = tmp_path / "users.csv"
    csv_path.write_text(
        "user_id,email,cnic,age\n"
        "101,valid@example.com,61101-1111111-1,28\n"
        "102,invalid-email-format,bad-cnic,-5\n",
        encoding="utf-8",
    )

    findings = audit_csv_dataset(str(csv_path))
    data_quality_findings = [
        finding for finding in findings if finding.startswith("[CSV DATA QUALITY]")
    ]

    assert len(data_quality_findings) == 3
    assert any("row 2, column 'email'" in finding for finding in data_quality_findings)
    assert any("row 2, column 'cnic'" in finding for finding in data_quality_findings)
    assert any("row 2, column 'age'" in finding for finding in data_quality_findings)
    assert not any("row 1" in finding for finding in data_quality_findings)
    assert not any(
        "[PII VIOLATION - CREDIT_CARD]" in finding and "row 1" in finding
        for finding in findings
    )
    assert any("[PII VIOLATION - CNIC]" in finding and "row 1" in finding for finding in findings)


def test_csv_audit_messages_use_project_relative_path():
    csv_path = Path(__file__).resolve().parents[1] / "target_app" / "sample_users.csv"

    findings = audit_csv_dataset(str(csv_path))

    assert any("target_app/sample_users.csv" in finding for finding in findings)
    assert all(str(csv_path) not in finding for finding in findings)
    