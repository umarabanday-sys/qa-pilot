from pathlib import Path

import pytest
from pydantic import ValidationError

from backend.schemas import RunAuditRequest


def test_run_request_defaults_are_allowlisted():
    request = RunAuditRequest()

    assert request.target_url == "http://127.0.0.1:8000"
    assert request.csv_path == str(
        (Path(__file__).resolve().parents[1] / "target_app" / "sample_users.csv").resolve()
    )


def test_run_request_rejects_unallowlisted_url_and_file():
    with pytest.raises(ValidationError):
        RunAuditRequest(target_url="http://169.254.169.254")

    with pytest.raises(ValidationError):
        RunAuditRequest(csv_path="../../Windows/win.ini")


def test_run_request_defaults_must_also_match_custom_allowlists(monkeypatch, tmp_path):
    (tmp_path / "custom.csv").write_text("id\n1\n", encoding="utf-8")
    monkeypatch.setattr("backend.security.PROJECT_ROOT", tmp_path)
    monkeypatch.setenv("ALLOWED_TARGET_URLS", "https://qa.example.test")
    monkeypatch.setenv("ALLOWED_CSV_PATHS", "custom.csv")

    with pytest.raises(ValidationError):
        RunAuditRequest()
