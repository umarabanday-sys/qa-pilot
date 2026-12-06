import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("GOOGLE_API_KEY", "test-dummy-key-for-pytest")
os.environ["LANGCHAIN_TRACING_V2"] = "false"

from backend.main import app
from backend.security import validate_csv_path, validate_target_url


def test_target_url_accepts_allowlisted_target_origin_and_normalizes_slash():
    assert validate_target_url("http://target_app:8000/") == "http://target_app:8000"


@pytest.mark.parametrize(
    "target_url",
    [
        "http://127.0.0.1:8001",
        "http://169.254.169.254",
        "http://target_app.evil:8000",
        "http://user:pass@target_app:8000",
        "http://target_app:8000/private",
        "http://target_app:8000/?query=1",
    ],
)
def test_target_url_rejects_non_allowlisted_destinations(target_url):
    with pytest.raises(ValueError):
        validate_target_url(target_url)


def test_target_url_uses_explicit_configured_allowlist(monkeypatch):
    monkeypatch.setenv("ALLOWED_TARGET_URLS", "https://qa.example.test")

    assert validate_target_url("https://qa.example.test") == "https://qa.example.test"
    with pytest.raises(ValueError):
        validate_target_url("http://target_app:8000")


def test_csv_path_accepts_only_configured_project_csv():
    assert validate_csv_path("target_app/sample_users.csv") == str(
        (Path(__file__).resolve().parents[1] / "target_app" / "sample_users.csv").resolve()
    )


@pytest.mark.parametrize(
    "csv_path",
    [
        "..\\README.md",
        "backend/main.py",
        str(Path(__file__).resolve()),
        "target_app\\..\\README.md",
    ],
)
def test_csv_path_rejects_unallowlisted_or_traversal_paths(csv_path):
    with pytest.raises(ValueError):
        validate_csv_path(csv_path)


def test_csv_path_uses_explicit_configured_allowlist(monkeypatch, tmp_path):
    allowed_csv = tmp_path / "custom.csv"
    allowed_csv.write_text("id\n1\n", encoding="utf-8")
    monkeypatch.setattr("backend.security.PROJECT_ROOT", tmp_path)
    monkeypatch.setenv("ALLOWED_CSV_PATHS", "custom.csv")

    assert validate_csv_path("custom.csv") == str(allowed_csv.resolve())
    with pytest.raises(ValueError):
        validate_csv_path("unlisted.csv")


def test_backend_does_not_allow_cross_origin_browser_requests():
    response = TestClient(app).get(
        "/health",
        headers={"Origin": "http://evil.example"},
    )

    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers
