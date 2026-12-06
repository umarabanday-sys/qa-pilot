import pytest
from fastapi import HTTPException

from backend.security import verify_api_token


def test_api_auth_requires_a_configured_long_token(monkeypatch):
    monkeypatch.delenv("API_ACCESS_TOKEN", raising=False)

    with pytest.raises(HTTPException) as exc_info:
        verify_api_token("Bearer " + "x" * 43)

    assert exc_info.value.status_code == 503


def test_api_auth_rejects_short_configured_token(monkeypatch):
    monkeypatch.setenv("API_ACCESS_TOKEN", "short-token")

    with pytest.raises(HTTPException) as exc_info:
        verify_api_token("Bearer short-token")

    assert exc_info.value.status_code == 503


def test_api_auth_requires_bearer_header(monkeypatch):
    monkeypatch.setenv("API_ACCESS_TOKEN", "x" * 43)

    with pytest.raises(HTTPException) as exc_info:
        verify_api_token(None)

    assert exc_info.value.status_code == 401


def test_api_auth_rejects_invalid_token(monkeypatch):
    monkeypatch.setenv("API_ACCESS_TOKEN", "x" * 43)

    with pytest.raises(HTTPException) as exc_info:
        verify_api_token("Bearer " + "y" * 43)

    assert exc_info.value.status_code == 403


def test_api_auth_accepts_configured_token(monkeypatch):
    token = "x" * 43
    monkeypatch.setenv("API_ACCESS_TOKEN", token)

    assert verify_api_token(f"Bearer {token}") == token
