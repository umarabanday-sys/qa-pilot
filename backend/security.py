import os
import re
from secrets import compare_digest
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

from fastapi import Header, HTTPException, status

MIN_API_TOKEN_LENGTH = 43
PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ALLOWED_TARGET_URLS = (
    "http://target_app:8000",
    "http://127.0.0.1:8000",
    "http://localhost:8000",
)
DEFAULT_ALLOWED_CSV_PATHS = ("target_app/sample_users.csv",)


def _resolve_project_csv(relative: str) -> Path:
    path = (PROJECT_ROOT / relative).resolve()
    try:
        path.relative_to(PROJECT_ROOT)
    except ValueError as exc:
        raise ValueError("CSV paths must resolve inside the project.") from exc
    return path


def _http_origin(value: str) -> tuple[str, str, int]:
    parsed = urlsplit(value.strip())
    if (
        parsed.scheme.lower() not in ("http", "https")
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Target URLs must be allowlisted HTTP(S) origins.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Target URL has an invalid port.") from exc
    if port is None:
        port = 443 if parsed.scheme.lower() == "https" else 80
    if not 1 <= port <= 65535:
        raise ValueError("Target URL has an invalid port.")
    return parsed.scheme.lower(), parsed.hostname.lower(), port


def _allowed_target_origins() -> set[tuple[str, str, int]]:
    configured = os.getenv("ALLOWED_TARGET_URLS")
    values = (
        configured.split(",")
        if configured is not None
        else DEFAULT_ALLOWED_TARGET_URLS
    )
    try:
        return {_http_origin(value) for value in values if value.strip()}
    except ValueError as exc:
        raise RuntimeError("ALLOWED_TARGET_URLS contains an invalid origin.") from exc


def validate_target_url(value: str) -> str:
    """Accept only configured HTTP(S) origins, with no arbitrary paths or credentials."""
    origin = _http_origin(value)
    if origin not in _allowed_target_origins():
        raise ValueError("target_url must use an allowlisted HTTP(S) origin.")
    parsed = urlsplit(value.strip())
    return f"{parsed.scheme.lower()}://{parsed.netloc}".rstrip("/")


def _allowed_csv_files() -> set[Path]:
    configured = os.getenv("ALLOWED_CSV_PATHS")
    values = (
        configured.split(",")
        if configured is not None
        else DEFAULT_ALLOWED_CSV_PATHS
    )
    allowed = set()
    for value in values:
        relative = value.strip().replace("\\", "/")
        if (
            not relative
            or relative.startswith("/")
            or re.match(r"^[A-Za-z]:", relative)
            or ".." in Path(relative).parts
        ):
            raise RuntimeError("ALLOWED_CSV_PATHS must contain relative project paths.")
        path = _resolve_project_csv(relative)
        if path.suffix.lower() != ".csv" or not path.is_file():
            raise RuntimeError("ALLOWED_CSV_PATHS must reference existing CSV files.")
        allowed.add(path)
    return allowed


def validate_csv_path(value: str) -> str:
    """Accept only existing, explicitly allowlisted CSV files within the project."""
    relative = value.strip().replace("\\", "/")
    if (
        not relative
        or relative.startswith("/")
        or re.match(r"^[A-Za-z]:", relative)
        or ".." in Path(relative).parts
    ):
        raise ValueError("csv_path must be a relative path to an allowlisted CSV file.")
    path = _resolve_project_csv(relative)
    if path.suffix.lower() != ".csv" or path not in _allowed_csv_files():
        raise ValueError("csv_path must reference an allowlisted CSV file.")
    return str(path)


def verify_api_token(authorization: Optional[str] = Header(None)) -> str:
    """Enforces Bearer authentication with an explicitly configured secret."""
    expected_token = os.getenv("API_ACCESS_TOKEN", "").strip()
    if len(expected_token) < MIN_API_TOKEN_LENGTH:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "Backend authentication requires an API_ACCESS_TOKEN of at least "
                f"{MIN_API_TOKEN_LENGTH} characters. Generate a unique token."
            ),
        )
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Authorization header. Expected 'Bearer <token>'.",
        )
    token = authorization.split(" ", 1)[1].strip()
    if not compare_digest(token, expected_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid API access token.",
        )
    return token
