import csv
import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List

from playwright.sync_api import sync_playwright

CNIC_PATTERN = re.compile(r"\b\d{5}-\d{7}-\d\b")
EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PROJECT_ROOT = Path(__file__).resolve().parents[1]

PII_PATTERNS = {
    "US_SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "EMAIL": EMAIL_PATTERN,
    "PHONE_US": re.compile(r"\+1-\d{3}-\d{3}-\d{4}\b"),
    "CNIC": CNIC_PATTERN,
    "CREDIT_CARD": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
}


class _ElementIdParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags_by_id: Dict[str, List[str]] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        element_id = dict(attrs).get("id")
        if element_id:
            self.tags_by_id.setdefault(element_id, []).append(tag.lower())

    def handle_startendtag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        self.handle_starttag(tag, attrs)


def is_valid_button_selector(selector: str, html: str) -> bool:
    """Accept only a simple CSS ID uniquely assigned to a button in the page HTML."""
    match = re.fullmatch(r"#([A-Za-z_][A-Za-z0-9_-]{0,127})", selector)
    if not match:
        return False

    parser = _ElementIdParser()
    parser.feed(html)
    return parser.tags_by_id.get(match.group(1)) == ["button"]


def audit_text_for_pii(text: str, source_label: str = "payload") -> List[str]:
    """Deterministically scans raw API JSON or rendered HTML text for unmasked PII."""
    violations: List[str] = []
    for pii_type, pattern in PII_PATTERNS.items():
        scan_text = CNIC_PATTERN.sub("", text) if pii_type == "CREDIT_CARD" else text
        matches = pattern.findall(scan_text)
        if matches:
            sample = matches[0]
            redacted = f"{sample[:3]}***{sample[-2:]}" if len(sample) > 5 else "***"
            violations.append(
                f"[PII VIOLATION - {pii_type}] Found {len(matches)} unmasked occurrence(s) in {source_label} (sample: {redacted})."
            )
    return violations


def audit_csv_dataset(csv_path: str) -> List[str]:
    """Checks known user fields for invalid values and scans rows for unmasked PII."""
    violations: List[str] = []
    source_path = Path(csv_path)
    if not source_path.is_absolute():
        source_path = PROJECT_ROOT / source_path
    try:
        display_path = source_path.resolve().relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        display_path = source_path.name

    try:
        with open(csv_path, mode="r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            for row_idx, row in enumerate(reader, start=1):
                source = f"{display_path} (row {row_idx})"
                for column, value in row.items():
                    normalized_column = (
                        column.strip().lstrip("\ufeff").lower() if column else ""
                    )
                    value = (value or "").strip()
                    field_source = (
                        f"{display_path} (row {row_idx}, column '{normalized_column}')"
                    )

                    if normalized_column == "email" and not EMAIL_PATTERN.fullmatch(value):
                        violations.append(
                            f"[CSV DATA QUALITY] Invalid email in {field_source}; expected a valid email address."
                        )
                    elif normalized_column == "cnic" and not CNIC_PATTERN.fullmatch(value):
                        violations.append(
                            f"[CSV DATA QUALITY] Invalid CNIC in {field_source}; expected 5-7-1 digits."
                        )
                    elif normalized_column == "age":
                        try:
                            age = int(value)
                        except ValueError:
                            violations.append(
                                f"[CSV DATA QUALITY] Invalid age in {field_source}; expected a non-negative integer."
                            )
                        else:
                            if age < 0:
                                violations.append(
                                    f"[CSV DATA QUALITY] Invalid age in {field_source}; expected a non-negative integer."
                                )
                    elif normalized_column == "user_id":
                        try:
                            user_id = int(value)
                        except ValueError:
                            violations.append(
                                f"[CSV DATA QUALITY] Invalid user_id in {field_source}; expected a positive integer."
                            )
                        else:
                            if user_id <= 0:
                                violations.append(
                                    f"[CSV DATA QUALITY] Invalid user_id in {field_source}; expected a positive integer."
                                )

                row_text = " ".join(str(v) for v in row.values() if v is not None)
                row_violations = audit_text_for_pii(
                    row_text, source_label=source
                )
                violations.extend(row_violations)
    except FileNotFoundError:
        violations.append(f"[CSV AUDIT ERROR] Dataset file not found: {display_path}")
    return violations


def run_playwright_with_a11y(target_url: str, selector: str = "#users-table") -> Dict[str, Any]:
    """Runs Playwright UI selector verification along with basic accessibility (a11y) checks."""
    base = target_url.rstrip("/")
    a11y_issues: List[str] = []
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()
            response = page.goto(f"{base}/", wait_until="networkidle", timeout=15000)
            status_code = response.status if response else 0
            title = page.title()
            heading = page.locator("h1").inner_text() if page.locator("h1").count() else ""
            selector_found = page.locator(selector).count() > 0
            row_count = page.locator("#users-table tbody tr").count()
            body_text = page.locator("body").inner_text()
            a11y_tree = page.locator("body").aria_snapshot()
            html = page.content()

            if not page.locator("html").get_attribute("lang"):
                a11y_issues.append("Missing 'lang' attribute on <html> element.")
            missing_alt = page.locator("img:not([alt])").count()
            if missing_alt > 0:
                a11y_issues.append(f"Found {missing_alt} <img> tag(s) missing alt text.")
            if page.locator("h1").count() == 0:
                a11y_issues.append("Page is missing a top-level <h1> heading.")

            browser.close()

        ok = status_code == 200 and selector_found
        return {
            "success": ok,
            "passed": ok,
            "status_code": status_code,
            "title": title,
            "heading": heading,
            "selector": selector,
            "table_rows_rendered": row_count,
            "visible_text": body_text,
            "a11y_tree": a11y_tree,
            "html": html,
            "a11y_passed": len(a11y_issues) == 0,
            "a11y_issues": a11y_issues,
            "a11y_violations": a11y_issues,
            "error": "" if ok else f"Selector '{selector}' not found or bad status {status_code}",
        }
    except Exception as exc:
        return {
            "success": False,
            "passed": False,
            "error": str(exc),
            "visible_text": "",
            "a11y_issues": [str(exc)],
            "a11y_violations": [str(exc)],
        }
        