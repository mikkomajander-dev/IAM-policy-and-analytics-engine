from __future__ import annotations

import re
from typing import Any

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PII_COLUMN_HINTS = (
    "name",
    "email",
    "mail",
    "upn",
    "user",
    "login",
    "employee",
    "emp_id",
    "ssn",
    "phone",
    "mobile",
    "manager",
    "owner",
    "display",
    "first",
    "last",
    "surname",
    "given",
)


def _is_pii_column(col: str) -> bool:
    low = col.lower()
    return any(hint in low for hint in PII_COLUMN_HINTS)


def redact_value(col: str, val: Any, row_idx: int) -> Any:
    """Pseudonymize potentially sensitive cell values while preserving format & delimiters."""
    if val is None:
        return None
    text = str(val).strip()
    if not text:
        return ""
    if EMAIL_RE.search(text):
        return f"user_{row_idx + 1}@example.test"
    if _is_pii_column(col):
        if "\\" in text:
            domain = text.split("\\", 1)[0]
            return f"{domain}\\user_{row_idx + 1}"
        if text.isdigit() or re.match(r"^[A-Za-z]{1,2}\d{3,8}$", text):
            prefix = re.match(r"^[A-Za-z]+", text)
            p = prefix.group(0) if prefix else "E"
            return f"{p}{1000 + row_idx}"
        return f"Redacted_{col}_{row_idx + 1}"
    # Non-PII structural columns (role codes, group names, statuses, access levels) kept intact
    return text[:120]


def redact_sample_rows(
    headers: list[str], rows: list[dict[str, Any]], max_rows: int = 5
) -> list[dict[str, Any]]:
    """Return at most max_rows pseudonymized sample rows safe for external LLM schema inference."""
    redacted: list[dict[str, Any]] = []
    for idx, row in enumerate(rows[:max_rows]):
        redacted.append({h: redact_value(h, row.get(h), idx) for h in headers})
    return redacted


def infer_column_profile(headers: list[str], rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Compute structural column telemetry (non-null ratio, delimiter hints, type guess) locally."""
    profiles: list[dict[str, Any]] = []
    sample = rows[:200]
    total = max(len(sample), 1)
    for col in headers:
        values = [str(r.get(col, "")).strip() for r in sample if r.get(col) not in (None, "")]
        non_empty = len(values)
        unique_count = len(set(values))
        has_email = any(EMAIL_RE.search(v) for v in values[:30])
        has_semi = any(";" in v for v in values[:30])
        has_pipe = any("|" in v for v in values[:30])
        has_comma_multi = any("," in v and not v.startswith("CN=") for v in values[:30])
        has_dn = any("CN=" in v or "OU=" in v for v in values[:30])

        inferred_type = "string"
        if has_email:
            inferred_type = "email"
        elif has_dn:
            inferred_type = "distinguished_name"
        elif has_semi or has_pipe or has_comma_multi:
            inferred_type = "delimited_list"
        elif values and all(v.lower() in {"true", "false", "yes", "no", "0", "1", "y", "n"} for v in values[:30]):
            inferred_type = "boolean"
        elif values and all(re.match(r"^\d{4}-\d{2}-\d{2}", v) for v in values[:30]):
            inferred_type = "date"

        delimiter = ";" if has_semi else ("|" if has_pipe else ("," if has_comma_multi else None))
        profiles.append(
            {
                "name": col,
                "inferred_type": inferred_type,
                "delimiter": delimiter,
                "non_empty_ratio": round(non_empty / total, 2),
                "unique_sample_count": unique_count,
                "pii_redacted": _is_pii_column(col) or has_email,
            }
        )
    return profiles
