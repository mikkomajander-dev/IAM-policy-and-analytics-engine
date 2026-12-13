from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path
from typing import Any

from docx import Document as DocxDocument
from openpyxl import load_workbook
from pypdf import PdfReader


def detect_source_format(filename: str, content: bytes) -> str:
    ext = Path(filename).suffix.lower()
    if ext == ".csv":
        return "csv"
    if ext in (".tsv",):
        return "tsv"
    if ext in (".xlsx", ".xlsm"):
        return "xlsx"
    if ext == ".json":
        return "json"
    if ext == ".ldif":
        return "ldif"
    text_head = content[:1024].decode("utf-8", errors="ignore")
    if "USER=" in text_head and ("ATTRIBUTES=" in text_head or "GROUP=" in text_head or "INFORMATION FOR DATASET" in text_head):
        return "racf_text"
    if text_head.lstrip().startswith("dn:"):
        return "ldif"
    if text_head.lstrip().startswith(("[", "{")):
        return "json"
    return "csv"


def parse_tabular(filename: str, content: bytes, source_format: str | None = None) -> tuple[list[str], list[dict[str, Any]]]:
    fmt = source_format or detect_source_format(filename, content)

    if fmt in ("csv", "tsv"):
        text = content.decode("utf-8-sig", errors="replace")
        if fmt == "tsv":
            delim = "\t"
        else:
            try:
                dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t|")
                delim = dialect.delimiter
            except csv.Error:
                delim = ","
        reader = csv.DictReader(io.StringIO(text), delimiter=delim)
        headers = [h.strip() for h in (reader.fieldnames or []) if h is not None]
        rows: list[dict[str, Any]] = []
        for raw_row in reader:
            cleaned = {k.strip(): (v.strip() if isinstance(v, str) else v) for k, v in raw_row.items() if k is not None}
            if any(v not in (None, "") for v in cleaned.values()):
                rows.append(cleaned)
        return headers, rows

    if fmt == "xlsx":
        wb = load_workbook(io.BytesIO(content), read_only=True, data_only=True)
        ws = wb.active
        it = ws.iter_rows(values_only=True)
        header_row = next(it, None)
        if not header_row:
            return [], []
        headers = [str(c).strip() if c is not None else f"col_{i}" for i, c in enumerate(header_row)]
        rows = []
        for r in it:
            row_dict = {headers[i]: (r[i] if i < len(r) else None) for i in range(len(headers))}
            if any(v not in (None, "") for v in row_dict.values()):
                rows.append(row_dict)
        wb.close()
        return headers, rows

    if fmt == "json":
        parsed = json.loads(content.decode("utf-8-sig", errors="replace"))
        if isinstance(parsed, list):
            rows = [r for r in parsed if isinstance(r, dict)]
        elif isinstance(parsed, dict):
            # Support Entra/AD export envelopes like {"value": [...]} or {"users": [...]}
            for candidate_key in ("value", "users", "accounts", "records", "items", "data"):
                if isinstance(parsed.get(candidate_key), list):
                    rows = [r for r in parsed[candidate_key] if isinstance(r, dict)]
                    break
            else:
                rows = [parsed]
        else:
            rows = []
        headers = list(dict.fromkeys(k for r in rows for k in r.keys()))
        return headers, rows

    if fmt == "ldif":
        return parse_ldif(content.decode("utf-8-sig", errors="replace"))

    if fmt == "racf_text":
        parsed_racf = parse_racf_text(content.decode("utf-8-sig", errors="replace"))
        rows = parsed_racf["flattened_rows"]
        headers = list(dict.fromkeys(k for r in rows for k in r.keys()))
        return headers, rows

    raise ValueError(f"Unsupported format: {fmt}")


def parse_ldif(text: str) -> tuple[list[str], list[dict[str, Any]]]:
    """Parse standard LDIF blocks into flat dicts (multi-valued attributes joined by ';')."""
    entries: list[dict[str, Any]] = []
    current: dict[str, list[str]] = {}
    unfolded_lines: list[str] = []
    for raw_line in text.splitlines():
        if raw_line.startswith(" ") and unfolded_lines:
            unfolded_lines[-1] += raw_line[1:]
        else:
            unfolded_lines.append(raw_line)

    for line in unfolded_lines + [""]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            if current:
                entries.append({k: ";".join(v) if len(v) > 1 else v[0] for k, v in current.items()})
                current = {}
            continue
        if ":" in stripped:
            k, v = stripped.split(":", 1)
            k = k.strip()
            v = v.lstrip(":").strip()
            current.setdefault(k, []).append(v)

    headers = list(dict.fromkeys(k for e in entries for k in e.keys()))
    return headers, entries


def parse_racf_text(text: str) -> dict[str, Any]:
    """Parse IBM RACF LISTUSER, LISTGRP, and LISTDSD/RLIST text reports into structured IAM entities."""
    users: list[dict[str, Any]] = []
    groups: list[dict[str, Any]] = []
    datasets: list[dict[str, Any]] = []

    current_user: dict[str, Any] | None = None
    current_group: dict[str, Any] | None = None
    current_ds: dict[str, Any] | None = None
    in_access_list = False

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        # LISTUSER header: USER=JSMITH NAME=JANE SMITH OWNER=SYS1 CREATED=21.100
        m_user = re.match(r"^USER=(\S+)\s+NAME=(.+?)\s+OWNER=(\S+)", line)
        if m_user:
            current_group = None
            current_ds = None
            in_access_list = False
            current_user = {
                "user_id": m_user.group(1),
                "name": m_user.group(2).strip(),
                "owner": m_user.group(3),
                "attributes": [],
                "groups": [],
                "status": "active",
                "last_login": None,
            }
            users.append(current_user)
            continue

        # LISTGRP header: INFORMATION FOR GROUP FINPROD
        m_grp = re.match(r"^INFORMATION FOR GROUP\s+(\S+)", line)
        if m_grp:
            current_user = None
            current_ds = None
            in_access_list = False
            current_group = {"group_id": m_grp.group(1), "superior_group": None, "owner": None}
            groups.append(current_group)
            continue

        # LISTDSD / RLIST header: INFORMATION FOR DATASET PAYROLL.MASTER.** (G)
        m_ds = re.match(r"^INFORMATION FOR (?:DATASET|PROFILE)\s+(\S+)", line)
        if m_ds:
            current_user = None
            current_group = None
            in_access_list = False
            current_ds = {"profile": m_ds.group(1), "uacc": "NONE", "access_list": []}
            datasets.append(current_ds)
            continue

        if current_user is not None:
            m_attr = re.search(r"ATTRIBUTES=([A-Z0-9,\s]+?)(?:\s+LAST-ACCESS=|$)", line)
            if m_attr:
                attrs = [a.strip() for a in re.split(r"[,\s]+", m_attr.group(1)) if a.strip() and a.strip() != "NONE"]
                current_user["attributes"].extend(attrs)
                if "REVOKED" in attrs:
                    current_user["status"] = "disabled"
            m_last = re.search(r"LAST-ACCESS=(\S+)", line)
            if m_last and m_last.group(1).upper() != "UNKNOWN":
                current_user["last_login"] = m_last.group(1)
            m_conn = re.search(r"GROUP=(\S+)", line)
            if m_conn:
                current_user["groups"].append(m_conn.group(1))

        elif current_group is not None:
            m_sup = re.search(r"SUPERIOR GROUP=(\S+)", line)
            if m_sup and m_sup.group(1).upper() != "SYS1":
                current_group["superior_group"] = m_sup.group(1)
            m_own = re.search(r"OWNER=(\S+)", line)
            if m_own:
                current_group["owner"] = m_own.group(1)

        elif current_ds is not None:
            m_uacc = re.search(r"UACC=(\S+)", line)
            if m_uacc:
                current_ds["uacc"] = m_uacc.group(1)
            if re.match(r"^ID\s+ACCESS", line):
                in_access_list = True
                continue
            if in_access_list and not line.startswith("---"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].upper() in {"NONE", "READ", "UPDATE", "CONTROL", "ALTER", "EXECUTE"}:
                    current_ds["access_list"].append({"id": parts[0], "access": parts[1].upper()})

    # Flatten rows for previewing in Mapping Studio
    flattened_rows: list[dict[str, Any]] = []
    for u in users:
        flattened_rows.append(
            {
                "record_type": "racf_user",
                "native_id": u["user_id"],
                "display_name": u["name"],
                "status": u["status"],
                "attributes": ";".join(u["attributes"]),
                "groups": ";".join(u["groups"]),
                "last_login": u["last_login"] or "",
            }
        )
    for g in groups:
        flattened_rows.append(
            {
                "record_type": "racf_group",
                "native_id": g["group_id"],
                "superior_group": g["superior_group"] or "",
                "owner": g["owner"] or "",
            }
        )
    for d in datasets:
        flattened_rows.append(
            {
                "record_type": "racf_dataset",
                "native_id": d["profile"],
                "uacc": d["uacc"],
                "access_list": ";".join(f"{a['id']}:{a['access']}" for a in d["access_list"]),
            }
        )

    return {
        "users": users,
        "groups": groups,
        "datasets": datasets,
        "flattened_rows": flattened_rows,
    }


def extract_document_text(filename: str, content: bytes) -> str:
    """Extract clean plain text from PDF, DOCX, Markdown, or TXT documents."""
    ext = Path(filename).suffix.lower()
    if ext == ".pdf":
        reader = PdfReader(io.BytesIO(content))
        return "\n\n".join((page.extract_text() or "").strip() for page in reader.pages).strip()
    if ext == ".docx":
        doc = DocxDocument(io.BytesIO(content))
        parts: list[str] = [p.text.strip() for p in doc.paragraphs if p.text.strip()]
        for table in doc.tables:
            for row in table.rows:
                cells = [c.text.strip() for c in row.cells]
                if any(cells):
                    parts.append(" | ".join(cells))
        return "\n".join(parts)
    return content.decode("utf-8-sig", errors="replace").strip()
