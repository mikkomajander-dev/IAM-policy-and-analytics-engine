from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.ai.gateway import llm_gateway
from app.ai.redactor import infer_column_profile, redact_sample_rows
from app.db.models import AccessEdge, AccessElement, Account, Identity, IngestionRun
from app.db.session import record_audit
from app.graph.engine import graph_manager
from app.ingestion.parsers.formats import detect_source_format, parse_racf_text, parse_tabular

BUILTIN_TEMPLATES: dict[str, dict[str, Any]] = {
    "hr": {
        "entity_mode": "identities",
        "fields": {
            "external_key": "employee_id",
            "employee_id": "employee_id",
            "display_name": "display_name",
            "email": "email",
            "status": "status",
            "employment_type": "employment_type",
            "department": "department",
            "title": "title",
            "location": "location",
            "cost_center": "cost_center",
            "manager_external_key": "manager_id",
            "hire_date": "hire_date",
            "termination_date": "termination_date",
        },
    },
    "ad": {
        "entity_mode": "accounts_and_access",
        "fields": {
            "native_id": "sAMAccountName",
            "username": "sAMAccountName",
            "upn": "userPrincipalName",
            "email": "mail",
            "display_name": "displayName",
            "status": "status",
            "account_type": "account_type",
            "is_privileged": "is_privileged",
            "last_login_at": "lastLogonDate",
            "member_of": "memberOf",
            "member_of_delimiter": ";",
            "access_kind": "group",
            "edge_type": "MEMBER_OF",
        },
        "group_nesting_columns": {"source": "child_group", "target": "parent_group", "edge_type": "MEMBER_OF"},
    },
    "entra_id": {
        "entity_mode": "accounts_and_access",
        "fields": {
            "native_id": "id",
            "username": "userPrincipalName",
            "upn": "userPrincipalName",
            "email": "mail",
            "display_name": "displayName",
            "status": "accountEnabled",
            "account_type": "userType",
            "last_login_at": "lastSignInDateTime",
            "member_of": "assignedRoles",
            "member_of_delimiter": ";",
            "access_kind": "role",
            "edge_type": "ASSIGNED_TO",
        },
    },
    "mainframe_racf": {
        "entity_mode": "racf_native",
        "fields": {},
    },
}

FIELD_SYNONYMS: dict[str, tuple[str, ...]] = {
    "employee_id": ("employee_id", "emp_id", "empid", "emp_no", "employee_number", "worker_id", "person_id"),
    "native_id": (
        "native_id",
        "account_id",
        "acct_id",
        "acct_no",
        "account_no",
        "user_id",
        "userid",
        "samaccountname",
        "login",
        "login_user",
        "user_login",
        "id",
        "uid",
    ),
    "username": (
        "username",
        "user_name",
        "samaccountname",
        "login",
        "login_user",
        "user_login",
        "userid",
        "user_id",
        "upn",
        "userprincipalname",
        "acct_id",
    ),
    "upn": ("upn", "userprincipalname", "user_principal_name"),
    "email": ("email", "mail", "email_address", "e_mail", "work_email"),
    "display_name": ("display_name", "displayname", "full_name", "fullname", "name", "cn"),
    "status": ("status", "account_status", "accountenabled", "enabled", "state", "active"),
    "employment_type": ("employment_type", "worker_type", "employee_type", "category"),
    "department": ("department", "dept", "org_unit", "business_unit", "division"),
    "title": ("title", "job_title", "position", "role_title"),
    "location": ("location", "office", "country", "site", "city"),
    "cost_center": ("cost_center", "costcenter", "cc"),
    "manager_external_key": ("manager_id", "manager_external_key", "manager", "supervisor_id"),
    "last_login_at": ("last_login", "last_login_at", "lastlogondate", "last_sign_in", "lastsignindatetime", "last_access"),
    "hire_date": ("hire_date", "start_date", "joined_at"),
    "termination_date": ("termination_date", "end_date", "leave_date", "term_date"),
    "member_of": (
        "memberof",
        "member_of",
        "groups",
        "roles",
        "role_codes",
        "role_code",
        "app_roles",
        "entitlements",
        "permissions",
        "assignedroles",
        "profiles",
        "access",
        "access_rights",
    ),
    "access_level": ("access_level", "level", "privilege_level", "permission_level"),
    "account_type": ("account_type", "usertype", "type"),
    "is_privileged": ("is_privileged", "privileged", "admin", "is_admin"),
}


def parse_dt(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    raw = str(value).strip()
    if not raw or raw.lower() in ("none", "null", "n/a", "unknown", "never"):
        return None
    for fmt in (
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
        "%Y/%m/%d",
        "%d.%m.%Y",
        "%m/%d/%Y",
    ):
        try:
            dt = datetime.strptime(raw.replace("Z", "+0000"), fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"true", "1", "yes", "y", "privileged", "admin", "enabled"}


def normalize_status(value: Any, default: str = "active") -> str:
    if value is None or str(value).strip() == "":
        return default
    low = str(value).strip().lower()
    if low in ("true", "1", "yes", "active", "enabled", "ok", "normal"):
        return "active"
    if low in ("false", "0", "no", "disabled", "inactive", "revoked", "suspended"):
        return "disabled"
    if low in ("terminated", "leaver", "separated", "offboarded"):
        return "terminated"
    if low in ("locked",):
        return "locked"
    if low in ("leave", "on_leave", "loa"):
        return "leave"
    if low in ("pre_hire", "pending", "future"):
        return "pre_hire"
    return low


def extract_role_enrichments_from_doc(doc_text: str) -> dict[str, dict[str, Any]]:
    """Extract role/entitlement code metadata from Markdown/plain-text documentation tables."""
    enrichments: dict[str, dict[str, Any]] = {}
    if not doc_text:
        return enrichments

    for line in doc_text.splitlines():
        stripped = line.strip()
        # Match markdown table rows: | PY04 | Payment Release | Approves outgoing wires | Critical | Privileged |
        if "|" in stripped:
            parts = [p.strip() for p in stripped.strip("|").split("|")]
            if len(parts) >= 2:
                code = parts[0].strip("` ")
                if not code or code.startswith("-") or code.lower() in ("code", "role", "id", "role code", "entitlement"):
                    continue
                if re.match(r"^[A-Za-z0-9_.\-]{2,40}$", code):
                    name = parts[1] if len(parts) > 1 else code
                    desc = parts[2] if len(parts) > 2 else name
                    rest = " ".join(parts[1:]).lower()
                    sensitivity = "low"
                    if "critical" in rest:
                        sensitivity = "critical"
                    elif "high" in rest or "privileged" in rest or "approv" in rest or "admin" in rest:
                        sensitivity = "high"
                    elif "medium" in rest:
                        sensitivity = "medium"
                    is_priv = any(k in rest for k in ("privileged", "admin", "approve", "release", "wire", "special", "root"))
                    tags: list[str] = []
                    if any(k in rest for k in ("payment", "wire", "payroll", "release")):
                        tags.append("payment_approval")
                    if any(k in rest for k in ("vendor", "supplier")) and any(k in rest for k in ("create", "maint", "edit")):
                        tags.append("vendor_create")
                    enrichments[code] = {
                        "name": name,
                        "description": desc,
                        "sensitivity": sensitivity,
                        "is_privileged": is_priv,
                        "tags": tags,
                    }
    return enrichments


def extract_correlation_hint_from_doc(doc_text: str) -> dict[str, Any] | None:
    if not doc_text:
        return None
    # e.g. "prefixed with 'P' followed by the HR employee ID"
    m = re.search(r"prefix(?:ed)?\s+with\s+['\"`]?([A-Za-z]{1,4})['\"`]?", doc_text, re.IGNORECASE)
    if m:
        prefix = m.group(1)
        return {
            "name": f"Strip '{prefix}' prefix to match employee_id",
            "match_type": "pattern",
            "account_field": "native_id",
            "identity_field": "employee_id",
            "transform_expr": f"strip_prefix:{prefix}",
        }
    return None


def propose_mapping(
    filename: str,
    content: bytes,
    *,
    doc_text: str = "",
    system_kind: str = "legacy_app",
) -> dict[str, Any]:
    """Inspect a sample report + optional app documentation and propose a reusable IngestionProfile."""
    source_format = detect_source_format(filename, content)
    if source_format == "racf_text":
        parsed = parse_racf_text(content.decode("utf-8-sig", errors="replace"))
        return {
            "source_format": "racf_text",
            "template_kind": "mainframe_racf",
            "provider_used": "builtin_racf_parser",
            "column_profiles": [],
            "redacted_sample": parsed["flattened_rows"][:5],
            "proposed_mapping": BUILTIN_TEMPLATES["mainframe_racf"],
            "suggested_correlation_rule": {
                "name": "RACF 7-char ID (first initial + surname) to Identity",
                "match_type": "pattern",
                "account_field": "username",
                "identity_field": "display_name",
                "transform_expr": "first_initial_last:7",
            },
            "preview_counts": {
                "users": len(parsed["users"]),
                "groups": len(parsed["groups"]),
                "datasets": len(parsed["datasets"]),
            },
        }

    headers, rows = parse_tabular(filename, content, source_format)
    profiles = infer_column_profile(headers, rows)
    redacted_sample = redact_sample_rows(headers, rows, max_rows=5)
    doc_enrichments = extract_role_enrichments_from_doc(doc_text)
    doc_corr_hint = extract_correlation_hint_from_doc(doc_text)

    # Heuristic baseline proposal
    lower_map = {h.lower().replace(" ", "_").replace("-", "_"): h for h in headers}
    mapped_fields: dict[str, Any] = {}
    for canonical, syns in FIELD_SYNONYMS.items():
        for s in syns:
            if s in lower_map:
                mapped_fields[canonical] = lower_map[s]
                break

    # Substring fallback for non-standard legacy headers
    if "native_id" not in mapped_fields:
        for norm, orig in lower_map.items():
            if any(tok in norm for tok in ("acct", "account", "userid", "login", "uid")):
                mapped_fields["native_id"] = orig
                break
    if "native_id" not in mapped_fields and "username" in mapped_fields:
        mapped_fields["native_id"] = mapped_fields["username"]
    if "native_id" not in mapped_fields and headers:
        mapped_fields["native_id"] = headers[0]
    if "username" not in mapped_fields and "native_id" in mapped_fields:
        mapped_fields["username"] = mapped_fields["native_id"]
    if "external_key" not in mapped_fields and "employee_id" in mapped_fields:
        mapped_fields["external_key"] = mapped_fields["employee_id"]

    # Infer delimiter for member_of column
    if "member_of" in mapped_fields:
        prof = next((p for p in profiles if p["name"] == mapped_fields["member_of"]), None)
        if prof and prof.get("delimiter"):
            mapped_fields["member_of_delimiter"] = prof["delimiter"]
        else:
            mapped_fields["member_of_delimiter"] = ";"

    is_hr = system_kind == "hr" or (
        "department" in mapped_fields and "employee_id" in mapped_fields and "member_of" not in mapped_fields
    )
    entity_mode = "identities" if is_hr else "accounts_and_access"
    mapped_fields.setdefault("access_kind", "group" if system_kind == "ad" else "role")
    mapped_fields.setdefault("edge_type", "MEMBER_OF" if system_kind == "ad" else "ASSIGNED_TO")

    proposed_mapping: dict[str, Any] = {
        "entity_mode": entity_mode,
        "fields": mapped_fields,
        "role_enrichments": doc_enrichments,
    }
    provider_used = "heuristic_fallback"

    # Optionally refine via configured LLM (only redacted headers/samples + app docs)
    if llm_gateway.is_enabled:
        sys_prompt = (
            "You are an IAM data reconciliation engineer. Given redacted column profiles, "
            "5 pseudonymized sample rows, and optional application documentation, return a JSON object "
            "with keys: 'entity_mode' ('identities' or 'accounts_and_access'), 'fields' (dict mapping "
            "canonical IAM fields like native_id, username, email, display_name, status, last_login_at, "
            "member_of, member_of_delimiter, access_kind, edge_type to column names), "
            "'role_enrichments' (dict of role_code -> {name, description, sensitivity, is_privileged, tags}), "
            "and optional 'suggested_correlation_rule'."
        )
        user_prompt = json.dumps(
            {
                "system_kind": system_kind,
                "column_profiles": profiles,
                "redacted_sample": redacted_sample,
                "application_documentation": doc_text[:6000],
                "heuristic_draft": proposed_mapping,
            },
            indent=2,
        )
        llm_res, used = llm_gateway.complete_json(sys_prompt, user_prompt)
        if isinstance(llm_res, dict) and isinstance(llm_res.get("fields"), dict):
            provider_used = used
            proposed_mapping["entity_mode"] = llm_res.get("entity_mode", entity_mode)
            proposed_mapping["fields"].update(llm_res["fields"])
            if isinstance(llm_res.get("role_enrichments"), dict):
                proposed_mapping["role_enrichments"].update(llm_res["role_enrichments"])
            if isinstance(llm_res.get("suggested_correlation_rule"), dict):
                doc_corr_hint = llm_res["suggested_correlation_rule"]

    return {
        "source_format": source_format,
        "template_kind": "hr" if is_hr else system_kind,
        "provider_used": provider_used,
        "column_profiles": profiles,
        "redacted_sample": redacted_sample,
        "proposed_mapping": proposed_mapping,
        "suggested_correlation_rule": doc_corr_hint,
        "preview_counts": {"rows": len(rows), "columns": len(headers), "doc_enrichments": len(proposed_mapping["role_enrichments"])},
    }


def _upsert_access_element(
    db: Session,
    *,
    workspace_id: str,
    system_id: str,
    native_id: str,
    name: str,
    kind: str,
    description: str = "",
    sensitivity: str = "low",
    is_privileged: bool = False,
    business_domain: str | None = None,
    tags: list[str] | None = None,
    attributes: dict[str, Any] | None = None,
) -> AccessElement:
    ae = (
        db.query(AccessElement)
        .filter(
            AccessElement.workspace_id == workspace_id,
            AccessElement.system_id == system_id,
            AccessElement.kind == kind,
            AccessElement.native_id == native_id,
        )
        .first()
    )
    if ae is None:
        ae = AccessElement(
            workspace_id=workspace_id,
            system_id=system_id,
            native_id=native_id,
            name=name,
            kind=kind,
            description=description,
            sensitivity=sensitivity,
            is_privileged=is_privileged,
            business_domain=business_domain,
            tags=tags or [],
            attributes=attributes or {},
        )
        db.add(ae)
        db.flush()
    else:
        ae.name = name or ae.name
        if description:
            ae.description = description
        if sensitivity != "low":
            ae.sensitivity = sensitivity
        if is_privileged:
            ae.is_privileged = True
        if business_domain:
            ae.business_domain = business_domain
        if tags:
            ae.tags = list(dict.fromkeys([*(ae.tags or []), *tags]))
        if attributes:
            ae.attributes = {**(ae.attributes or {}), **attributes}
    return ae


def _upsert_edge(
    db: Session,
    *,
    workspace_id: str,
    source_type: str,
    source_id: str,
    target_type: str,
    target_id: str,
    edge_type: str,
    access_level: str | None = None,
    source_run_id: str | None = None,
    attributes: dict[str, Any] | None = None,
) -> AccessEdge:
    existing = (
        db.query(AccessEdge)
        .filter(
            AccessEdge.workspace_id == workspace_id,
            AccessEdge.source_type == source_type,
            AccessEdge.source_id == source_id,
            AccessEdge.target_type == target_type,
            AccessEdge.target_id == target_id,
            AccessEdge.edge_type == edge_type,
        )
        .first()
    )
    if existing is None:
        existing = AccessEdge(
            workspace_id=workspace_id,
            source_type=source_type,
            source_id=source_id,
            target_type=target_type,
            target_id=target_id,
            edge_type=edge_type,
            access_level=access_level,
            is_active=True,
            source_run_id=source_run_id,
            attributes=attributes or {},
        )
        db.add(existing)
        db.flush()
    else:
        existing.is_active = True
        if access_level:
            existing.access_level = access_level
        if source_run_id:
            existing.source_run_id = source_run_id
    return existing


def _extract_cn(raw: str) -> str:
    m = re.match(r"^CN=([^,]+)", raw.strip(), re.IGNORECASE)
    return m.group(1).strip() if m else raw.strip()


def execute_ingestion(
    db: Session,
    *,
    workspace_id: str,
    system_id: str,
    mapping_spec: dict[str, Any],
    filename: str,
    content: bytes,
    profile_id: str | None = None,
    source_format: str | None = None,
    actor: str = "local-analyst",
) -> IngestionRun:
    """Execute a canonical ingestion run from uploaded report content into the workspace DB."""
    fmt = source_format or detect_source_format(filename, content)
    run = IngestionRun(
        workspace_id=workspace_id,
        profile_id=profile_id,
        system_id=system_id,
        filename=filename,
        status="running",
        stats={},
        warnings=[],
    )
    db.add(run)
    db.flush()

    stats = {"identities_upserted": 0, "accounts_upserted": 0, "access_elements_upserted": 0, "edges_upserted": 0}
    warnings: list[str] = []
    entity_mode = mapping_spec.get("entity_mode", "accounts_and_access")
    fields: dict[str, Any] = mapping_spec.get("fields", {})
    enrichments: dict[str, dict[str, Any]] = mapping_spec.get("role_enrichments", {})

    if fmt == "racf_text" or entity_mode == "racf_native":
        parsed = parse_racf_text(content.decode("utf-8-sig", errors="replace"))
        group_map: dict[str, AccessElement] = {}
        user_map: dict[str, Account] = {}

        for g in parsed["groups"]:
            ae = _upsert_access_element(
                db,
                workspace_id=workspace_id,
                system_id=system_id,
                native_id=g["group_id"],
                name=g["group_id"],
                kind="group",
                description=f"RACF Group {g['group_id']}",
                is_privileged=g["group_id"].upper() in {"SYSPROG", "SECADMIN", "RACFADM"},
                sensitivity="high" if g["group_id"].upper() in {"SYSPROG", "SECADMIN", "PAYROLL"} else "medium",
            )
            group_map[g["group_id"]] = ae
            stats["access_elements_upserted"] += 1

        for g in parsed["groups"]:
            sup = g.get("superior_group")
            if sup:
                if sup not in group_map:
                    group_map[sup] = _upsert_access_element(
                        db,
                        workspace_id=workspace_id,
                        system_id=system_id,
                        native_id=sup,
                        name=sup,
                        kind="group",
                    )
                    stats["access_elements_upserted"] += 1
                _upsert_edge(
                    db,
                    workspace_id=workspace_id,
                    source_type="access_element",
                    source_id=group_map[g["group_id"]].id,
                    target_type="access_element",
                    target_id=group_map[sup].id,
                    edge_type="MEMBER_OF",
                    source_run_id=run.id,
                )
                stats["edges_upserted"] += 1

        for u in parsed["users"]:
            attrs = [a.upper() for a in u.get("attributes", [])]
            is_priv = bool({"SPECIAL", "OPERATIONS", "AUDITOR"} & set(attrs))
            acc = (
                db.query(Account)
                .filter(
                    Account.workspace_id == workspace_id,
                    Account.system_id == system_id,
                    Account.native_id == u["user_id"],
                )
                .first()
            )
            if acc is None:
                acc = Account(
                    workspace_id=workspace_id,
                    system_id=system_id,
                    native_id=u["user_id"],
                    username=u["user_id"],
                    display_name=u["name"],
                    status=u["status"],
                    account_type="privileged" if is_priv else "personal",
                    is_privileged=is_priv,
                    last_login_at=parse_dt(u.get("last_login")),
                    attributes={"racf_attributes": attrs, "owner": u.get("owner")},
                )
                db.add(acc)
                db.flush()
            else:
                acc.display_name = u["name"]
                acc.status = u["status"]
                acc.is_privileged = is_priv
                acc.last_login_at = parse_dt(u.get("last_login")) or acc.last_login_at
                acc.attributes = {**(acc.attributes or {}), "racf_attributes": attrs}
            user_map[u["user_id"]] = acc
            stats["accounts_upserted"] += 1

            # System-wide RACF SPECIAL/OPERATIONS privileges modeled as explicit privileged AccessElements
            for priv_flag in ("SPECIAL", "OPERATIONS", "AUDITOR"):
                if priv_flag in attrs:
                    ae_priv = _upsert_access_element(
                        db,
                        workspace_id=workspace_id,
                        system_id=system_id,
                        native_id=f"RACF_ATTR:{priv_flag}",
                        name=f"RACF {priv_flag}",
                        kind="profile",
                        description=f"Mainframe RACF system-wide {priv_flag} authority",
                        sensitivity="critical" if priv_flag in ("SPECIAL", "OPERATIONS") else "high",
                        is_privileged=True,
                        business_domain="Mainframe Operations",
                        tags=["mainframe_privileged", priv_flag.lower()],
                    )
                    _upsert_edge(
                        db,
                        workspace_id=workspace_id,
                        source_type="account",
                        source_id=acc.id,
                        target_type="access_element",
                        target_id=ae_priv.id,
                        edge_type="ASSIGNED_TO",
                        access_level="ADMIN",
                        source_run_id=run.id,
                    )
                    stats["edges_upserted"] += 1

            for grp_name in u.get("groups", []):
                if grp_name not in group_map:
                    group_map[grp_name] = _upsert_access_element(
                        db,
                        workspace_id=workspace_id,
                        system_id=system_id,
                        native_id=grp_name,
                        name=grp_name,
                        kind="group",
                    )
                    stats["access_elements_upserted"] += 1
                _upsert_edge(
                    db,
                    workspace_id=workspace_id,
                    source_type="account",
                    source_id=acc.id,
                    target_type="access_element",
                    target_id=group_map[grp_name].id,
                    edge_type="MEMBER_OF",
                    source_run_id=run.id,
                )
                stats["edges_upserted"] += 1

        for d in parsed["datasets"]:
            prof_name = d["profile"]
            is_crit = any(k in prof_name.upper() for k in ("PAYROLL", "SYS1", "PARMLIB", "APF", "MASTER", "FIN"))
            ae_ds = _upsert_access_element(
                db,
                workspace_id=workspace_id,
                system_id=system_id,
                native_id=prof_name,
                name=prof_name,
                kind="dataset",
                description=f"RACF Dataset Profile {prof_name} (UACC={d['uacc']})",
                sensitivity="critical" if is_crit else "medium",
                is_privileged=is_crit,
                business_domain="Finance" if "PAYROLL" in prof_name.upper() else "Mainframe Operations",
                tags=["mainframe_dataset"] + (["payment_approval"] if "PAYROLL.RELEASE" in prof_name.upper() else []),
            )
            stats["access_elements_upserted"] += 1

            for entry in d.get("access_list", []):
                principal = entry["id"]
                level = entry["access"]
                if level == "NONE":
                    continue
                if principal in group_map:
                    _upsert_edge(
                        db,
                        workspace_id=workspace_id,
                        source_type="access_element",
                        source_id=group_map[principal].id,
                        target_type="access_element",
                        target_id=ae_ds.id,
                        edge_type="GRANTS",
                        access_level=level,
                        source_run_id=run.id,
                    )
                    stats["edges_upserted"] += 1
                elif principal in user_map:
                    _upsert_edge(
                        db,
                        workspace_id=workspace_id,
                        source_type="account",
                        source_id=user_map[principal].id,
                        target_type="access_element",
                        target_id=ae_ds.id,
                        edge_type="CAN_ACCESS",
                        access_level=level,
                        source_run_id=run.id,
                    )
                    stats["edges_upserted"] += 1

    else:
        _headers, rows = parse_tabular(filename, content, fmt)
        if entity_mode == "identities":
            ident_by_ext: dict[str, Identity] = {}
            for idx, row in enumerate(rows):
                ext_col = fields.get("external_key") or fields.get("employee_id") or fields.get("email")
                ext_val = str(row.get(ext_col, "")).strip() if ext_col else ""
                if not ext_val:
                    warnings.append(f"Row {idx + 1}: missing external_key, skipped")
                    continue
                emp_id = str(row.get(fields.get("employee_id", ""), ext_val) or ext_val).strip()
                disp = str(row.get(fields.get("display_name", ""), emp_id) or emp_id).strip()
                email_val = str(row.get(fields.get("email", ""), "") or "").strip() or None
                status_val = normalize_status(row.get(fields.get("status", "")), default="active")
                emp_type = str(row.get(fields.get("employment_type", ""), "employee") or "employee").strip().lower()
                dept = str(row.get(fields.get("department", ""), "") or "").strip() or None
                title = str(row.get(fields.get("title", ""), "") or "").strip() or None
                loc = str(row.get(fields.get("location", ""), "") or "").strip() or None
                cc = str(row.get(fields.get("cost_center", ""), "") or "").strip() or None
                mgr = str(row.get(fields.get("manager_external_key", ""), "") or "").strip() or None
                hire_dt = parse_dt(row.get(fields.get("hire_date", "")))
                term_dt = parse_dt(row.get(fields.get("termination_date", "")))

                ident = (
                    db.query(Identity)
                    .filter(Identity.workspace_id == workspace_id, Identity.external_key == ext_val)
                    .first()
                )
                if ident is None:
                    ident = Identity(
                        workspace_id=workspace_id,
                        external_key=ext_val,
                        employee_id=emp_id,
                        display_name=disp,
                        email=email_val,
                        status=status_val,
                        employment_type=emp_type,
                        department=dept,
                        title=title,
                        location=loc,
                        cost_center=cc,
                        manager_external_key=mgr,
                        hire_date=hire_dt,
                        termination_date=term_dt,
                    )
                    db.add(ident)
                    db.flush()
                else:
                    ident.employee_id = emp_id
                    ident.display_name = disp
                    ident.email = email_val
                    ident.status = status_val
                    ident.employment_type = emp_type
                    ident.department = dept
                    ident.title = title
                    ident.location = loc
                    ident.cost_center = cc
                    ident.manager_external_key = mgr
                    ident.hire_date = hire_dt or ident.hire_date
                    ident.termination_date = term_dt or ident.termination_date
                ident_by_ext[ext_val] = ident
                stats["identities_upserted"] += 1

            # Create MANAGES edges
            for ident in ident_by_ext.values():
                if ident.manager_external_key and ident.manager_external_key in ident_by_ext:
                    mgr_ident = ident_by_ext[ident.manager_external_key]
                    if mgr_ident.id != ident.id:
                        _upsert_edge(
                            db,
                            workspace_id=workspace_id,
                            source_type="identity",
                            source_id=mgr_ident.id,
                            target_type="identity",
                            target_id=ident.id,
                            edge_type="MANAGES",
                            source_run_id=run.id,
                        )
                        stats["edges_upserted"] += 1

        elif entity_mode == "group_nesting":
            src_col = fields.get("source", "child_group")
            tgt_col = fields.get("target", "parent_group")
            edge_type = fields.get("edge_type", "MEMBER_OF")
            kind = fields.get("access_kind", "group")
            for row in rows:
                s_val = str(row.get(src_col, "")).strip()
                t_val = str(row.get(tgt_col, "")).strip()
                if not s_val or not t_val:
                    continue
                s_ae = _upsert_access_element(
                    db, workspace_id=workspace_id, system_id=system_id, native_id=s_val, name=_extract_cn(s_val), kind=kind
                )
                t_ae = _upsert_access_element(
                    db, workspace_id=workspace_id, system_id=system_id, native_id=t_val, name=_extract_cn(t_val), kind=kind
                )
                _upsert_edge(
                    db,
                    workspace_id=workspace_id,
                    source_type="access_element",
                    source_id=s_ae.id,
                    target_type="access_element",
                    target_id=t_ae.id,
                    edge_type=row.get("edge_type") or edge_type,
                    access_level=row.get("access_level"),
                    source_run_id=run.id,
                )
                stats["edges_upserted"] += 1

        else:
            # accounts_and_access
            delim = fields.get("member_of_delimiter", ";")
            access_kind = fields.get("access_kind", "role")
            edge_type = fields.get("edge_type", "ASSIGNED_TO")
            for idx, row in enumerate(rows):
                nid_col = fields.get("native_id") or fields.get("username")
                native_id = str(row.get(nid_col, "")).strip() if nid_col else ""
                if not native_id:
                    warnings.append(f"Row {idx + 1}: missing native_id, skipped")
                    continue
                username = str(row.get(fields.get("username", ""), native_id) or native_id).strip()
                upn = str(row.get(fields.get("upn", ""), "") or "").strip() or None
                email = str(row.get(fields.get("email", ""), "") or "").strip() or None
                display_name = str(row.get(fields.get("display_name", ""), username) or username).strip()
                status_val = normalize_status(row.get(fields.get("status", "")), default="active")
                acc_type = str(row.get(fields.get("account_type", ""), "personal") or "personal").strip().lower()
                is_priv = parse_bool(row.get(fields.get("is_privileged", "")))
                last_login = parse_dt(row.get(fields.get("last_login_at", "")))
                emp_hint = str(row.get(fields.get("employee_id", ""), "") or "").strip() or None

                acc = (
                    db.query(Account)
                    .filter(
                        Account.workspace_id == workspace_id,
                        Account.system_id == system_id,
                        Account.native_id == native_id,
                    )
                    .first()
                )
                extra_attrs = {k: v for k, v in row.items() if v not in (None, "")}
                if emp_hint:
                    extra_attrs["employee_id"] = emp_hint
                if acc is None:
                    acc = Account(
                        workspace_id=workspace_id,
                        system_id=system_id,
                        native_id=native_id,
                        username=username,
                        upn=upn,
                        email=email,
                        display_name=display_name,
                        status=status_val,
                        account_type=acc_type,
                        is_privileged=is_priv,
                        last_login_at=last_login,
                        attributes=extra_attrs,
                    )
                    db.add(acc)
                    db.flush()
                else:
                    acc.username = username
                    acc.upn = upn or acc.upn
                    acc.email = email or acc.email
                    acc.display_name = display_name
                    acc.status = status_val
                    acc.is_privileged = is_priv or acc.is_privileged
                    acc.last_login_at = last_login or acc.last_login_at
                    acc.attributes = {**(acc.attributes or {}), **extra_attrs}
                stats["accounts_upserted"] += 1

                # Parse entitlements / memberships
                mem_col = fields.get("member_of")
                raw_mems = row.get(mem_col) if mem_col else None
                if raw_mems:
                    items = raw_mems if isinstance(raw_mems, list) else str(raw_mems).split(delim)
                    level_val = str(row.get(fields.get("access_level", ""), "") or "").strip().upper() or None
                    for raw_item in items:
                        code = _extract_cn(str(raw_item))
                        if not code:
                            continue
                        enr = enrichments.get(code, {})
                        ae = _upsert_access_element(
                            db,
                            workspace_id=workspace_id,
                            system_id=system_id,
                            native_id=code,
                            name=enr.get("name", code),
                            kind=access_kind,
                            description=enr.get("description", ""),
                            sensitivity=enr.get("sensitivity", "low"),
                            is_privileged=bool(enr.get("is_privileged", False)),
                            tags=list(enr.get("tags", [])),
                        )
                        stats["access_elements_upserted"] += 1
                        _upsert_edge(
                            db,
                            workspace_id=workspace_id,
                            source_type="account",
                            source_id=acc.id,
                            target_type="access_element",
                            target_id=ae.id,
                            edge_type=edge_type,
                            access_level=level_val,
                            source_run_id=run.id,
                        )
                        stats["edges_upserted"] += 1

    run.status = "completed"
    run.stats = stats
    run.warnings = warnings[:50]
    record_audit(
        db,
        workspace_id=workspace_id,
        actor=actor,
        action="ingestion.executed",
        entity_type="ingestion_run",
        entity_id=run.id,
        details={"filename": filename, "system_id": system_id, "stats": stats},
    )
    db.commit()
    graph_manager.invalidate(workspace_id)
    return run
