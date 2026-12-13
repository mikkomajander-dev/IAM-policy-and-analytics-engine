from __future__ import annotations

import hashlib
import json
import re
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.ai.gateway import llm_gateway
from app.db.models import AccessElement, PolicyClause, PolicyDocument, PolicyRule, System
from app.db.session import record_audit
from app.ingestion.parsers.formats import extract_document_text
from app.policy.dsl import validate_dsl_spec

CLAUSE_HEADING_RE = re.compile(
    r"^(?:#{1,4}\s*)?(?:(?:Section|Clause|Policy|Rule|Requirement|§)\s*)?(\d+(?:\.\d+)*)\s*[:.\-–]?\s*(.+)$",
    re.IGNORECASE,
)


def segment_policy_clauses(raw_text: str) -> list[dict[str, Any]]:
    """Split a human-readable policy document into numbered PolicyClause sections."""
    clauses: list[dict[str, Any]] = []
    current_ref: str | None = None
    current_heading = ""
    current_lines: list[str] = []

    def flush_clause() -> None:
        nonlocal current_ref, current_heading, current_lines
        body = "\n".join(current_lines).strip()
        if current_ref and (body or current_heading):
            clauses.append(
                {
                    "clause_ref": current_ref,
                    "heading": current_heading.strip(),
                    "text": body if body else current_heading.strip(),
                }
            )
        current_ref = None
        current_heading = ""
        current_lines = []

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line:
            if current_lines:
                current_lines.append("")
            continue
        m = CLAUSE_HEADING_RE.match(line)
        if m and (line.startswith("#") or re.match(r"^(?:§|\d+\.\d+)", line)):
            flush_clause()
            current_ref = f"§{m.group(1)}"
            current_heading = m.group(2).strip()
            continue
        if current_ref is None:
            # Handle bullet/paragraph style policies without numbered headings
            if line.startswith("# "):
                continue
            current_ref = f"§{len(clauses) + 1}"
            current_heading = line[:90]
            current_lines.append(line)
        else:
            current_lines.append(line)

    flush_clause()
    if not clauses and raw_text.strip():
        clauses.append({"clause_ref": "§1", "heading": "Policy Statement", "text": raw_text.strip()})
    return clauses


def ingest_policy_document(
    db: Session,
    *,
    workspace_id: str,
    title: str,
    source_type: str = "upload",
    source_uri: str | None = None,
    filename: str | None = None,
    content: bytes | None = None,
    raw_text: str | None = None,
    version: str = "1.0",
    actor: str = "local-analyst",
) -> PolicyDocument:
    """Ingest a human-readable policy document (upload, inline text, or URL) and segment into clauses."""
    text = raw_text or ""
    if source_type == "url" and source_uri and not text:
        with httpx.Client(timeout=20, follow_redirects=True) as client:
            resp = client.get(source_uri)
            resp.raise_for_status()
            text = re.sub(r"<[^>]+>", " ", resp.text)
            text = re.sub(r"\s+", " ", text).strip()
    elif content is not None and not text:
        text = extract_document_text(filename or "policy.txt", content)

    content_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
    doc = PolicyDocument(
        workspace_id=workspace_id,
        title=title,
        source_type=source_type,
        source_uri=source_uri,
        content_hash=content_hash,
        raw_text=text,
        version=version,
    )
    db.add(doc)
    db.flush()

    segments = segment_policy_clauses(text)
    for idx, seg in enumerate(segments):
        db.add(
            PolicyClause(
                document_id=doc.id,
                clause_ref=seg["clause_ref"],
                heading=seg["heading"],
                text=seg["text"],
                automation_status="automatable",
                attestation_status="unreviewed",
                order_index=idx,
            )
        )

    record_audit(
        db,
        workspace_id=workspace_id,
        actor=actor,
        action="policy_document.ingested",
        entity_type="policy_document",
        entity_id=doc.id,
        details={"title": title, "clauses_extracted": len(segments)},
    )
    db.commit()
    db.refresh(doc)
    return doc


def _heuristic_compile_clause(clause: PolicyClause, doc_prefix: str) -> tuple[str, dict[str, Any] | None]:
    """Deterministic zero-key NLP/pattern compiler translating common IAM policy prose into DSL rules."""
    full_text = f"{clause.heading}. {clause.text}"
    low = full_text.lower()
    code_suffix = re.sub(r"[^A-Za-z0-9]+", "", clause.clause_ref)

    # 1. Segregation of Duties (SoD)
    if any(k in low for k in ("segregation of duties", "separation of duties", "sod", "cannot hold both", "must not hold both", "conflict")):
        if ("vendor" in low and ("payment" in low or "payroll" in low or "release" in low)) or "py04" in low:
            return "automatable", {
                "code": f"{doc_prefix}-SOD-{code_suffix}",
                "name": clause.heading or "Vendor Creation vs Payment Approval SoD",
                "description": clause.text[:400],
                "rule_type": "sod",
                "severity": "critical",
                "dsl_spec": {
                    "scope": {"include_escalation_paths": False, "active_accounts_only": True},
                    "spec": {
                        "conflict_sets": [
                            {
                                "label": "Vendor Creation / Maintenance",
                                "selector": {
                                    "any_of": [
                                        {"tags_contains": ["vendor_create"]},
                                        {"name_regex": "(?i)vendor.*(create|maint|master)"},
                                    ]
                                },
                            },
                            {
                                "label": "Payment / Payroll Release",
                                "selector": {
                                    "any_of": [
                                        {"tags_contains": ["payment_approval"]},
                                        {"native_id_in": ["PY04"]},
                                        {"name_regex": "(?i)(payment|payroll).*(release|approv)"},
                                    ]
                                },
                            },
                        ]
                    },
                },
            }
        # Generic IT Admin vs Audit SoD
        if "audit" in low and any(k in low for k in ("admin", "special", "privileged")):
            return "automatable", {
                "code": f"{doc_prefix}-SOD-{code_suffix}",
                "name": clause.heading or "System Admin vs Audit SoD",
                "description": clause.text[:400],
                "rule_type": "sod",
                "severity": "high",
                "dsl_spec": {
                    "scope": {"include_escalation_paths": False, "active_accounts_only": True},
                    "spec": {
                        "conflict_sets": [
                            {"label": "Privileged Admin", "selector": {"any_of": [{"name_regex": "(?i)(domain admin|global admin|racf special)"}]}},
                            {"label": "Audit / Compliance", "selector": {"any_of": [{"name_regex": "(?i)(auditor|audit)"}]}},
                        ]
                    },
                },
            }

    # 2. Terminated / Leaver access revocation
    if any(k in low for k in ("terminated", "leaver", "offboard", "separated employee")):
        m_hrs = re.search(r"(\d+)\s*(?:hour|hr)", low)
        grace = int(m_hrs.group(1)) if m_hrs else 24
        return "automatable", {
            "code": f"{doc_prefix}-JML-{code_suffix}",
            "name": clause.heading or f"Leaver Access Revocation ({grace}h)",
            "description": clause.text[:400],
            "rule_type": "lifecycle_hygiene",
            "severity": "critical",
            "dsl_spec": {"spec": {"check": "terminated_with_active_access", "grace_period_hours": grace}},
        }

    # 3. Orphan accounts
    if "orphan" in low or "uncorrelated" in low or ("every active account" in low and "identity" in low):
        return "automatable", {
            "code": f"{doc_prefix}-ORPH-{code_suffix}",
            "name": clause.heading or "No Orphan Active Accounts",
            "description": clause.text[:400],
            "rule_type": "account_hygiene",
            "severity": "high",
            "dsl_spec": {"spec": {"check": "orphan_active_account"}},
        }

    # 4. Dormant / inactive accounts
    if any(k in low for k in ("dormant", "inactive account", "not logged in", "unused account")):
        m_days = re.search(r"(\d+)\s*day", low)
        days = int(m_days.group(1)) if m_days else 90
        priv_only = "privileged" in low or "admin" in low
        return "automatable", {
            "code": f"{doc_prefix}-DORM-{code_suffix}",
            "name": clause.heading or f"Dormant {'Privileged ' if priv_only else ''}Account Limit ({days}d)",
            "description": clause.text[:400],
            "rule_type": "account_hygiene",
            "severity": "high" if priv_only else "medium",
            "dsl_spec": {
                "spec": {
                    "check": "dormant_privileged_account" if priv_only else "dormant_account",
                    "dormant_days": days,
                    "privileged_only": priv_only,
                }
            },
        }

    # 5. Unowned service / shared accounts
    if any(k in low for k in ("service account", "shared account", "non-human")) and any(k in low for k in ("owner", "accountable")):
        return "automatable", {
            "code": f"{doc_prefix}-SVC-{code_suffix}",
            "name": clause.heading or "Service & Shared Account Ownership",
            "description": clause.text[:400],
            "rule_type": "account_hygiene",
            "severity": "medium",
            "dsl_spec": {"spec": {"check": "unowned_service_account"}},
        }

    # 6. Contractor / external restriction on mainframe or privileged access
    if any(k in low for k in ("contractor", "external", "vendor")) and any(k in low for k in ("must not", "prohibit", "forbidden", "may not", "banned")):
        if "mainframe" in low or "racf" in low:
            target = {"any_of": [{"system_kind": "mainframe_racf", "is_privileged": True}]}
        else:
            target = {"any_of": [{"is_privileged": True, "sensitivity_in": ["critical"]}]}
        return "automatable", {
            "code": f"{doc_prefix}-ABAC-{code_suffix}",
            "name": clause.heading or "Contractor Privileged Access Restriction",
            "description": clause.text[:400],
            "rule_type": "abac_constraint",
            "severity": "critical",
            "dsl_spec": {
                "spec": {
                    "target_access": target,
                    "mode": "forbid_when",
                    "identity_condition": {
                        "field": "employment_type",
                        "op": "in",
                        "value": ["contractor", "vendor", "external"],
                    },
                }
            },
        }

    # 7. Circular groups / nesting depth / escalation
    if "circular" in low or "cyclic" in low:
        return "automatable", {
            "code": f"{doc_prefix}-CYC-{code_suffix}",
            "name": clause.heading or "Prohibit Circular Group Nesting",
            "description": clause.text[:400],
            "rule_type": "path_constraint",
            "severity": "high",
            "dsl_spec": {"spec": {"check": "no_circular_groups"}},
        }
    if "nesting" in low or "nested group" in low:
        m_hops = re.search(r"(\d+)\s*(?:hop|level|layer)", low)
        hops = int(m_hops.group(1)) if m_hops else 5
        return "automatable", {
            "code": f"{doc_prefix}-PATH-{code_suffix}",
            "name": clause.heading or f"Max Group Nesting Depth ({hops} hops)",
            "description": clause.text[:400],
            "rule_type": "path_constraint",
            "severity": "medium",
            "dsl_spec": {"spec": {"check": "max_nesting_depth", "max_hops": hops}},
        }
    if "escalation" in low or "impersonat" in low:
        return "automatable", {
            "code": f"{doc_prefix}-ESC-{code_suffix}",
            "name": clause.heading or "Prohibit Unauthorized Privilege Escalation Paths",
            "description": clause.text[:400],
            "rule_type": "path_constraint",
            "severity": "critical",
            "dsl_spec": {"spec": {"check": "forbid_escalation_to_critical"}},
        }

    # 8. Cardinality cap (e.g., max N Global Administrators / Domain Admins)
    if any(k in low for k in ("no more than", "maximum of", "at most", "capped at", "limited to")) and any(
        k in low for k in ("global admin", "domain admin", "break-glass", "privileged")
    ):
        m_max = re.search(r"(?:no more than|maximum of|at most|capped at|limited to)\s*(\d+)", low)
        cap = int(m_max.group(1)) if m_max else 5
        names = []
        if "global admin" in low:
            names.append("Global Administrator")
        if "domain admin" in low:
            names.append("Domain Admins")
        if not names:
            names = ["Global Administrator", "Domain Admins"]
        return "automatable", {
            "code": f"{doc_prefix}-CAP-{code_suffix}",
            "name": clause.heading or f"Privileged Role Cardinality Cap ({cap})",
            "description": clause.text[:400],
            "rule_type": "cardinality_limit",
            "severity": "high",
            "dsl_spec": {
                "spec": {
                    "target_access": {"name_in": names},
                    "max_identities": cap,
                }
            },
        }

    # 9. Procedural / non-automatable clauses (annual CISO sign-off, training, background checks)
    if any(k in low for k in ("annual", "ciso", "training", "background check", "signed off", "physical", "document", "quarterly review", "committee")):
        return "manual_attestation", None

    return "informational", None


def compile_policy_document(
    db: Session,
    *,
    workspace_id: str,
    document_id: str,
    auto_activate: bool = False,
    actor: str = "local-analyst",
) -> dict[str, Any]:
    """Compile extracted PolicyClauses into candidate deterministic PolicyRules (LLM + heuristic fallback)."""
    doc = (
        db.query(PolicyDocument)
        .filter(PolicyDocument.id == document_id, PolicyDocument.workspace_id == workspace_id)
        .first()
    )
    if doc is None:
        raise ValueError("Policy document not found")

    clauses = (
        db.query(PolicyClause)
        .filter(PolicyClause.document_id == doc.id)
        .order_by(PolicyClause.order_index.asc())
        .all()
    )
    doc_prefix = re.sub(r"[^A-Z0-9]", "", doc.title.upper())[:6] or "POL"

    # Build anonymized catalog summary (NO PII!) for optional LLM context
    systems = db.query(System).filter(System.workspace_id == workspace_id).all()
    aes = db.query(AccessElement).filter(AccessElement.workspace_id == workspace_id).limit(120).all()
    catalog_summary = {
        "systems": [{"name": s.name, "kind": s.kind} for s in systems],
        "sample_access_elements": [
            {"name": a.name, "kind": a.kind, "is_privileged": a.is_privileged, "tags": a.tags}
            for a in aes
            if a.is_privileged or a.tags
        ][:40],
    }

    llm_compiled_by_ref: dict[str, dict[str, Any]] = {}
    provider_used = "heuristic_fallback"
    if llm_gateway.is_enabled and clauses:
        sys_prompt = (
            "You are an IAM Policy-to-Rule Compiler. Convert policy clauses into deterministic Policy DSL rules. "
            "Supported rule_type values: sod, abac_constraint, lifecycle_hygiene, account_hygiene, "
            "path_constraint, cardinality_limit. Return JSON: {\"results\": [{\"clause_ref\": \"...\", "
            "\"automation_status\": \"automatable|manual_attestation|informational\", \"rule\": {... or null}}]}."
        )
        user_prompt = json.dumps(
            {
                "catalog": catalog_summary,
                "clauses": [{"clause_ref": c.clause_ref, "heading": c.heading, "text": c.text} for c in clauses],
            },
            indent=2,
        )
        llm_out, used = llm_gateway.complete_json(sys_prompt, user_prompt)
        if isinstance(llm_out, dict) and isinstance(llm_out.get("results"), list):
            provider_used = used
            for item in llm_out["results"]:
                if isinstance(item, dict) and item.get("clause_ref"):
                    llm_compiled_by_ref[item["clause_ref"]] = item

    created_rules: list[PolicyRule] = []
    manual_clauses = 0
    informational_clauses = 0

    for clause in clauses:
        rule_payload: dict[str, Any] | None = None
        auto_status = "informational"

        # Try LLM proposal first if valid against DSL schema
        llm_item = llm_compiled_by_ref.get(clause.clause_ref)
        if llm_item:
            auto_status = llm_item.get("automation_status", "informational")
            cand_rule = llm_item.get("rule")
            if isinstance(cand_rule, dict) and not validate_dsl_spec(
                cand_rule.get("rule_type", ""), cand_rule.get("dsl_spec", {})
            ):
                rule_payload = cand_rule

        # Fallback to deterministic heuristic compiler
        if rule_payload is None:
            auto_status, rule_payload = _heuristic_compile_clause(clause, doc_prefix)

        clause.automation_status = auto_status
        if auto_status == "manual_attestation":
            manual_clauses += 1
        elif auto_status == "informational":
            informational_clauses += 1

        if rule_payload is not None:
            code = rule_payload["code"]
            existing = (
                db.query(PolicyRule)
                .filter(PolicyRule.workspace_id == workspace_id, PolicyRule.code == code)
                .first()
            )
            if existing is None:
                rule = PolicyRule(
                    workspace_id=workspace_id,
                    clause_id=clause.id,
                    code=code,
                    name=rule_payload["name"],
                    description=rule_payload.get("description", ""),
                    rule_type=rule_payload["rule_type"],
                    severity=rule_payload.get("severity", "high"),
                    status="active" if auto_activate else "draft",
                    dsl_spec=rule_payload["dsl_spec"],
                    origin="ai_compiled" if provider_used != "heuristic_fallback" else "ai_compiled",
                )
                db.add(rule)
                db.flush()
                created_rules.append(rule)
            else:
                existing.clause_id = clause.id
                existing.dsl_spec = rule_payload["dsl_spec"]
                if auto_activate and existing.status == "draft":
                    existing.status = "active"
                created_rules.append(existing)

    record_audit(
        db,
        workspace_id=workspace_id,
        actor=actor,
        action="policy_document.compiled",
        entity_type="policy_document",
        entity_id=doc.id,
        details={
            "provider_used": provider_used,
            "rules_generated": len(created_rules),
            "manual_clauses": manual_clauses,
        },
    )
    db.commit()
    return {
        "document_id": doc.id,
        "provider_used": provider_used,
        "clauses_total": len(clauses),
        "rules_generated": len(created_rules),
        "manual_attestation_clauses": manual_clauses,
        "informational_clauses": informational_clauses,
        "rules": [
            {"id": r.id, "code": r.code, "name": r.name, "rule_type": r.rule_type, "severity": r.severity, "status": r.status}
            for r in created_rules
        ],
    }
