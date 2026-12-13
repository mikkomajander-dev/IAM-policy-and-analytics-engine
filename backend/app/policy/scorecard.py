from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.db.models import Finding, PolicyClause, PolicyDocument, PolicyRule


def build_compliance_scorecard(db: Session, workspace_id: str) -> dict[str, Any]:
    """Compute per-document and per-clause compliance posture across the workspace."""
    docs = (
        db.query(PolicyDocument)
        .filter(PolicyDocument.workspace_id == workspace_id)
        .order_by(PolicyDocument.created_at.desc())
        .all()
    )
    rules = db.query(PolicyRule).filter(PolicyRule.workspace_id == workspace_id).all()
    findings = (
        db.query(Finding)
        .filter(Finding.workspace_id == workspace_id, Finding.finding_kind == "policy_violation")
        .all()
    )

    rules_by_clause: dict[str, list[PolicyRule]] = {}
    for r in rules:
        if r.clause_id:
            rules_by_clause.setdefault(r.clause_id, []).append(r)

    findings_by_rule: dict[str, list[Finding]] = {}
    for f in findings:
        if f.rule_id:
            findings_by_rule.setdefault(f.rule_id, []).append(f)

    doc_cards: list[dict[str, Any]] = []
    total_assessed = 0
    total_compliant = 0

    for doc in docs:
        clauses = (
            db.query(PolicyClause)
            .filter(PolicyClause.document_id == doc.id)
            .order_by(PolicyClause.order_index.asc())
            .all()
        )
        clause_rows: list[dict[str, Any]] = []
        doc_assessed = 0
        doc_compliant = 0
        doc_violated = 0
        doc_pending = 0

        for cl in clauses:
            linked_rules = rules_by_clause.get(cl.id, [])
            active_rules = [r for r in linked_rules if r.status == "active"]

            if cl.automation_status == "informational":
                status = "informational"
                open_cnt = 0
                waived_cnt = 0
            elif cl.automation_status == "manual_attestation":
                doc_assessed += 1
                total_assessed += 1
                open_cnt = 0
                waived_cnt = 0
                if cl.attestation_status == "compliant":
                    status = "compliant"
                    doc_compliant += 1
                    total_compliant += 1
                elif cl.attestation_status == "non_compliant":
                    status = "violated"
                    doc_violated += 1
                elif cl.attestation_status == "not_applicable":
                    status = "informational"
                    doc_assessed -= 1
                    total_assessed -= 1
                else:
                    status = "pending_attestation"
                    doc_pending += 1
            else:
                doc_assessed += 1
                total_assessed += 1
                rule_findings = [f for r in active_rules for f in findings_by_rule.get(r.id, [])]
                open_cnt = sum(1 for f in rule_findings if f.status in ("open", "in_review"))
                waived_cnt = sum(1 for f in rule_findings if f.status == "waived")
                if not active_rules:
                    status = "draft_unconfigured"
                    doc_pending += 1
                elif open_cnt > 0:
                    status = "violated"
                    doc_violated += 1
                elif waived_cnt > 0:
                    status = "waived"
                    doc_compliant += 1
                    total_compliant += 1
                else:
                    status = "compliant"
                    doc_compliant += 1
                    total_compliant += 1

            clause_rows.append(
                {
                    "clause_id": cl.id,
                    "clause_ref": cl.clause_ref,
                    "heading": cl.heading,
                    "text": cl.text,
                    "automation_status": cl.automation_status,
                    "attestation_status": cl.attestation_status,
                    "attestation_note": cl.attestation_note,
                    "compliance_status": status,
                    "open_findings": open_cnt,
                    "waived_findings": waived_cnt,
                    "rules": [
                        {
                            "id": r.id,
                            "code": r.code,
                            "name": r.name,
                            "rule_type": r.rule_type,
                            "severity": r.severity,
                            "status": r.status,
                        }
                        for r in linked_rules
                    ],
                }
            )

        compliance_pct = round((doc_compliant / doc_assessed) * 100.0, 1) if doc_assessed else 100.0
        doc_cards.append(
            {
                "document_id": doc.id,
                "title": doc.title,
                "version": doc.version,
                "source_type": doc.source_type,
                "clauses_total": len(clauses),
                "clauses_assessed": doc_assessed,
                "clauses_compliant": doc_compliant,
                "clauses_violated": doc_violated,
                "clauses_pending": doc_pending,
                "compliance_pct": compliance_pct,
                "clauses": clause_rows,
            }
        )

    overall_pct = round((total_compliant / total_assessed) * 100.0, 1) if total_assessed else 100.0
    return {
        "overall_compliance_pct": overall_pct,
        "documents_count": len(doc_cards),
        "total_assessed_clauses": total_assessed,
        "total_compliant_clauses": total_compliant,
        "documents": doc_cards,
    }
