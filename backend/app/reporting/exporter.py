from __future__ import annotations

import csv
import html
import io
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.db.models import AccessElement, Account, Finding, Identity, PolicyRule, System, Waiver, Workspace
from app.policy.scorecard import build_compliance_scorecard


def export_findings_csv(db: Session, workspace_id: str) -> str:
    findings = (
        db.query(Finding)
        .filter(Finding.workspace_id == workspace_id)
        .order_by(Finding.risk_score.desc())
        .all()
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "id",
            "finding_kind",
            "severity",
            "risk_score",
            "status",
            "subject_type",
            "subject_label",
            "title",
            "explanation",
            "first_seen_at",
            "last_seen_at",
        ]
    )
    for f in findings:
        writer.writerow(
            [
                f.id,
                f.finding_kind,
                f.severity,
                f.risk_score,
                f.status,
                f.subject_type,
                f.subject_label,
                f.title,
                f.explanation,
                f.first_seen_at.isoformat() if f.first_seen_at else "",
                f.last_seen_at.isoformat() if f.last_seen_at else "",
            ]
        )
    return buf.getvalue()


def export_compliance_json(db: Session, workspace_id: str) -> str:
    ws = db.query(Workspace).filter(Workspace.id == workspace_id).first()
    scorecard = build_compliance_scorecard(db, workspace_id)
    findings = (
        db.query(Finding)
        .filter(Finding.workspace_id == workspace_id)
        .order_by(Finding.risk_score.desc())
        .all()
    )
    waivers = (
        db.query(Waiver)
        .join(Finding, Waiver.finding_id == Finding.id)
        .filter(Finding.workspace_id == workspace_id)
        .all()
    )
    payload: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(),
        "workspace": {"id": ws.id, "name": ws.name} if ws else {"id": workspace_id},
        "counts": {
            "systems": db.query(System).filter_by(workspace_id=workspace_id).count(),
            "identities": db.query(Identity).filter_by(workspace_id=workspace_id).count(),
            "accounts": db.query(Account).filter_by(workspace_id=workspace_id).count(),
            "access_elements": db.query(AccessElement).filter_by(workspace_id=workspace_id).count(),
            "active_rules": db.query(PolicyRule).filter_by(workspace_id=workspace_id, status="active").count(),
            "open_findings": sum(1 for f in findings if f.status in ("open", "in_review")),
        },
        "compliance_scorecard": scorecard,
        "findings": [
            {
                "id": f.id,
                "kind": f.finding_kind,
                "anomaly_type": f.anomaly_type,
                "severity": f.severity,
                "risk_score": f.risk_score,
                "status": f.status,
                "subject": f.subject_label,
                "title": f.title,
                "explanation": f.explanation,
                "evidence": f.evidence,
            }
            for f in findings
        ],
        "waivers": [
            {
                "finding_id": w.finding_id,
                "reason": w.reason,
                "approved_by": w.approved_by,
                "expires_at": w.expires_at.isoformat() if w.expires_at else None,
            }
            for w in waivers
        ],
    }
    return json.dumps(payload, indent=2)


def export_executive_html(db: Session, workspace_id: str) -> str:
    ws = db.query(Workspace).filter(Workspace.id == workspace_id).first()
    ws_name = html.escape(ws.name if ws else workspace_id)
    scorecard = build_compliance_scorecard(db, workspace_id)
    findings = (
        db.query(Finding)
        .filter(Finding.workspace_id == workspace_id, Finding.status.in_(["open", "in_review", "waived"]))
        .order_by(Finding.risk_score.desc())
        .limit(100)
        .all()
    )
    ident_count = db.query(Identity).filter_by(workspace_id=workspace_id).count()
    acc_count = db.query(Account).filter_by(workspace_id=workspace_id).count()
    orphan_count = db.query(Account).filter_by(workspace_id=workspace_id, is_orphan=True, status="active").count()
    open_crit = sum(1 for f in findings if f.status in ("open", "in_review") and f.severity == "critical")

    rows_html = []
    for f in findings:
        sev_cls = f"sev-{html.escape(f.severity)}"
        rows_html.append(
            f"<tr>"
            f"<td><span class='badge {sev_cls}'>{html.escape(f.severity.upper())}</span></td>"
            f"<td>{html.escape(f.finding_kind)}</td>"
            f"<td>{html.escape(f.status)}</td>"
            f"<td><strong>{html.escape(f.title)}</strong><br><small>{html.escape(f.explanation)}</small></td>"
            f"<td>{f.risk_score:.0f}</td>"
            f"</tr>"
        )

    doc_rows = []
    for d in scorecard["documents"]:
        doc_rows.append(
            f"<tr><td>{html.escape(d['title'])}</td><td>{d['clauses_compliant']}/{d['clauses_assessed']}</td>"
            f"<td>{d['clauses_violated']}</td><td><strong>{d['compliance_pct']}%</strong></td></tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>IAM Compliance & Analytics Report — {ws_name}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; color: #0f172a; margin: 32px; background: #f8fafc; }}
  h1, h2 {{ color: #0f172a; }}
  .meta {{ color: #475569; margin-bottom: 24px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 28px; }}
  .kpi {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 16px; }}
  .kpi-val {{ font-size: 26px; font-weight: 700; margin-top: 6px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; margin-bottom: 28px; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #e2e8f0; text-align: left; vertical-align: top; font-size: 13px; }}
  th {{ background: #f1f5f9; font-weight: 600; }}
  .badge {{ padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; color: #fff; }}
  .sev-critical {{ background: #dc2626; }} .sev-high {{ background: #ea580c; }}
  .sev-medium {{ background: #ca8a04; }} .sev-low {{ background: #2563eb; }}
</style>
</head>
<body>
  <h1>IAM Policy & Analytics Executive Report</h1>
  <div class="meta">Workspace: <strong>{ws_name}</strong> | Generated: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}</div>
  <div class="kpis">
    <div class="kpi"><div>Policy Compliance</div><div class="kpi-val">{scorecard['overall_compliance_pct']}%</div></div>
    <div class="kpi"><div>Identities</div><div class="kpi-val">{ident_count}</div></div>
    <div class="kpi"><div>Accounts</div><div class="kpi-val">{acc_count}</div></div>
    <div class="kpi"><div>Active Orphans</div><div class="kpi-val">{orphan_count}</div></div>
    <div class="kpi"><div>Open Critical Findings</div><div class="kpi-val" style="color:#dc2626">{open_crit}</div></div>
  </div>
  <h2>Policy Document Compliance Scorecard</h2>
  <table>
    <thead><tr><th>Policy Document</th><th>Compliant Clauses</th><th>Violated</th><th>Compliance %</th></tr></thead>
    <tbody>{''.join(doc_rows) or '<tr><td colspan="4">No policy documents uploaded.</td></tr>'}</tbody>
  </table>
  <h2>Active Findings & Violations Register (Top 100 by Risk)</h2>
  <table>
    <thead><tr><th>Severity</th><th>Kind</th><th>Status</th><th>Finding & Explanation</th><th>Risk</th></tr></thead>
    <tbody>{''.join(rows_html) or '<tr><td colspan="5">No open findings.</td></tr>'}</tbody>
  </table>
</body>
</html>"""
