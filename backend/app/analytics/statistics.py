from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.db.models import Finding
from app.graph.effective_access import materialize_all_identity_access
from app.graph.engine import graph_manager
from app.policy.scorecard import build_compliance_scorecard


def compute_workspace_statistics(
    db: Session,
    workspace_id: str,
    *,
    department: str | None = None,
    system_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
) -> dict[str, Any]:
    """Compute cross-filterable graphical and statistical aggregates plus drill-down tables."""
    wg = graph_manager.get(db, workspace_id)
    eff_all = materialize_all_identity_access(wg, include_escalation=False, active_accounts_only=True)
    scorecard = build_compliance_scorecard(db, workspace_id)
    all_findings = db.query(Finding).filter_by(workspace_id=workspace_id).all()
    open_findings = [f for f in all_findings if f.status in ("open", "in_review")]

    # Map accounts per identity & per system
    accounts_by_ident: dict[str, list[Any]] = {}
    for acc in wg.accounts.values():
        if acc.identity_id:
            accounts_by_ident.setdefault(acc.identity_id, []).append(acc)

    # Open finding counts per identity
    findings_by_ident: dict[str, list[Finding]] = {}
    for f in open_findings:
        if f.subject_type == "identity":
            findings_by_ident.setdefault(f.subject_id, []).append(f)
        elif f.subject_type == "account":
            acc = wg.accounts.get(f.subject_id)
            if acc and acc.identity_id:
                findings_by_ident.setdefault(acc.identity_id, []).append(f)

    # 1. Department Privilege & Risk Matrix (unfiltered for overview comparison, highlights active filter)
    dept_buckets: dict[str, dict[str, Any]] = {}
    for iid, ident in wg.identities.items():
        dept = ident.department or "Unassigned"
        b = dept_buckets.setdefault(
            dept,
            {
                "department": dept,
                "identities": 0,
                "active_identities": 0,
                "privileged_identities": 0,
                "total_effective_access": 0,
                "total_risk": 0.0,
                "open_findings": 0,
                "outliers": 0,
            },
        )
        b["identities"] += 1
        if ident.status == "active":
            b["active_identities"] += 1
        eff = eff_all.get(iid, {})
        b["total_effective_access"] += len(eff)
        if any(e["is_privileged"] or e["sensitivity"] == "critical" for e in eff.values()):
            b["privileged_identities"] += 1
        b["total_risk"] += float(ident.risk_score or 0.0)
        ident_f = findings_by_ident.get(iid, [])
        b["open_findings"] += len(ident_f)
        b["outliers"] += sum(
            1 for f in ident_f if f.anomaly_type in ("peer_group_outlier", "privilege_creep")
        )

    dept_matrix: list[dict[str, Any]] = []
    for dept, b in dept_buckets.items():
        cnt = max(b["identities"], 1)
        dept_matrix.append(
            {
                "department": dept,
                "identities": b["identities"],
                "privileged_identities": b["privileged_identities"],
                "privileged_pct": round((b["privileged_identities"] / cnt) * 100.0, 1),
                "avg_effective_access": round(b["total_effective_access"] / cnt, 1),
                "avg_risk_score": round(b["total_risk"] / cnt, 1),
                "open_findings": b["open_findings"],
                "outliers": b["outliers"],
            }
        )
    dept_matrix.sort(key=lambda x: (-x["privileged_identities"], -x["open_findings"], x["department"]))

    # 2. System Correlation & Account Health
    system_health: list[dict[str, Any]] = []
    for sid, sys in sorted(wg.systems.items(), key=lambda kv: kv[1].name):
        sys_accs = [a for a in wg.accounts.values() if a.system_id == sid]
        total_a = len(sys_accs)
        linked_a = sum(1 for a in sys_accs if a.identity_id is not None)
        non_human_a = sum(
            1 for a in sys_accs if a.identity_id is None and not a.is_orphan and a.account_type in ("service", "shared", "break_glass")
        )
        orphan_a = sum(1 for a in sys_accs if a.is_orphan and a.status == "active")
        priv_a = sum(1 for a in sys_accs if a.is_privileged)
        if total_a == 0 and sys.kind == "hr":
            continue
        corr_pct = round(((linked_a + non_human_a) / total_a) * 100.0, 1) if total_a else 100.0
        system_health.append(
            {
                "system_id": sid,
                "system_name": sys.name,
                "kind": sys.kind,
                "total_accounts": total_a,
                "linked_accounts": linked_a,
                "service_shared_accounts": non_human_a,
                "orphan_accounts": orphan_a,
                "privileged_accounts": priv_a,
                "correlation_rate_pct": corr_pct,
            }
        )

    # 3. Filtered Identities & Drill-down Computation
    filtered_ident_ids: list[str] = []
    for iid, ident in wg.identities.items():
        if department and (ident.department or "Unassigned").lower() != department.lower():
            continue
        if status and ident.status.lower() != status.lower():
            continue
        if system_id:
            has_sys_acc = any(a.system_id == system_id for a in accounts_by_ident.get(iid, []))
            has_sys_eff = any(e.get("system_id") == system_id for e in eff_all.get(iid, {}).values())
            if not (has_sys_acc or has_sys_eff):
                continue
        if severity:
            if not any(f.severity.lower() == severity.lower() for f in findings_by_ident.get(iid, [])):
                continue
        filtered_ident_ids.append(iid)

    # 4. Hop-Depth Distribution (scoped to filtered identities)
    hop_buckets = {
        "Direct (1-2 hops)": {"grants": 0, "identities": set()},
        "Nested (3-4 hops)": {"grants": 0, "identities": set()},
        "Deep (5 hops)": {"grants": 0, "identities": set()},
        "Excessive (6+ hops)": {"grants": 0, "identities": set()},
    }
    risk_buckets = {
        "No Risk (0)": 0,
        "Low (1-39)": 0,
        "Medium (40-69)": 0,
        "High (70-89)": 0,
        "Critical (90-100)": 0,
    }
    entitlement_holders: dict[str, int] = {}
    drilldown_identities: list[dict[str, Any]] = []
    total_eff_grants = 0
    max_hop_observed = 0

    for iid in filtered_ident_ids:
        ident = wg.identities[iid]
        eff = eff_all.get(iid, {})
        if system_id:
            eff = {k: v for k, v in eff.items() if v.get("system_id") == system_id}

        total_eff_grants += len(eff)
        max_h = 0
        priv_cnt = 0
        for ae_id, entry in eff.items():
            entitlement_holders[ae_id] = entitlement_holders.get(ae_id, 0) + 1
            h = int(entry["min_hops"])
            max_h = max(max_h, h)
            max_hop_observed = max(max_hop_observed, h)
            if entry["is_privileged"] or entry["sensitivity"] in ("high", "critical"):
                priv_cnt += 1
            if h <= 2:
                bkey = "Direct (1-2 hops)"
            elif h <= 4:
                bkey = "Nested (3-4 hops)"
            elif h == 5:
                bkey = "Deep (5 hops)"
            else:
                bkey = "Excessive (6+ hops)"
            hop_buckets[bkey]["grants"] += 1
            hop_buckets[bkey]["identities"].add(iid)

        rs = float(ident.risk_score or 0.0)
        if rs <= 0:
            risk_buckets["No Risk (0)"] += 1
        elif rs < 40:
            risk_buckets["Low (1-39)"] += 1
        elif rs < 70:
            risk_buckets["Medium (40-69)"] += 1
        elif rs < 90:
            risk_buckets["High (70-89)"] += 1
        else:
            risk_buckets["Critical (90-100)"] += 1

        ident_f = findings_by_ident.get(iid, [])
        drilldown_identities.append(
            {
                "id": iid,
                "employee_id": ident.employee_id,
                "display_name": ident.display_name,
                "department": ident.department or "Unassigned",
                "title": ident.title or "",
                "status": ident.status,
                "employment_type": ident.employment_type,
                "account_count": len(accounts_by_ident.get(iid, [])),
                "effective_access_count": len(eff),
                "privileged_count": priv_cnt,
                "max_hops": max_h,
                "open_findings": len(ident_f),
                "risk_score": rs,
            }
        )

    drilldown_identities.sort(key=lambda x: (-x["risk_score"], -x["privileged_count"], x["display_name"]))

    # 5. Findings Breakdown (filtered)
    filtered_ident_set = set(filtered_ident_ids)
    filtered_findings: list[Finding] = []
    for f in open_findings:
        if severity and f.severity.lower() != severity.lower():
            continue
        if department or system_id or status:
            if f.subject_type == "identity" and f.subject_id not in filtered_ident_set:
                continue
            if f.subject_type == "account":
                acc = wg.accounts.get(f.subject_id)
                if system_id and (not acc or acc.system_id != system_id):
                    continue
                if (department or status) and (not acc or acc.identity_id not in filtered_ident_set):
                    continue
            if f.subject_type == "access_element":
                if system_id:
                    ae = wg.access_elements.get(f.subject_id)
                    if not ae or ae.system_id != system_id:
                        continue
                if (department or status) and f.subject_id not in entitlement_holders:
                    continue
        filtered_findings.append(f)

    sev_stacked = {
        s: {"severity": s, "policy_violation": 0, "anomaly": 0, "total": 0}
        for s in ("critical", "high", "medium", "low")
    }
    category_counts: dict[str, int] = {}
    for f in filtered_findings:
        s = f.severity if f.severity in sev_stacked else "medium"
        if f.finding_kind == "policy_violation":
            sev_stacked[s]["policy_violation"] += 1
        else:
            sev_stacked[s]["anomaly"] += 1
        sev_stacked[s]["total"] += 1

        cat = f.anomaly_type or (f.title.split("[", 1)[0].strip() if "[" in f.title else f.finding_kind)
        category_counts[cat] = category_counts.get(cat, 0) + 1

    # Top privileged entitlements in scope
    top_priv_aes: list[dict[str, Any]] = []
    for ae_id, holders in entitlement_holders.items():
        ae = wg.access_elements.get(ae_id)
        if not ae or not (ae.is_privileged or ae.sensitivity in ("high", "critical")):
            continue
        sys_name = wg.systems[ae.system_id].name if ae.system_id in wg.systems else ""
        top_priv_aes.append(
            {
                "access_element_id": ae_id,
                "name": ae.name,
                "kind": ae.kind,
                "system_name": sys_name,
                "sensitivity": ae.sensitivity,
                "holder_count": holders,
            }
        )
    top_priv_aes.sort(key=lambda x: (-x["holder_count"], x["name"]))

    # Summary KPIs
    total_acc = len(wg.accounts)
    corr_acc = sum(1 for a in wg.accounts.values() if a.identity_id is not None or not a.is_orphan)
    orphan_acc = sum(1 for a in wg.accounts.values() if a.is_orphan and a.status == "active")
    priv_holders = sum(1 for row in drilldown_identities if row["privileged_count"] > 0)
    avg_eff = round(total_eff_grants / max(len(filtered_ident_ids), 1), 1)

    return {
        "applied_filters": {
            "department": department or None,
            "system_id": system_id or None,
            "severity": severity or None,
            "status": status or None,
        },
        "summary_kpis": {
            "identities_in_scope": len(filtered_ident_ids),
            "total_identities": len(wg.identities),
            "privileged_holders": priv_holders,
            "avg_effective_access": avg_eff,
            "max_hop_depth": max_hop_observed,
            "open_findings_in_scope": len(filtered_findings),
            "correlation_rate_pct": round((corr_acc / total_acc) * 100.0, 1) if total_acc else 100.0,
            "orphan_accounts": orphan_acc,
            "compliance_pct": scorecard["overall_compliance_pct"],
        },
        "department_privilege_matrix": dept_matrix,
        "system_correlation_health": system_health,
        "hop_depth_distribution": [
            {
                "bucket": k,
                "grants": v["grants"],
                "identities": len(v["identities"]),
            }
            for k, v in hop_buckets.items()
        ],
        "risk_score_distribution": [{"bucket": k, "identities": v} for k, v in risk_buckets.items()],
        "findings_by_severity": list(sev_stacked.values()),
        "findings_by_category": [
            {"category": k, "count": v}
            for k, v in sorted(category_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
        ],
        "top_privileged_entitlements": top_priv_aes[:10],
        "drilldown_identities": drilldown_identities[:60],
        "drilldown_findings": [
            {
                "id": f.id,
                "finding_kind": f.finding_kind,
                "anomaly_type": f.anomaly_type,
                "severity": f.severity,
                "risk_score": f.risk_score,
                "status": f.status,
                "subject_type": f.subject_type,
                "subject_id": f.subject_id,
                "subject_label": f.subject_label,
                "title": f.title,
                "explanation": f.explanation,
            }
            for f in sorted(filtered_findings, key=lambda x: (-x.risk_score, x.title))[:60]
        ],
    }
