from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import Finding, PolicyRule, Waiver
from app.db.session import record_audit
from app.graph.effective_access import (
    GraphOverlay,
    detect_hierarchy_cycles,
    materialize_all_identity_access,
)
from app.graph.engine import WorkspaceGraph
from app.policy.dsl import SEVERITY_BASE_RISK, match_access_selector, match_identity_condition


@dataclass
class EvaluatedFinding:
    finding_kind: str  # policy_violation | anomaly
    rule_id: str | None
    anomaly_type: str | None
    fingerprint: str
    severity: str
    risk_score: float
    subject_type: str
    subject_id: str
    subject_label: str
    title: str
    explanation: str
    evidence: dict[str, Any]


def _fp(*parts: str) -> str:
    joined = "|".join(parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:40]


def _identity_attr_dict(ident: Any) -> dict[str, Any]:
    return {
        "employee_id": ident.employee_id,
        "display_name": ident.display_name,
        "email": ident.email,
        "status": ident.status,
        "employment_type": ident.employment_type,
        "department": ident.department,
        "title": ident.title,
        "location": ident.location,
        "cost_center": ident.cost_center,
        **(ident.attributes or {}),
    }


def _enrich_eff_entry(wg: WorkspaceGraph, ae_id: str, entry: dict[str, Any]) -> dict[str, Any]:
    ae = wg.access_elements.get(ae_id)
    if ae and "native_id" not in entry:
        return {**entry, "native_id": ae.native_id}
    return entry


def evaluate_policy_rules(
    wg: WorkspaceGraph,
    rules: list[PolicyRule],
    *,
    workspace_settings: dict[str, Any] | None = None,
    overlay: GraphOverlay | None = None,
    now: datetime | None = None,
) -> list[EvaluatedFinding]:
    """Deterministically evaluate active PolicyRules against the in-memory workspace graph."""
    now_dt = now or datetime.now(UTC)
    ws_cfg = workspace_settings or {}
    active_rules = [r for r in rules if r.status == "active"]
    if not active_rules:
        return []

    # Lazily materialized effective access caches keyed by (include_escalation, active_accounts_only)
    eff_maps: dict[tuple[bool, bool], dict[str, dict[str, dict[str, Any]]]] = {}

    def get_eff(include_esc: bool, active_only: bool) -> dict[str, dict[str, dict[str, Any]]]:
        k = (include_esc, active_only)
        if k not in eff_maps:
            eff_maps[k] = materialize_all_identity_access(
                wg,
                include_escalation=include_esc,
                active_accounts_only=active_only,
                overlay=overlay,
            )
        return eff_maps[k]

    findings: list[EvaluatedFinding] = []
    disabled_acc_overlay = overlay.disabled_account_ids if overlay else set()

    for rule in active_rules:
        dsl = rule.dsl_spec or {}
        scope = dsl.get("scope", {})
        spec = dsl.get("spec", dsl)
        include_esc = bool(scope.get("include_escalation_paths", False))
        active_only = bool(scope.get("active_accounts_only", True))
        base_risk = SEVERITY_BASE_RISK.get(rule.severity, 50.0)

        if rule.rule_type == "sod":
            conflict_sets = spec.get("conflict_sets", [])
            min_sets = int(spec.get("min_conflict_sets", 2))
            exempt = spec.get("exempt_identities", {})
            exempt_depts = {d.lower() for d in exempt.get("department_in", [])}
            eff_all = get_eff(include_esc, active_only)

            for ident_id, ident in wg.identities.items():
                if (ident.department or "").lower() in exempt_depts:
                    continue
                ident_eff = eff_all.get(ident_id, {})
                matched_sets: list[dict[str, Any]] = []
                for cset in conflict_sets:
                    sel = cset.get("selector", {})
                    hits = []
                    for ae_id, entry in ident_eff.items():
                        enriched = _enrich_eff_entry(wg, ae_id, entry)
                        if match_access_selector(enriched, sel):
                            hits.append(enriched)
                    if hits:
                        matched_sets.append({"label": cset.get("label", "Conflict Set"), "matches": hits})

                if len(matched_sets) >= min_sets:
                    labels = " + ".join(ms["label"] for ms in matched_sets)
                    sample_paths = []
                    for ms in matched_sets:
                        m0 = ms["matches"][0]
                        sample_paths.append(
                            {
                                "conflict_side": ms["label"],
                                "access_element": m0["name"],
                                "system": m0["system_name"],
                                "min_hops": m0["min_hops"],
                                "paths": m0["paths"][:2],
                            }
                        )
                    risk = min(100.0, base_risk + (10.0 if any(m["is_privileged"] for ms in matched_sets for m in ms["matches"]) else 0.0))
                    findings.append(
                        EvaluatedFinding(
                            finding_kind="policy_violation",
                            rule_id=rule.id,
                            anomaly_type=None,
                            fingerprint=_fp("policy", rule.id, ident_id),
                            severity=rule.severity,
                            risk_score=risk,
                            subject_type="identity",
                            subject_id=ident_id,
                            subject_label=ident.display_name,
                            title=f"SoD Violation [{rule.code}]: {ident.display_name} ({labels})",
                            explanation=(
                                f"{ident.display_name} ({ident.department or 'Unknown Dept'}) holds conflicting effective access across "
                                f"{labels}."
                            ),
                            evidence={
                                "rule_code": rule.code,
                                "clause_id": rule.clause_id,
                                "conflicting_sets": sample_paths,
                            },
                        )
                    )

        elif rule.rule_type == "abac_constraint":
            target_sel = spec.get("target_access", {})
            mode = spec.get("mode", "forbid_when")  # forbid_when | require_all
            id_cond = spec.get("identity_condition", {})
            eff_all = get_eff(include_esc, active_only)

            for ident_id, ident in wg.identities.items():
                ident_eff = eff_all.get(ident_id, {})
                matched_targets = [
                    _enrich_eff_entry(wg, ae_id, e)
                    for ae_id, e in ident_eff.items()
                    if match_access_selector(_enrich_eff_entry(wg, ae_id, e), target_sel)
                ]
                if not matched_targets:
                    continue
                cond_holds = match_identity_condition(_identity_attr_dict(ident), id_cond)
                violated = cond_holds if mode == "forbid_when" else (not cond_holds)
                if violated:
                    t_names = ", ".join(m["name"] for m in matched_targets[:4])
                    findings.append(
                        EvaluatedFinding(
                            finding_kind="policy_violation",
                            rule_id=rule.id,
                            anomaly_type=None,
                            fingerprint=_fp("policy", rule.id, ident_id),
                            severity=rule.severity,
                            risk_score=min(100.0, base_risk + 5.0),
                            subject_type="identity",
                            subject_id=ident_id,
                            subject_label=ident.display_name,
                            title=f"Policy Violation [{rule.code}]: {ident.display_name} holds restricted access",
                            explanation=(
                                f"{ident.display_name} ({ident.employment_type}, {ident.department or 'No Dept'}) violates '{rule.name}' "
                                f"with effective access to: {t_names}."
                            ),
                            evidence={
                                "rule_code": rule.code,
                                "clause_id": rule.clause_id,
                                "matched_access": [
                                    {
                                        "access_element": m["name"],
                                        "system": m["system_name"],
                                        "min_hops": m["min_hops"],
                                        "paths": m["paths"][:2],
                                    }
                                    for m in matched_targets[:5]
                                ],
                            },
                        )
                    )

        elif rule.rule_type == "lifecycle_hygiene":
            check = spec.get("check")
            grace_hours = int(spec.get("grace_period_hours", 24))
            eff_all = get_eff(False, True)

            for ident_id, ident in wg.identities.items():
                if check in ("terminated_with_active_access", "terminated_with_active_account"):
                    if ident.status != "terminated":
                        continue
                    if ident.termination_date:
                        td = ident.termination_date
                        if td.tzinfo is None:
                            td = td.replace(tzinfo=UTC)
                        if now_dt - td < timedelta(hours=grace_hours):
                            continue
                    active_accs = [
                        a
                        for a in wg.accounts.values()
                        if a.identity_id == ident_id and a.status == "active" and a.id not in disabled_acc_overlay
                    ]
                    eff_items = eff_all.get(ident_id, {})
                    if active_accs and (check == "terminated_with_active_account" or eff_items):
                        findings.append(
                            EvaluatedFinding(
                                finding_kind="policy_violation",
                                rule_id=rule.id,
                                anomaly_type=None,
                                fingerprint=_fp("policy", rule.id, ident_id),
                                severity=rule.severity,
                                risk_score=min(100.0, base_risk + 10.0),
                                subject_type="identity",
                                subject_id=ident_id,
                                subject_label=ident.display_name,
                                title=f"Leaver Violation [{rule.code}]: Terminated user {ident.display_name} retains active access",
                                explanation=(
                                    f"Terminated identity {ident.display_name} still has {len(active_accs)} active account(s) "
                                    f"and {len(eff_items)} effective access element(s) past the {grace_hours}h revocation window."
                                ),
                                evidence={
                                    "rule_code": rule.code,
                                    "clause_id": rule.clause_id,
                                    "active_accounts": [
                                        {"account_id": a.id, "username": a.username, "system": wg.systems[a.system_id].name if a.system_id in wg.systems else ""}
                                        for a in active_accs
                                    ],
                                    "effective_access_count": len(eff_items),
                                    "sample_paths": [e["paths"][0] for e in list(eff_items.values())[:3] if e["paths"]],
                                },
                            )
                        )
                elif check == "pre_hire_active_account" and ident.status == "pre_hire":
                    active_accs = [
                        a for a in wg.accounts.values() if a.identity_id == ident_id and a.status == "active" and a.id not in disabled_acc_overlay
                    ]
                    if active_accs:
                        findings.append(
                            EvaluatedFinding(
                                finding_kind="policy_violation",
                                rule_id=rule.id,
                                anomaly_type=None,
                                fingerprint=_fp("policy", rule.id, ident_id),
                                severity=rule.severity,
                                risk_score=base_risk,
                                subject_type="identity",
                                subject_id=ident_id,
                                subject_label=ident.display_name,
                                title=f"Pre-Hire Active Account [{rule.code}]: {ident.display_name}",
                                explanation=f"Pre-hire identity {ident.display_name} already has {len(active_accs)} active account(s).",
                                evidence={"rule_code": rule.code, "active_accounts": [a.username for a in active_accs]},
                            )
                        )

        elif rule.rule_type == "account_hygiene":
            check = spec.get("check")
            dormant_days = int(spec.get("dormant_days", ws_cfg.get("dormant_days", 90)))
            cutoff = now_dt - timedelta(days=dormant_days)

            for acc_id, acc in wg.accounts.items():
                if acc.status != "active" or acc_id in disabled_acc_overlay:
                    continue
                sys_name = wg.systems[acc.system_id].name if acc.system_id in wg.systems else "System"

                if check == "orphan_active_account" and acc.is_orphan and acc.identity_id is None:
                    findings.append(
                        EvaluatedFinding(
                            finding_kind="policy_violation",
                            rule_id=rule.id,
                            anomaly_type=None,
                            fingerprint=_fp("policy", rule.id, acc_id),
                            severity=rule.severity,
                            risk_score=min(100.0, base_risk + (15.0 if acc.is_privileged else 0.0)),
                            subject_type="account",
                            subject_id=acc_id,
                            subject_label=f"{sys_name}:{acc.username}",
                            title=f"Orphan Account [{rule.code}]: {sys_name}:{acc.username}",
                            explanation=f"Active account '{acc.username}' on {sys_name} has no correlated HR identity or approved service-account classification.",
                            evidence={"rule_code": rule.code, "system": sys_name, "is_privileged": acc.is_privileged},
                        )
                    )
                elif check in ("dormant_account", "dormant_privileged_account"):
                    if check == "dormant_privileged_account" and not acc.is_privileged:
                        continue
                    if acc.last_login_at:
                        ll = acc.last_login_at
                        if ll.tzinfo is None:
                            ll = ll.replace(tzinfo=UTC)
                        if ll < cutoff:
                            days_idle = (now_dt - ll).days
                            findings.append(
                                EvaluatedFinding(
                                    finding_kind="policy_violation",
                                    rule_id=rule.id,
                                    anomaly_type=None,
                                    fingerprint=_fp("policy", rule.id, acc_id),
                                    severity=rule.severity,
                                    risk_score=min(100.0, base_risk + (10.0 if acc.is_privileged else 0.0)),
                                    subject_type="account",
                                    subject_id=acc_id,
                                    subject_label=f"{sys_name}:{acc.username}",
                                    title=f"Dormant Account [{rule.code}]: {sys_name}:{acc.username} ({days_idle}d idle)",
                                    explanation=(
                                        f"Active {'privileged ' if acc.is_privileged else ''}account '{acc.username}' on {sys_name} "
                                        f"has not logged in for {days_idle} days (policy limit: {dormant_days} days)."
                                    ),
                                    evidence={
                                        "rule_code": rule.code,
                                        "days_idle": days_idle,
                                        "dormant_days": dormant_days,
                                        "last_login_at": ll.isoformat(),
                                    },
                                )
                            )
                elif check == "unowned_service_account":
                    if acc.account_type in ("service", "shared", "break_glass") and not acc.owner_identity_id:
                        findings.append(
                            EvaluatedFinding(
                                finding_kind="policy_violation",
                                rule_id=rule.id,
                                anomaly_type=None,
                                fingerprint=_fp("policy", rule.id, acc_id),
                                severity=rule.severity,
                                risk_score=base_risk,
                                subject_type="account",
                                subject_id=acc_id,
                                subject_label=f"{sys_name}:{acc.username}",
                                title=f"Unowned Non-Human Account [{rule.code}]: {sys_name}:{acc.username}",
                                explanation=f"{acc.account_type.title()} account '{acc.username}' on {sys_name} has no assigned accountable human owner.",
                                evidence={"rule_code": rule.code, "account_type": acc.account_type, "system": sys_name},
                            )
                        )

        elif rule.rule_type == "path_constraint":
            check = spec.get("check")
            if check == "no_circular_groups":
                for cyc in detect_hierarchy_cycles(wg):
                    ids = sorted(n["entity_id"] for n in cyc)
                    names = " ↔ ".join(n["label"] for n in cyc)
                    findings.append(
                        EvaluatedFinding(
                            finding_kind="policy_violation",
                            rule_id=rule.id,
                            anomaly_type=None,
                            fingerprint=_fp("policy", rule.id, ",".join(ids)),
                            severity=rule.severity,
                            risk_score=base_risk,
                            subject_type="access_element",
                            subject_id=ids[0],
                            subject_label=names,
                            title=f"Circular Group Nesting [{rule.code}]: {names}",
                            explanation=f"Circular group/role inheritance detected involving {len(cyc)} access elements: {names}.",
                            evidence={"rule_code": rule.code, "cycle_nodes": cyc},
                        )
                    )
            elif check == "max_nesting_depth":
                max_hops = int(spec.get("max_hops", ws_cfg.get("max_nesting_depth", 5)))
                eff_all = get_eff(False, True)
                for ident_id, ident in wg.identities.items():
                    deep = [e for e in eff_all.get(ident_id, {}).values() if e["min_hops"] > max_hops]
                    if deep:
                        deepest = max(deep, key=lambda x: x["min_hops"])
                        findings.append(
                            EvaluatedFinding(
                                finding_kind="policy_violation",
                                rule_id=rule.id,
                                anomaly_type=None,
                                fingerprint=_fp("policy", rule.id, ident_id),
                                severity=rule.severity,
                                risk_score=base_risk,
                                subject_type="identity",
                                subject_id=ident_id,
                                subject_label=ident.display_name,
                                title=f"Excessive Nesting Depth [{rule.code}]: {ident.display_name} ({deepest['min_hops']} hops)",
                                explanation=(
                                    f"{ident.display_name} reaches {len(deep)} access element(s) via paths exceeding "
                                    f"{max_hops} hops (deepest: '{deepest['name']}' at {deepest['min_hops']} hops)."
                                ),
                                evidence={
                                    "rule_code": rule.code,
                                    "max_hops_allowed": max_hops,
                                    "deepest_hops": deepest["min_hops"],
                                    "sample_paths": deepest["paths"][:2],
                                },
                            )
                        )
            elif check == "forbid_escalation_to_critical":
                eff_esc = get_eff(True, True)
                for ident_id, ident in wg.identities.items():
                    esc_crit = [
                        e
                        for e in eff_esc.get(ident_id, {}).values()
                        if e["via_escalation"] and (e["sensitivity"] == "critical" or e["is_privileged"])
                    ]
                    if esc_crit:
                        names = ", ".join(e["name"] for e in esc_crit[:3])
                        findings.append(
                            EvaluatedFinding(
                                finding_kind="policy_violation",
                                rule_id=rule.id,
                                anomaly_type=None,
                                fingerprint=_fp("policy", rule.id, ident_id),
                                severity=rule.severity,
                                risk_score=min(100.0, base_risk + 10.0),
                                subject_type="identity",
                                subject_id=ident_id,
                                subject_label=ident.display_name,
                                title=f"Privilege Escalation Path [{rule.code}]: {ident.display_name} → {names}",
                                explanation=(
                                    f"{ident.display_name} can escalate via IMPERSONATES/CAN_DELEGATE edges to critical/privileged target(s): {names}."
                                ),
                                evidence={
                                    "rule_code": rule.code,
                                    "targets": [
                                        {"name": e["name"], "system": e["system_name"], "paths": e["paths"][:2]}
                                        for e in esc_crit[:3]
                                    ],
                                },
                            )
                        )

        elif rule.rule_type == "cardinality_limit":
            target_sel = spec.get("target_access", {})
            max_identities = int(spec.get("max_identities", 5))
            eff_all = get_eff(include_esc, active_only)

            # Group matching holders per access element
            holders_by_ae: dict[str, list[tuple[str, str]]] = {}
            for ident_id, ident in wg.identities.items():
                for ae_id, entry in eff_all.get(ident_id, {}).items():
                    if match_access_selector(_enrich_eff_entry(wg, ae_id, entry), target_sel):
                        holders_by_ae.setdefault(ae_id, []).append((ident_id, ident.display_name))

            for ae_id, holders in holders_by_ae.items():
                if len(holders) > max_identities:
                    ae = wg.access_elements[ae_id]
                    findings.append(
                        EvaluatedFinding(
                            finding_kind="policy_violation",
                            rule_id=rule.id,
                            anomaly_type=None,
                            fingerprint=_fp("policy", rule.id, ae_id),
                            severity=rule.severity,
                            risk_score=min(100.0, base_risk + 5.0),
                            subject_type="access_element",
                            subject_id=ae_id,
                            subject_label=ae.name,
                            title=f"Privilege Cap Exceeded [{rule.code}]: {ae.name} ({len(holders)}/{max_identities})",
                            explanation=(
                                f"Privileged element '{ae.name}' is effectively held by {len(holders)} identities, "
                                f"exceeding the policy maximum of {max_identities}."
                            ),
                            evidence={
                                "rule_code": rule.code,
                                "holder_count": len(holders),
                                "max_allowed": max_identities,
                                "holders": [{"identity_id": hid, "display_name": hname} for hid, hname in holders[:20]],
                            },
                        )
                    )

    return findings


def persist_findings(
    db: Session,
    *,
    workspace_id: str,
    evaluated: list[EvaluatedFinding],
    finding_kind: str,
    actor: str = "local-analyst",
) -> dict[str, int]:
    """Upsert deterministic findings by fingerprint, auto-resolve cleared findings, and honor active waivers."""
    now_dt = utcnow()
    existing_rows = (
        db.query(Finding)
        .filter(Finding.workspace_id == workspace_id, Finding.finding_kind == finding_kind)
        .all()
    )
    existing_by_fp = {f.fingerprint: f for f in existing_rows}
    active_fps: set[str] = set()

    created = 0
    updated = 0
    reopened = 0
    resolved = 0

    for item in evaluated:
        active_fps.add(item.fingerprint)
        row = existing_by_fp.get(item.fingerprint)
        if row is None:
            row = Finding(
                workspace_id=workspace_id,
                finding_kind=item.finding_kind,
                rule_id=item.rule_id,
                anomaly_type=item.anomaly_type,
                fingerprint=item.fingerprint,
                severity=item.severity,
                risk_score=item.risk_score,
                status="open",
                subject_type=item.subject_type,
                subject_id=item.subject_id,
                subject_label=item.subject_label,
                title=item.title,
                explanation=item.explanation,
                evidence=item.evidence,
                first_seen_at=now_dt,
                last_seen_at=now_dt,
            )
            db.add(row)
            created += 1
        else:
            row.severity = item.severity
            row.risk_score = item.risk_score
            row.subject_label = item.subject_label
            row.title = item.title
            row.explanation = item.explanation
            row.evidence = item.evidence
            row.last_seen_at = now_dt

            # Check if waived finding's waiver has expired
            if row.status == "waived":
                valid_waiver = (
                    db.query(Waiver)
                    .filter(
                        Waiver.finding_id == row.id,
                        Waiver.revoked_at.is_(None),
                        Waiver.expires_at > now_dt,
                    )
                    .first()
                )
                if valid_waiver is None:
                    row.status = "open"
                    reopened += 1
            elif row.status == "resolved":
                row.status = "open"
                row.resolved_at = None
                reopened += 1
            updated += 1

    # Auto-resolve previously active findings no longer detected
    for fp, row in existing_by_fp.items():
        if fp not in active_fps and row.status in ("open", "in_review"):
            row.status = "resolved"
            row.resolved_at = now_dt
            resolved += 1

    # Recompute identity risk scores across workspace
    db.flush()
    _refresh_identity_risk_scores(db, workspace_id)

    record_audit(
        db,
        workspace_id=workspace_id,
        actor=actor,
        action=f"assessment.{finding_kind}_run",
        entity_type="workspace",
        entity_id=workspace_id,
        details={"created": created, "updated": updated, "reopened": reopened, "resolved": resolved},
    )
    db.commit()
    from app.graph.engine import graph_manager

    graph_manager.invalidate(workspace_id)
    return {
        "total_detected": len(evaluated),
        "created": created,
        "updated": updated,
        "reopened": reopened,
        "resolved": resolved,
    }


def _refresh_identity_risk_scores(db: Session, workspace_id: str) -> None:
    from app.db.models import Account, Identity

    identities = db.query(Identity).filter(Identity.workspace_id == workspace_id).all()
    acc_to_ident = {
        a.id: a.identity_id
        for a in db.query(Account).filter(Account.workspace_id == workspace_id, Account.identity_id.is_not(None)).all()
    }
    open_findings = (
        db.query(Finding)
        .filter(Finding.workspace_id == workspace_id, Finding.status.in_(["open", "in_review"]))
        .all()
    )

    scores: dict[str, list[float]] = {}
    for f in open_findings:
        target_ident: str | None = None
        if f.subject_type == "identity":
            target_ident = f.subject_id
        elif f.subject_type == "account":
            target_ident = acc_to_ident.get(f.subject_id)
        if target_ident:
            scores.setdefault(target_ident, []).append(float(f.risk_score))

    for ident in identities:
        f_scores = sorted(scores.get(ident.id, []), reverse=True)
        if not f_scores:
            ident.risk_score = 0.0
        else:
            # Dominant finding + diminishing contribution from additional findings
            composite = f_scores[0] + sum(s * 0.15 for s in f_scores[1:5])
            ident.risk_score = round(min(100.0, composite), 1)
