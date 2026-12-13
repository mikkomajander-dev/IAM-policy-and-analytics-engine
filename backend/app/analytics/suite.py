from __future__ import annotations

import hashlib
import math
from datetime import UTC, datetime, timedelta
from typing import Any

from app.graph.effective_access import (
    detect_hierarchy_cycles,
    materialize_all_identity_access,
    resolve_effective_access,
)
from app.graph.engine import WorkspaceGraph
from app.policy.evaluator import EvaluatedFinding


def _fp(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:40]


def _resolve_peer_group(
    wg: WorkspaceGraph,
    target_id: str,
    min_size: int = 5,
) -> tuple[str, list[str]]:
    """Find best hierarchical HR peer cohort with >= min_size active identities."""
    ident = wg.identities[target_id]
    active_ids = [iid for iid, i in wg.identities.items() if i.status == "active"]

    tiers = [
        (
            f"{ident.department or 'Any'} / {ident.title or 'Any'} / {ident.location or 'Any'}",
            lambda i: i.department == ident.department and i.title == ident.title and i.location == ident.location,
            bool(ident.department and ident.title and ident.location),
        ),
        (
            f"{ident.department or 'Any'} / {ident.title or 'Any'}",
            lambda i: i.department == ident.department and i.title == ident.title,
            bool(ident.department and ident.title),
        ),
        (
            f"Manager:{ident.manager_external_key}",
            lambda i: i.manager_external_key == ident.manager_external_key,
            bool(ident.manager_external_key),
        ),
        (
            f"Department:{ident.department}",
            lambda i: i.department == ident.department,
            bool(ident.department),
        ),
    ]

    best_label = "Workspace Active Cohort"
    best_cohort = active_ids
    for label, pred, valid in tiers:
        if not valid:
            continue
        cohort = [iid for iid in active_ids if pred(wg.identities[iid])]
        if len(cohort) >= min_size:
            return label, cohort
        if len(cohort) > 1 and len(best_cohort) == len(active_ids):
            best_label = label
            best_cohort = cohort

    return best_label, best_cohort


def get_peer_group_comparison(
    wg: WorkspaceGraph,
    identity_id: str,
    *,
    min_peer_group_size: int = 5,
    rarity_threshold: float = 0.15,
) -> dict[str, Any]:
    """Return detailed peer-group access breakdown for an identity."""
    if identity_id not in wg.identities:
        return {"error": "Identity not found"}

    eff_all = materialize_all_identity_access(wg, include_escalation=False, active_accounts_only=True)
    cohort_label, cohort_ids = _resolve_peer_group(wg, identity_id, min_size=min_peer_group_size)
    peers = [pid for pid in cohort_ids if pid != identity_id]
    my_access = eff_all.get(identity_id, {})
    my_set = set(my_access.keys())

    # Entitlement prevalence across cohort
    cohort_size = max(len(cohort_ids), 1)
    prevalence: dict[str, int] = {}
    for cid in cohort_ids:
        for ae_id in eff_all.get(cid, {}):
            prevalence[ae_id] = prevalence.get(ae_id, 0) + 1

    # Mean Jaccard divergence vs peers
    jaccards: list[float] = []
    for pid in peers:
        p_set = set(eff_all.get(pid, {}).keys())
        union = my_set | p_set
        if not union:
            jaccards.append(1.0)
        else:
            jaccards.append(len(my_set & p_set) / len(union))
    mean_sim = sum(jaccards) / len(jaccards) if jaccards else 1.0
    divergence = round(1.0 - mean_sim, 3)

    entitlement_rows: list[dict[str, Any]] = []
    outlier_items: list[dict[str, Any]] = []
    for ae_id, entry in my_access.items():
        peer_holders = prevalence.get(ae_id, 1) - 1
        peer_pct = round(peer_holders / max(len(peers), 1), 3) if peers else 1.0
        is_outlier = len(peers) >= 2 and peer_pct <= rarity_threshold
        row = {
            "access_element_id": ae_id,
            "name": entry["name"],
            "kind": entry["kind"],
            "system_name": entry["system_name"],
            "is_privileged": entry["is_privileged"],
            "sensitivity": entry["sensitivity"],
            "peer_holders": peer_holders,
            "peer_total": len(peers),
            "peer_prevalence": peer_pct,
            "is_outlier": is_outlier,
            "min_hops": entry["min_hops"],
        }
        entitlement_rows.append(row)
        if is_outlier:
            outlier_items.append(row)

    # Common peer entitlements missing from this identity (useful for role mining)
    missing_common = []
    for ae_id, cnt in prevalence.items():
        if ae_id not in my_set and peers:
            pct = cnt / len(peers)
            if pct >= 0.75 and ae_id in wg.access_elements:
                ae = wg.access_elements[ae_id]
                missing_common.append(
                    {
                        "access_element_id": ae_id,
                        "name": ae.name,
                        "peer_prevalence": round(pct, 3),
                    }
                )

    entitlement_rows.sort(key=lambda x: (not x["is_outlier"], x["peer_prevalence"], -int(x["is_privileged"])))
    ident = wg.identities[identity_id]
    return {
        "identity_id": identity_id,
        "display_name": ident.display_name,
        "department": ident.department,
        "title": ident.title,
        "cohort_label": cohort_label,
        "cohort_size": cohort_size,
        "peer_count": len(peers),
        "divergence_score": divergence,
        "total_effective_access": len(my_set),
        "outlier_count": len(outlier_items),
        "entitlements": entitlement_rows,
        "missing_common_peer_access": missing_common[:10],
    }


def compute_blast_radius(wg: WorkspaceGraph, top_n: int = 20) -> dict[str, Any]:
    """Rank access elements (groups/roles) and identities by downstream privileged/critical blast radius."""
    eff_all = materialize_all_identity_access(wg, include_escalation=True, active_accounts_only=True)

    # 1. Identity blast radius: count of reachable privileged/critical elements + cross-system reach
    identity_scores: list[dict[str, Any]] = []
    ae_holder_count: dict[str, int] = {}

    for ident_id, ident in wg.identities.items():
        eff = eff_all.get(ident_id, {})
        for ae_id in eff:
            ae_holder_count[ae_id] = ae_holder_count.get(ae_id, 0) + 1
        priv_items = [e for e in eff.values() if e["is_privileged"] or e["sensitivity"] in ("high", "critical")]
        crit_items = [e for e in eff.values() if e["sensitivity"] == "critical"]
        systems_reached = {e["system_name"] for e in eff.values() if e.get("system_name")}
        esc_items = [e for e in eff.values() if e["via_escalation"]]
        blast = len(crit_items) * 5 + len(priv_items) * 2 + len(systems_reached) * 2 + len(esc_items) * 4
        if blast > 0:
            identity_scores.append(
                {
                    "identity_id": ident_id,
                    "display_name": ident.display_name,
                    "department": ident.department,
                    "status": ident.status,
                    "total_effective_access": len(eff),
                    "privileged_count": len(priv_items),
                    "critical_count": len(crit_items),
                    "escalation_targets": len(esc_items),
                    "systems_reached": sorted(systems_reached),
                    "blast_score": blast,
                }
            )

    # 2. Intermediate Group/Role blast radius: how many downstream privileged elements it unlocks * holders
    group_scores: list[dict[str, Any]] = []
    for ae_id, ae in wg.access_elements.items():
        if ae.kind not in ("group", "role", "profile"):
            continue
        downstream = resolve_effective_access(
            wg, "access_element", ae_id, include_escalation=True, max_paths_per_target=1
        )
        priv_down = [e for e in downstream.values() if e["is_privileged"] or e["sensitivity"] in ("high", "critical")]
        holders = ae_holder_count.get(ae_id, 0)
        if priv_down and holders > 0:
            score = len(priv_down) * 4 + holders * 2 + (10 if ae.is_privileged else 0)
            sys_name = wg.systems[ae.system_id].name if ae.system_id in wg.systems else ""
            group_scores.append(
                {
                    "access_element_id": ae_id,
                    "name": ae.name,
                    "kind": ae.kind,
                    "system_name": sys_name,
                    "holder_count": holders,
                    "downstream_privileged_count": len(priv_down),
                    "downstream_targets": [e["name"] for e in priv_down[:6]],
                    "blast_score": score,
                }
            )

    identity_scores.sort(key=lambda x: x["blast_score"], reverse=True)
    group_scores.sort(key=lambda x: x["blast_score"], reverse=True)
    return {
        "top_identities": identity_scores[:top_n],
        "top_groups": group_scores[:top_n],
    }


def run_anomaly_suite(
    wg: WorkspaceGraph,
    *,
    workspace_settings: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> list[EvaluatedFinding]:
    """Run all explainable IAM outlier & anomaly detectors and return EvaluatedFindings."""
    cfg = workspace_settings or {}
    now_dt = now or datetime.now(UTC)
    min_peer_size = int(cfg.get("min_peer_group_size", 5))
    rarity_thresh = float(cfg.get("peer_rarity_threshold", 0.15))
    dormant_days = int(cfg.get("dormant_days", 90))
    max_depth = int(cfg.get("max_nesting_depth", 5))

    eff_all = materialize_all_identity_access(wg, include_escalation=False, active_accounts_only=True)
    eff_esc = materialize_all_identity_access(wg, include_escalation=True, active_accounts_only=True)

    findings: list[EvaluatedFinding] = []

    # 1. Peer-Group Outliers
    for ident_id, ident in wg.identities.items():
        if ident.status != "active":
            continue
        comp = get_peer_group_comparison(
            wg, ident_id, min_peer_group_size=min_peer_size, rarity_threshold=rarity_thresh
        )
        outliers = [e for e in comp.get("entitlements", []) if e["is_outlier"]]
        priv_outliers = [e for e in outliers if e["is_privileged"] or e["sensitivity"] in ("high", "critical")]
        if priv_outliers or (len(outliers) >= 2 and comp["divergence_score"] >= 0.45):
            focus = priv_outliers if priv_outliers else outliers
            names = ", ".join(f"{e['name']} ({int(e['peer_prevalence'] * 100)}% of peers)" for e in focus[:3])
            sev = "high" if priv_outliers else "medium"
            risk = min(95.0, 55.0 + len(priv_outliers) * 15.0 + comp["divergence_score"] * 20.0)
            findings.append(
                EvaluatedFinding(
                    finding_kind="anomaly",
                    rule_id=None,
                    anomaly_type="peer_group_outlier",
                    fingerprint=_fp("anomaly", "peer_group_outlier", ident_id),
                    severity=sev,
                    risk_score=round(risk, 1),
                    subject_type="identity",
                    subject_id=ident_id,
                    subject_label=ident.display_name,
                    title=f"Peer-Group Access Outlier: {ident.display_name} ({comp['cohort_label']})",
                    explanation=(
                        f"{ident.display_name} diverges from {comp['peer_count']} peers in '{comp['cohort_label']}' "
                        f"(Jaccard divergence {comp['divergence_score']:.2f}), holding {len(outliers)} rare entitlement(s): {names}."
                    ),
                    evidence={
                        "cohort_label": comp["cohort_label"],
                        "peer_count": comp["peer_count"],
                        "divergence_score": comp["divergence_score"],
                        "outlier_entitlements": focus[:6],
                    },
                )
            )

    # 2. Rare & Singleton Privileged Entitlements
    holders_by_ae: dict[str, list[str]] = {}
    for ident_id, eff in eff_all.items():
        for ae_id in eff:
            holders_by_ae.setdefault(ae_id, []).append(ident_id)

    for ae_id, holders in holders_by_ae.items():
        ae = wg.access_elements.get(ae_id)
        if ae is None:
            continue
        if len(holders) == 1 and (ae.is_privileged or ae.sensitivity in ("high", "critical")):
            holder_ident = wg.identities[holders[0]]
            sys_name = wg.systems[ae.system_id].name if ae.system_id in wg.systems else ""
            findings.append(
                EvaluatedFinding(
                    finding_kind="anomaly",
                    rule_id=None,
                    anomaly_type="singleton_privileged_entitlement",
                    fingerprint=_fp("anomaly", "singleton_privileged", ae_id),
                    severity="medium",
                    risk_score=58.0 if ae.sensitivity == "critical" else 48.0,
                    subject_type="access_element",
                    subject_id=ae_id,
                    subject_label=ae.name,
                    title=f"Singleton Privileged Access: {ae.name} (held solely by {holder_ident.display_name})",
                    explanation=(
                        f"High-sensitivity access element '{ae.name}' on {sys_name} is held by only 1 identity "
                        f"({holder_ident.display_name}, {holder_ident.department or 'Unknown Dept'}) — review for shadow custom grants or single-point-of-failure risk."
                    ),
                    evidence={
                        "system": sys_name,
                        "holder_id": holder_ident.id,
                        "holder_name": holder_ident.display_name,
                        "sensitivity": ae.sensitivity,
                    },
                )
            )

    # 3. Privilege Creep & Cross-Department Sprawl
    counts = [len(eff_all.get(iid, {})) for iid, i in wg.identities.items() if i.status == "active"]
    if len(counts) >= 5:
        mean_c = sum(counts) / len(counts)
        std_c = math.sqrt(sum((c - mean_c) ** 2 for c in counts) / len(counts)) or 1.0
        for ident_id, ident in wg.identities.items():
            if ident.status != "active":
                continue
            eff = eff_all.get(ident_id, {})
            cnt = len(eff)
            z = (cnt - mean_c) / std_c
            domains = {e["business_domain"] for e in eff.values() if e.get("business_domain")}
            foreign_domains = [d for d in domains if ident.department and d.lower() != ident.department.lower()]
            if z >= 2.0 or len(foreign_domains) >= 2:
                findings.append(
                    EvaluatedFinding(
                        finding_kind="anomaly",
                        rule_id=None,
                        anomaly_type="privilege_creep",
                        fingerprint=_fp("anomaly", "privilege_creep", ident_id),
                        severity="high" if z >= 2.5 else "medium",
                        risk_score=round(min(90.0, 50.0 + max(z, 0) * 10.0 + len(foreign_domains) * 8.0), 1),
                        subject_type="identity",
                        subject_id=ident_id,
                        subject_label=ident.display_name,
                        title=f"Privilege Creep / Sprawl: {ident.display_name} ({cnt} effective entitlements)",
                        explanation=(
                            f"{ident.display_name} ({ident.department or 'No Dept'}) holds {cnt} effective access elements "
                            f"(workspace avg {mean_c:.1f}, z={z:.2f}) spanning {len(foreign_domains)} cross-department domain(s): "
                            f"{', '.join(sorted(foreign_domains)) or 'multiple systems'}."
                        ),
                        evidence={
                            "effective_count": cnt,
                            "workspace_mean": round(mean_c, 2),
                            "z_score": round(z, 2),
                            "foreign_domains": sorted(foreign_domains),
                        },
                    )
                )

    # 4. Hygiene Anomalies (Orphan, Dormant, Terminated Active, Unowned Service)
    cutoff = now_dt - timedelta(days=dormant_days)
    for acc_id, acc in wg.accounts.items():
        if acc.status != "active":
            continue
        sys_name = wg.systems[acc.system_id].name if acc.system_id in wg.systems else ""
        if acc.is_orphan and acc.identity_id is None:
            findings.append(
                EvaluatedFinding(
                    finding_kind="anomaly",
                    rule_id=None,
                    anomaly_type="orphan_account",
                    fingerprint=_fp("anomaly", "orphan_account", acc_id),
                    severity="high" if acc.is_privileged else "medium",
                    risk_score=80.0 if acc.is_privileged else 55.0,
                    subject_type="account",
                    subject_id=acc_id,
                    subject_label=f"{sys_name}:{acc.username}",
                    title=f"Orphan Active Account: {sys_name}:{acc.username}",
                    explanation=f"Account '{acc.username}' on {sys_name} is active but unmatched to any HR identity.",
                    evidence={"system": sys_name, "is_privileged": acc.is_privileged},
                )
            )
        if acc.last_login_at:
            ll = acc.last_login_at if acc.last_login_at.tzinfo else acc.last_login_at.replace(tzinfo=UTC)
            if ll < cutoff:
                idle_days = (now_dt - ll).days
                findings.append(
                    EvaluatedFinding(
                        finding_kind="anomaly",
                        rule_id=None,
                        anomaly_type="dormant_account",
                        fingerprint=_fp("anomaly", "dormant_account", acc_id),
                        severity="high" if acc.is_privileged else "low",
                        risk_score=75.0 if acc.is_privileged else 35.0,
                        subject_type="account",
                        subject_id=acc_id,
                        subject_label=f"{sys_name}:{acc.username}",
                        title=f"Dormant {'Privileged ' if acc.is_privileged else ''}Account: {sys_name}:{acc.username} ({idle_days}d)",
                        explanation=f"No sign-in recorded for {idle_days} days (threshold: {dormant_days}d).",
                        evidence={"system": sys_name, "idle_days": idle_days, "is_privileged": acc.is_privileged},
                    )
                )

    # 5. Graph-Path & Structural Anomalies
    for cyc in detect_hierarchy_cycles(wg):
        ids = sorted(n["entity_id"] for n in cyc)
        names = " ↔ ".join(n["label"] for n in cyc)
        findings.append(
            EvaluatedFinding(
                finding_kind="anomaly",
                rule_id=None,
                anomaly_type="circular_group_nesting",
                fingerprint=_fp("anomaly", "circular_group", ",".join(ids)),
                severity="high",
                risk_score=72.0,
                subject_type="access_element",
                subject_id=ids[0],
                subject_label=names,
                title=f"Circular Group Topology: {names}",
                explanation=f"Detected circular inheritance among {len(cyc)} groups/roles ({names}), obscuring effective permissions.",
                evidence={"cycle_nodes": cyc},
            )
        )

    for ident_id, ident in wg.identities.items():
        # Deep nesting
        deep = [e for e in eff_all.get(ident_id, {}).values() if e["min_hops"] > max_depth]
        if deep:
            deepest = max(deep, key=lambda x: x["min_hops"])
            findings.append(
                EvaluatedFinding(
                    finding_kind="anomaly",
                    rule_id=None,
                    anomaly_type="deep_access_nesting",
                    fingerprint=_fp("anomaly", "deep_nesting", ident_id),
                    severity="medium",
                    risk_score=50.0,
                    subject_type="identity",
                    subject_id=ident_id,
                    subject_label=ident.display_name,
                    title=f"Deep Nested Access Path: {ident.display_name} ({deepest['min_hops']} hops)",
                    explanation=f"{ident.display_name} inherits '{deepest['name']}' via a {deepest['min_hops']}-hop chain (threshold: {max_depth}).",
                    evidence={"deepest_hops": deepest["min_hops"], "sample_paths": deepest["paths"][:1]},
                )
            )

        # Unexpected escalation path
        esc_targets = [
            e
            for e in eff_esc.get(ident_id, {}).values()
            if e["via_escalation"] and (e["is_privileged"] or e["sensitivity"] == "critical")
        ]
        if esc_targets:
            names = ", ".join(e["name"] for e in esc_targets[:3])
            findings.append(
                EvaluatedFinding(
                    finding_kind="anomaly",
                    rule_id=None,
                    anomaly_type="privilege_escalation_path",
                    fingerprint=_fp("anomaly", "escalation_path", ident_id),
                    severity="critical",
                    risk_score=92.0,
                    subject_type="identity",
                    subject_id=ident_id,
                    subject_label=ident.display_name,
                    title=f"Privilege Escalation Path: {ident.display_name} → {names}",
                    explanation=(
                        f"{ident.display_name} has an indirect impersonation/delegation path to privileged target(s): {names}."
                    ),
                    evidence={"targets": [{"name": e["name"], "paths": e["paths"][:1]} for e in esc_targets[:3]]},
                )
            )

    # High Blast-Radius Intermediate Groups
    br = compute_blast_radius(wg, top_n=5)
    for g in br["top_groups"]:
        if g["downstream_privileged_count"] >= 2 and g["holder_count"] >= 3:
            findings.append(
                EvaluatedFinding(
                    finding_kind="anomaly",
                    rule_id=None,
                    anomaly_type="high_blast_radius_group",
                    fingerprint=_fp("anomaly", "blast_radius", g["access_element_id"]),
                    severity="high",
                    risk_score=min(88.0, 55.0 + g["downstream_privileged_count"] * 5.0),
                    subject_type="access_element",
                    subject_id=g["access_element_id"],
                    subject_label=g["name"],
                    title=f"High Blast-Radius Group: {g['name']} ({g['holder_count']} users → {g['downstream_privileged_count']} privileged targets)",
                    explanation=(
                        f"'{g['name']}' ({g['system_name']}) transitively unlocks {g['downstream_privileged_count']} privileged/high-sensitivity "
                        f"resources for {g['holder_count']} identities: {', '.join(g['downstream_targets'][:4])}."
                    ),
                    evidence=g,
                )
            )

    return findings
