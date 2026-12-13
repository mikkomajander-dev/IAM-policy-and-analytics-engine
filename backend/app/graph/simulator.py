from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.db.models import PolicyRule, Workspace
from app.graph.effective_access import GraphOverlay, materialize_all_identity_access
from app.graph.engine import GraphEdge, graph_manager
from app.policy.evaluator import evaluate_policy_rules


def simulate_what_if(
    db: Session,
    workspace_id: str,
    actions: list[dict[str, Any]],
) -> dict[str, Any]:
    """Run an in-memory overlay What-If simulation without modifying the database.

    Supported action types:
      - {"action": "remove_edge", "edge_id": "..."}
      - {"action": "disable_account", "account_id": "..."}
      - {"action": "add_edge", "source_type": "...", "source_id": "...", "target_type": "...", "target_id": "...", "edge_type": "MEMBER_OF", "access_level": null}
    """
    ws = db.query(Workspace).filter(Workspace.id == workspace_id).first()
    wg = graph_manager.get(db, workspace_id)
    rules = db.query(PolicyRule).filter(PolicyRule.workspace_id == workspace_id, PolicyRule.status == "active").all()
    ws_cfg = ws.settings if ws else {}

    overlay = GraphOverlay()
    applied_summary: list[str] = []
    for idx, act in enumerate(actions):
        kind = act.get("action")
        if kind == "remove_edge" and act.get("edge_id"):
            eid = str(act["edge_id"])
            overlay.removed_edge_ids.add(eid)
            edge_obj = wg.edges_by_id.get(eid)
            if edge_obj:
                sn = wg.get_node(*edge_obj.source_key)
                tn = wg.get_node(*edge_obj.target_key)
                applied_summary.append(
                    f"Remove {edge_obj.edge_type}: {sn.label if sn else edge_obj.source_key[1]} → {tn.label if tn else edge_obj.target_key[1]}"
                )
            else:
                applied_summary.append(f"Remove edge {eid}")
        elif kind == "disable_account" and act.get("account_id"):
            aid = str(act["account_id"])
            overlay.disabled_account_ids.add(aid)
            acc_node = wg.get_node("account", aid)
            applied_summary.append(f"Disable account {acc_node.label if acc_node else aid}")
        elif kind == "add_edge":
            src_key = (str(act["source_type"]), str(act["source_id"]))
            tgt_key = (str(act["target_type"]), str(act["target_id"]))
            et = str(act.get("edge_type", "MEMBER_OF"))
            overlay.added_edges.append(
                GraphEdge(
                    edge_id=f"sim_add_{idx}",
                    edge_type=et,
                    source_key=src_key,
                    target_key=tgt_key,
                    access_level=act.get("access_level"),
                    is_active=True,
                )
            )
            sn = wg.get_node(*src_key)
            tn = wg.get_node(*tgt_key)
            applied_summary.append(
                f"Add {et}: {sn.label if sn else src_key[1]} → {tn.label if tn else tgt_key[1]}"
            )

    # 1. Effective Access Delta
    before_eff = materialize_all_identity_access(wg, include_escalation=False, active_accounts_only=True)
    after_eff = materialize_all_identity_access(
        wg, include_escalation=False, active_accounts_only=True, overlay=overlay
    )

    impacted_identities: list[dict[str, Any]] = []
    total_access_lost = 0
    total_access_gained = 0
    for ident_id, ident in wg.identities.items():
        b_set = set(before_eff.get(ident_id, {}).keys())
        a_set = set(after_eff.get(ident_id, {}).keys())
        lost_ids = sorted(b_set - a_set)
        gained_ids = sorted(a_set - b_set)
        if lost_ids or gained_ids:
            total_access_lost += len(lost_ids)
            total_access_gained += len(gained_ids)
            impacted_identities.append(
                {
                    "identity_id": ident_id,
                    "display_name": ident.display_name,
                    "department": ident.department,
                    "access_lost": [
                        {
                            "access_element_id": ae_id,
                            "name": wg.access_elements[ae_id].name,
                            "is_privileged": wg.access_elements[ae_id].is_privileged,
                        }
                        for ae_id in lost_ids
                        if ae_id in wg.access_elements
                    ],
                    "access_gained": [
                        {
                            "access_element_id": ae_id,
                            "name": wg.access_elements[ae_id].name,
                            "is_privileged": wg.access_elements[ae_id].is_privileged,
                        }
                        for ae_id in gained_ids
                        if ae_id in wg.access_elements
                    ],
                }
            )

    # 2. Policy Findings Delta
    before_findings = evaluate_policy_rules(wg, rules, workspace_settings=ws_cfg)
    after_findings = evaluate_policy_rules(wg, rules, workspace_settings=ws_cfg, overlay=overlay)

    before_by_fp = {f.fingerprint: f for f in before_findings}
    after_by_fp = {f.fingerprint: f for f in after_findings}

    resolved_findings = [
        {"title": f.title, "severity": f.severity, "subject_label": f.subject_label}
        for fp, f in before_by_fp.items()
        if fp not in after_by_fp
    ]
    introduced_findings = [
        {"title": f.title, "severity": f.severity, "subject_label": f.subject_label}
        for fp, f in after_by_fp.items()
        if fp not in before_by_fp
    ]

    return {
        "actions_applied": applied_summary,
        "summary": {
            "identities_impacted": len(impacted_identities),
            "effective_access_lost": total_access_lost,
            "effective_access_gained": total_access_gained,
            "policy_violations_before": len(before_findings),
            "policy_violations_after": len(after_findings),
            "violations_resolved": len(resolved_findings),
            "violations_introduced": len(introduced_findings),
        },
        "resolved_violations": resolved_findings,
        "introduced_violations": introduced_findings,
        "impacted_identities": impacted_identities[:50],
    }
