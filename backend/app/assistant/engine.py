from __future__ import annotations

import json
import re
from typing import Any

from sqlalchemy.orm import Session

from app.ai.gateway import llm_gateway
from app.analytics.statistics import compute_workspace_statistics
from app.analytics.suite import compute_blast_radius, get_peer_group_comparison
from app.db.models import Finding, PolicyRule, Workspace
from app.graph.effective_access import (
    detect_hierarchy_cycles,
    materialize_all_identity_access,
    resolve_effective_access,
)
from app.graph.engine import WorkspaceGraph, graph_manager
from app.graph.simulator import simulate_what_if
from app.policy.scorecard import build_compliance_scorecard


def _find_mentioned_identities(wg: WorkspaceGraph, q_low: str) -> list[str]:
    hits: list[tuple[int, str]] = []
    for iid, ident in wg.identities.items():
        name_l = ident.display_name.lower()
        emp_l = (ident.employee_id or "").lower()
        email_l = (ident.email or "").lower()
        parts = [p for p in name_l.split() if len(p) >= 3]
        if name_l in q_low:
            hits.append((100, iid))
        elif emp_l and re.search(rf"\b{re.escape(emp_l)}\b", q_low):
            hits.append((95, iid))
        elif email_l and email_l in q_low:
            hits.append((95, iid))
        elif parts and any(re.search(rf"\b{re.escape(p)}\b", q_low) for p in parts):
            # Prefer exact surname or distinctive first name
            score = 80 if len(parts) > 1 and re.search(rf"\b{re.escape(parts[-1])}\b", q_low) else 70
            hits.append((score, iid))
    hits.sort(key=lambda x: -x[0])
    return [iid for _sc, iid in hits[:5]]


def _find_mentioned_access_elements(wg: WorkspaceGraph, q_low: str) -> list[str]:
    hits: list[tuple[int, str]] = []
    for ae_id, ae in wg.access_elements.items():
        name_l = ae.name.lower()
        nid_l = ae.native_id.lower()
        if name_l in q_low or (len(nid_l) >= 3 and nid_l in q_low):
            hits.append((100 + len(name_l), ae_id))
            continue
        # Match distinctive tokens like "vendor", "payroll", "parmlib", "global admin", "domain admin"
        tokens = [t for t in re.split(r"[^a-z0-9]+", name_l) if len(t) >= 4]
        matched = sum(1 for t in tokens if t in q_low)
        if matched >= 2 or (len(tokens) == 1 and matched == 1 and len(tokens[0]) >= 5):
            hits.append((matched * 30, ae_id))
    hits.sort(key=lambda x: -x[0])
    return [ae_id for _sc, ae_id in hits[:5]]


def _find_mentioned_systems(wg: WorkspaceGraph, q_low: str) -> list[str]:
    aliases = {
        "ad": ("active directory", "ad "),
        "entra_id": ("entra", "azure ad", "m365"),
        "mainframe_racf": ("mainframe", "racf", "z/os"),
        "legacy_app": ("legacy", "payroll app"),
        "hr": ("workday", "hr "),
    }
    hits: list[str] = []
    for sid, sys in wg.systems.items():
        if sys.name.lower() in q_low:
            hits.append(sid)
            continue
        for hint in aliases.get(sys.kind, ()):
            if hint in q_low:
                hits.append(sid)
                break
    return list(dict.fromkeys(hits))


def _find_mentioned_departments(wg: WorkspaceGraph, q_low: str) -> list[str]:
    depts = sorted({i.department for i in wg.identities.values() if i.department})
    return [d for d in depts if d.lower() in q_low]


def _find_mentioned_edges(wg: WorkspaceGraph, q_low: str) -> list[str]:
    # Look for "remove/cut GRP-A -> GRP-B" or single group mention in simulation context
    matched_ae = _find_mentioned_access_elements(wg, q_low)
    edges: list[str] = []
    if len(matched_ae) >= 2:
        ae_set = set(matched_ae)
        for eid, e in wg.edges_by_id.items():
            if not eid.startswith("corr:") and e.source_key[1] in ae_set and e.target_key[1] in ae_set:
                edges.append(eid)
    if not edges and matched_ae:
        for eid, e in wg.edges_by_id.items():
            if not eid.startswith("corr:") and e.source_key[1] == matched_ae[0]:
                edges.append(eid)
    return edges[:3]


def _maybe_polish_with_llm(
    question: str,
    response: dict[str, Any],
) -> dict[str, Any]:
    """Optionally enhance narrative prose via configured LLM using ONLY aggregated non-PII metrics."""
    if not llm_gateway.is_enabled:
        return response
    sys_prompt = (
        "You are a senior IAM governance & security analytics advisor. Given a user question and "
        "verified deterministic metrics/charts computed from an IAM graph, write a clear, verbose "
        "executive narrative strictly grounded in the provided numbers (never invent numbers). "
        "Return JSON: {\"headline\": \"...\", \"narrative_sections\": [{\"heading\": \"...\", \"body\": \"...\", \"bullets\": [\"...\"]}]}"
    )
    safe_context = {
        "question": question,
        "intent": response["intent"],
        "kpis": response["kpis"],
        "charts": response["charts"],
        "baseline_narrative": response["narrative_sections"],
    }
    llm_out, provider = llm_gateway.complete_json(sys_prompt, json.dumps(safe_context, indent=2))
    if isinstance(llm_out, dict) and isinstance(llm_out.get("narrative_sections"), list):
        response["headline"] = llm_out.get("headline", response["headline"])
        response["narrative_sections"] = llm_out["narrative_sections"]
        response["provider_used"] = f"grounded_engine+{provider}"
    return response


def get_suggested_questions(db: Session, workspace_id: str) -> list[dict[str, str]]:
    """Return contextual starter questions tailored to the active workspace's live entities."""
    wg = graph_manager.get(db, workspace_id)
    top_ident = max(wg.identities.values(), key=lambda i: i.risk_score, default=None)
    sample_name = top_ident.display_name if top_ident else "Alice Virtanen"
    sample_ae = next(
        (ae.name for ae in wg.access_elements.values() if ae.is_privileged and ae.sensitivity == "critical"),
        "ERP Vendor Master Create",
    )
    return [
        {
            "label": "Executive Risk Briefing",
            "question": "Give me an executive security & compliance summary of this workspace with breakdowns by department and system.",
        },
        {
            "label": f"Deep-Dive: {sample_name}",
            "question": f"Explain why {sample_name} is high risk, show effective access, peer comparison, and SoD paths.",
        },
        {
            "label": f"Who Can Access {sample_ae}?",
            "question": f"Who has effective access to {sample_ae}, and how many hops does each user take?",
        },
        {
            "label": "Department Privilege Comparison",
            "question": "Compare privileged access, average entitlements, and peer-group outliers across all departments.",
        },
        {
            "label": "Leavers & Contractors Audit",
            "question": "Show all terminated employees with active access and any contractors holding privileged or mainframe access.",
        },
        {
            "label": "Orphans & System Correlation",
            "question": "Analyze account correlation health and orphan accounts across every target system.",
        },
        {
            "label": "What-If Remediation Test",
            "question": "What happens if we remove the nested group link GRP-FIN-AP-L1 to GRP-FIN-AP-L2?",
        },
        {
            "label": "Blast Radius & Escalation",
            "question": "Which groups have the highest blast radius and who has privilege escalation paths?",
        },
    ]


def answer_conversational_query(
    db: Session,
    workspace_id: str,
    question: str,
) -> dict[str, Any]:
    """Answer any natural-language IAM inquiry with grounded narrative, charts, paths, and drill-down tables."""
    ws = db.query(Workspace).filter_by(id=workspace_id).first()
    wg = graph_manager.get(db, workspace_id)
    q = question.strip()
    q_low = q.lower()

    matched_idents = _find_mentioned_identities(wg, q_low)
    matched_aes = _find_mentioned_access_elements(wg, q_low)
    matched_syss = _find_mentioned_systems(wg, q_low)
    matched_depts = _find_mentioned_departments(wg, q_low)
    matched_edges = _find_mentioned_edges(wg, q_low)

    # Intent routing priority (specific entity/action queries -> analytical slices -> executive summary)
    is_executive = any(k in q_low for k in ("executive", "briefing", "overall summary", "workspace summary"))
    is_whatif = any(k in q_low for k in ("what if", "what-if", "what happens if", "simulate", "if we remove", "if we cut", "if we disable"))
    is_who_access = any(k in q_low for k in ("who has", "who can access", "who holds", "holders of", "users with access to", "effective access to"))
    is_leaver_contractor = any(k in q_low for k in ("terminated", "leaver", "contractor", "external", "offboard"))
    is_orphan_corr = any(k in q_low for k in ("orphan", "correlation", "uncorrelated", "unmatched", "service account", "dormant"))
    is_policy_sod = (not is_executive) and any(k in q_low for k in ("policy", "compliance", "clause", "scorecard", "sod", "segregation", "separation of duties"))
    is_blast_esc = any(k in q_low for k in ("blast radius", "escalation", "impersonat", "circular", "cycle", "nesting", "hop"))
    is_dept_compare = (not is_executive) and any(k in q_low for k in ("department", "compare", "outlier", "peer", "privilege creep", "anomal"))

    # 1. What-If Simulation Query
    if is_whatif and (matched_edges or matched_idents):
        actions: list[dict[str, Any]] = []
        if matched_edges:
            actions.append({"action": "remove_edge", "edge_id": matched_edges[0]})
        elif matched_idents:
            acc = next((a for a in wg.accounts.values() if a.identity_id == matched_idents[0] and a.status == "active"), None)
            if acc:
                actions.append({"action": "disable_account", "account_id": acc.id})
        if actions:
            sim = simulate_what_if(db, workspace_id, actions)
            s = sim["summary"]
            action_desc = "; ".join(sim["actions_applied"])
            resp = {
                "question": q,
                "intent": "what_if_simulation",
                "provider_used": "deterministic_engine",
                "headline": f"What-If Impact Analysis: {action_desc}",
                "narrative_sections": [
                    {
                        "heading": "Simulated Remediation Outcome",
                        "body": (
                            f"Simulating '{action_desc}' in memory (with zero changes to production data) impacts "
                            f"{s['identities_impacted']} identity/identities, revoking {s['effective_access_lost']} effective access grant(s) "
                            f"and reducing active policy violations from {s['policy_violations_before']} to {s['policy_violations_after']} "
                            f"(-{s['violations_resolved']} resolved, +{s['violations_introduced']} introduced)."
                        ),
                        "bullets": [
                            f"Resolved: {v['title']}" for v in sim["resolved_violations"][:6]
                        ]
                        or ["No policy violations were fully resolved (check whether alternate paths still grant conflicting access)."],
                    }
                ],
                "kpis": [
                    {"label": "Identities Impacted", "value": str(s["identities_impacted"]), "sub": "Collateral scope", "tone": "neutral"},
                    {"label": "Access Grants Lost", "value": str(s["effective_access_lost"]), "sub": "Effective entitlements", "tone": "high"},
                    {"label": "Violations Resolved", "value": f"-{s['violations_resolved']}", "sub": f"{s['policy_violations_before']} → {s['policy_violations_after']}", "tone": "ok" if s["violations_resolved"] > 0 else "neutral"},
                    {"label": "New Violations", "value": str(s["violations_introduced"]), "sub": "Regression check", "tone": "ok" if s["violations_introduced"] == 0 else "critical"},
                ],
                "charts": [
                    {
                        "id": "sim-delta",
                        "title": "Policy Violations: Before vs After Simulation",
                        "subtitle": action_desc,
                        "chart_type": "bar",
                        "filter_dimension": None,
                        "data": [
                            {"label": "Before", "value": s["policy_violations_before"], "color": "#b91c1c"},
                            {"label": "After", "value": s["policy_violations_after"], "color": "#15803d"},
                            {"label": "Resolved", "value": s["violations_resolved"], "color": "#0f4c81"},
                        ],
                    }
                ],
                "paths": [],
                "table": {
                    "title": "Impacted Identities & Lost Effective Access",
                    "columns": [
                        {"key": "display_name", "label": "Identity"},
                        {"key": "department", "label": "Department"},
                        {"key": "lost_count", "label": "Lost Grants"},
                        {"key": "lost_names", "label": "Effective Access Removed"},
                    ],
                    "rows": [
                        {
                            "display_name": imp["display_name"],
                            "department": imp["department"] or "—",
                            "lost_count": len(imp["access_lost"]),
                            "lost_names": ", ".join(x["name"] for x in imp["access_lost"][:5]),
                            "_drill_identity_id": imp["identity_id"],
                        }
                        for imp in sim["impacted_identities"]
                    ],
                },
                "follow_ups": [
                    "Which policy clauses are still failing across the workspace?",
                    "Show the highest blast-radius groups we should remediate next.",
                ],
                "tools_executed": ["simulate_what_if", "evaluate_policy_rules"],
            }
            return _maybe_polish_with_llm(q, resp)

    # 2. Identity Deep-Dive (when a specific person is named and it's not a "who has access to X" question)
    if matched_idents and not is_who_access:
        iid = matched_idents[0]
        ident = wg.identities[iid]
        eff = resolve_effective_access(wg, "identity", iid, include_escalation=True, active_accounts_only=True)
        cfg = ws.settings if ws else {}
        peer = get_peer_group_comparison(
            wg,
            iid,
            min_peer_group_size=int(cfg.get("min_peer_group_size", 5)),
            rarity_threshold=float(cfg.get("peer_rarity_threshold", 0.15)),
        )
        accs = [a for a in wg.accounts.values() if a.identity_id == iid]
        ident_findings = (
            db.query(Finding)
            .filter(
                Finding.workspace_id == workspace_id,
                Finding.subject_id == iid,
                Finding.status.in_(["open", "in_review"]),
            )
            .order_by(Finding.risk_score.desc())
            .all()
        )
        by_sys: dict[str, int] = {}
        priv_entries = []
        max_hops = 0
        for e in eff.values():
            sn = e.get("system_name") or "Unknown"
            by_sys[sn] = by_sys.get(sn, 0) + 1
            max_hops = max(max_hops, int(e["min_hops"]))
            if e["is_privileged"] or e["sensitivity"] in ("high", "critical"):
                priv_entries.append(e)

        paths_out = []
        for f in ident_findings[:3]:
            for cs in (f.evidence or {}).get("conflicting_sets", []):
                if cs.get("paths"):
                    paths_out.append({"label": f"{cs['conflict_side']} → {cs['access_element']} ({cs['system']})", "path": cs["paths"][0]})
        if not paths_out:
            for pe in sorted(priv_entries, key=lambda x: -x["min_hops"])[:3]:
                if pe.get("paths"):
                    paths_out.append({"label": f"{pe['name']} ({pe['system_name']}, {pe['min_hops']} hops)", "path": pe["paths"][0]})

        resp = {
            "question": q,
            "intent": "identity_deep_dive",
            "provider_used": "deterministic_engine",
            "headline": f"Identity Risk & Effective Access Dossier: {ident.display_name}",
            "narrative_sections": [
                {
                    "heading": "Access & Risk Summary",
                    "body": (
                        f"{ident.display_name} ({ident.title or ident.employment_type}, {ident.department or 'No Dept'}, "
                        f"status: {ident.status}) currently holds {len(eff)} effective access element(s) across {len(accs)} correlated "
                        f"target account(s), including {len(priv_entries)} privileged or high-sensitivity target(s) with a maximum "
                        f"inheritance depth of {max_hops} hops. Composite risk score is {ident.risk_score}/100 with {len(ident_findings)} open finding(s)."
                    ),
                    "bullets": [
                        f"[{f.severity.upper()}] {f.title} — {f.explanation}" for f in ident_findings[:5]
                    ]
                    or ["No open policy violations or anomalies detected for this identity."],
                },
                {
                    "heading": "Peer-Group Comparison",
                    "body": (
                        f"Compared against {peer.get('peer_count', 0)} peers in cohort '{peer.get('cohort_label', 'N/A')}', "
                        f"{ident.display_name} has a Jaccard divergence of {peer.get('divergence_score', 0)} with "
                        f"{peer.get('outlier_count', 0)} rare outlier entitlement(s)."
                    ),
                    "bullets": [
                        f"Outlier: {o['name']} ({o['system_name']}) — held by {int(o['peer_prevalence'] * 100)}% of peers ({o['peer_holders']}/{o['peer_total']})"
                        for o in peer.get("entitlements", [])
                        if o["is_outlier"]
                    ][:5],
                },
            ],
            "kpis": [
                {"label": "Risk Score", "value": f"{ident.risk_score:.0f}/100", "sub": f"{len(ident_findings)} open findings", "tone": "critical" if ident.risk_score >= 70 else "ok"},
                {"label": "Effective Access", "value": str(len(eff)), "sub": f"{len(priv_entries)} privileged/critical", "tone": "high" if priv_entries else "neutral"},
                {"label": "Correlated Accounts", "value": str(len(accs)), "sub": f"Max depth {max_hops} hops", "tone": "neutral"},
                {"label": "Peer Divergence", "value": str(peer.get("divergence_score", 0)), "sub": f"{peer.get('outlier_count', 0)} peer outliers", "tone": "high" if peer.get("outlier_count", 0) > 0 else "ok"},
            ],
            "charts": [
                {
                    "id": f"ident-sys-{iid[:6]}",
                    "title": f"Effective Access by Target System ({ident.display_name})",
                    "subtitle": "All direct and inherited entitlements across correlated accounts",
                    "chart_type": "horizontal_bar",
                    "filter_dimension": None,
                    "data": [
                        {"label": sn, "value": cnt, "color": "#0f4c81"}
                        for sn, cnt in sorted(by_sys.items(), key=lambda kv: -kv[1])
                    ],
                },
                {
                    "id": f"ident-hops-{iid[:6]}",
                    "title": "Entitlement Hop-Depth Breakdown",
                    "subtitle": "How deeply nested each effective entitlement is",
                    "chart_type": "bar",
                    "filter_dimension": None,
                    "data": [
                        {"label": "1-2 hops", "value": sum(1 for e in eff.values() if e["min_hops"] <= 2), "color": "#15803d"},
                        {"label": "3-4 hops", "value": sum(1 for e in eff.values() if 3 <= e["min_hops"] <= 4), "color": "#0f4c81"},
                        {"label": "5 hops", "value": sum(1 for e in eff.values() if e["min_hops"] == 5), "color": "#c2410c"},
                        {"label": "6+ hops", "value": sum(1 for e in eff.values() if e["min_hops"] >= 6), "color": "#b91c1c"},
                    ],
                },
            ],
            "paths": paths_out,
            "table": {
                "title": f"Top Effective Entitlements for {ident.display_name}",
                "columns": [
                    {"key": "name", "label": "Access Element"},
                    {"key": "system_name", "label": "System"},
                    {"key": "kind", "label": "Kind"},
                    {"key": "sensitivity", "label": "Sensitivity"},
                    {"key": "min_hops", "label": "Min Hops"},
                    {"key": "level", "label": "Level"},
                ],
                "rows": [
                    {
                        "name": e["name"],
                        "system_name": e["system_name"] or "—",
                        "kind": e["kind"],
                        "sensitivity": e["sensitivity"],
                        "min_hops": e["min_hops"],
                        "level": e["effective_level"] or ("ESCALATION" if e["via_escalation"] else "—"),
                        "_drill_identity_id": iid,
                    }
                    for e in sorted(eff.values(), key=lambda x: (-int(x["is_privileged"]), -x["min_hops"]))[:15]
                ],
            },
            "follow_ups": [
                f"Compare {ident.department or 'all'} department privileged access against peers.",
                "What happens if we remove the nested group link GRP-FIN-AP-L1 to GRP-FIN-AP-L2?",
            ],
            "tools_executed": ["resolve_effective_access", "get_peer_group_comparison", "query_findings"],
        }
        return _maybe_polish_with_llm(q, resp)

    # 3. Who Has Effective Access to Target Element
    if is_who_access and matched_aes:
        ae_id = matched_aes[0]
        ae = wg.access_elements[ae_id]
        sys_name = wg.systems[ae.system_id].name if ae.system_id in wg.systems else ""
        eff_all = materialize_all_identity_access(wg, include_escalation=True, active_accounts_only=True)
        holders = []
        dept_counts: dict[str, int] = {}
        hop_counts: dict[str, int] = {}
        sample_paths = []

        for iid, eff_map in eff_all.items():
            if ae_id in eff_map:
                entry = eff_map[ae_id]
                ident = wg.identities[iid]
                dept = ident.department or "Unassigned"
                dept_counts[dept] = dept_counts.get(dept, 0) + 1
                h_lbl = f"{entry['min_hops']} hops"
                hop_counts[h_lbl] = hop_counts.get(h_lbl, 0) + 1
                holders.append(
                    {
                        "display_name": ident.display_name,
                        "department": dept,
                        "status": ident.status,
                        "employment_type": ident.employment_type,
                        "min_hops": entry["min_hops"],
                        "level": entry["effective_level"] or "—",
                        "via_escalation": "Yes" if entry["via_escalation"] else "No",
                        "_drill_identity_id": iid,
                    }
                )
                if len(sample_paths) < 3 and entry.get("paths"):
                    sample_paths.append({"label": f"{ident.display_name} ({entry['min_hops']} hops)", "path": entry["paths"][0]})

        holders.sort(key=lambda x: (-x["min_hops"], x["display_name"]))
        esc_cnt = sum(1 for h in holders if h["via_escalation"] == "Yes")
        indirect_cnt = sum(1 for h in holders if h["min_hops"] > 2)
        term_cnt = sum(1 for h in holders if h["status"] == "terminated")

        resp = {
            "question": q,
            "intent": "who_has_access",
            "provider_used": "deterministic_engine",
            "headline": f"Effective Access Analysis: {ae.name} ({sys_name})",
            "narrative_sections": [
                {
                    "heading": "Access Exposure Summary",
                    "body": (
                        f"{len(holders)} identity/identities hold effective access to '{ae.name}' ({ae.kind} on {sys_name}, "
                        f"sensitivity: {ae.sensitivity}). Of these, {indirect_cnt} inherit access indirectly via nested groups/roles "
                        f"(>2 hops), {esc_cnt} reach it through an escalation/impersonation path, and {term_cnt} are terminated employees."
                    ),
                    "bullets": [
                        f"{dept}: {cnt} holder(s)" for dept, cnt in sorted(dept_counts.items(), key=lambda kv: -kv[1])
                    ],
                }
            ],
            "kpis": [
                {"label": "Total Holders", "value": str(len(holders)), "sub": f"{ae.kind} · {ae.sensitivity}", "tone": "high" if ae.is_privileged else "neutral"},
                {"label": "Indirect / Nested", "value": str(indirect_cnt), "sub": "Inherited >2 hops", "tone": "high" if indirect_cnt else "ok"},
                {"label": "Via Escalation", "value": str(esc_cnt), "sub": "IMPERSONATES/DELEGATE", "tone": "critical" if esc_cnt else "ok"},
                {"label": "Terminated Holders", "value": str(term_cnt), "sub": "Active leaver exposure", "tone": "critical" if term_cnt else "ok"},
            ],
            "charts": [
                {
                    "id": f"holders-dept-{ae_id[:6]}",
                    "title": f"Holders of '{ae.name}' by Department",
                    "subtitle": "Click any department in the Statistical Dashboard to cross-filter",
                    "chart_type": "horizontal_bar",
                    "filter_dimension": "department",
                    "data": [
                        {"label": d, "value": c, "filter_value": d, "color": "#0f4c81"}
                        for d, c in sorted(dept_counts.items(), key=lambda kv: -kv[1])
                    ],
                },
                {
                    "id": f"holders-hops-{ae_id[:6]}",
                    "title": "Access Derivation Depth Distribution",
                    "subtitle": "Number of hops from Identity to target entitlement",
                    "chart_type": "bar",
                    "filter_dimension": None,
                    "data": [
                        {"label": h, "value": c, "color": "#c2410c" if int(h.split()[0]) >= 5 else "#0f4c81"}
                        for h, c in sorted(hop_counts.items(), key=lambda kv: int(kv[0].split()[0]))
                    ],
                },
            ],
            "paths": sample_paths,
            "table": {
                "title": f"All Effective Holders of {ae.name}",
                "columns": [
                    {"key": "display_name", "label": "Identity"},
                    {"key": "department", "label": "Department"},
                    {"key": "status", "label": "Status"},
                    {"key": "min_hops", "label": "Hops"},
                    {"key": "level", "label": "Access Level"},
                    {"key": "via_escalation", "label": "Escalation"},
                ],
                "rows": holders[:30],
            },
            "follow_ups": [
                f"Explain {holders[0]['display_name']}'s full effective access and risk profile." if holders else "Give me an executive summary.",
                "Which policy clauses are failing across the workspace?",
            ],
            "tools_executed": ["materialize_all_identity_access", "reverse_access_lookup"],
        }
        return _maybe_polish_with_llm(q, resp)

    # 4. Leavers & Contractors Audit
    if is_leaver_contractor:
        eff_all = materialize_all_identity_access(wg, include_escalation=True, active_accounts_only=True)
        flagged_rows = []
        by_reason = {"Terminated w/ Active Access": 0, "Contractor w/ Privileged Access": 0}
        by_sys: dict[str, int] = {}

        for iid, ident in wg.identities.items():
            eff = eff_all.get(iid, {})
            active_accs = [a for a in wg.accounts.values() if a.identity_id == iid and a.status == "active"]
            priv_eff = [e for e in eff.values() if e["is_privileged"] or e["sensitivity"] == "critical"]

            if ident.status == "terminated" and (active_accs or eff):
                by_reason["Terminated w/ Active Access"] += 1
                syss = sorted({wg.systems[a.system_id].name for a in active_accs if a.system_id in wg.systems})
                for s in syss:
                    by_sys[s] = by_sys.get(s, 0) + 1
                flagged_rows.append(
                    {
                        "display_name": ident.display_name,
                        "category": "Terminated Leaver",
                        "department": ident.department or "—",
                        "systems": ", ".join(syss),
                        "effective_count": len(eff),
                        "privileged_count": len(priv_eff),
                        "risk_score": ident.risk_score,
                        "_drill_identity_id": iid,
                    }
                )
            elif ident.employment_type in ("contractor", "vendor", "external") and priv_eff:
                by_reason["Contractor w/ Privileged Access"] += 1
                syss = sorted({e["system_name"] for e in priv_eff if e.get("system_name")})
                for s in syss:
                    by_sys[s] = by_sys.get(s, 0) + 1
                flagged_rows.append(
                    {
                        "display_name": ident.display_name,
                        "category": f"{ident.employment_type.title()} Privileged",
                        "department": ident.department or "—",
                        "systems": ", ".join(syss),
                        "effective_count": len(eff),
                        "privileged_count": len(priv_eff),
                        "risk_score": ident.risk_score,
                        "_drill_identity_id": iid,
                    }
                )

        resp = {
            "question": q,
            "intent": "leavers_and_contractors",
            "provider_used": "deterministic_engine",
            "headline": "Leaver Revocation & External Contractor Privilege Audit",
            "narrative_sections": [
                {
                    "heading": "Key Lifecycle & External Access Findings",
                    "body": (
                        f"Identified {by_reason['Terminated w/ Active Access']} terminated employee(s) who still retain active accounts "
                        f"or effective access, and {by_reason['Contractor w/ Privileged Access']} external contractor(s)/vendor(s) "
                        f"holding privileged or critical access (such as Mainframe RACF SPECIAL or critical datasets)."
                    ),
                    "bullets": [
                        f"{r['display_name']} ({r['category']}): {r['effective_count']} effective entitlements ({r['privileged_count']} privileged) across {r['systems']}"
                        for r in flagged_rows[:6]
                    ],
                }
            ],
            "kpis": [
                {"label": "Terminated w/ Access", "value": str(by_reason["Terminated w/ Active Access"]), "sub": "JML revocation gap", "tone": "critical" if by_reason["Terminated w/ Active Access"] else "ok"},
                {"label": "Privileged Contractors", "value": str(by_reason["Contractor w/ Privileged Access"]), "sub": "ABAC policy risk", "tone": "critical" if by_reason["Contractor w/ Privileged Access"] else "ok"},
                {"label": "Affected Systems", "value": str(len(by_sys)), "sub": ", ".join(sorted(by_sys.keys())[:3]) or "None", "tone": "high" if by_sys else "ok"},
            ],
            "charts": [
                {
                    "id": "leaver-contractor-sys",
                    "title": "Leaver & Privileged Contractor Exposure by System",
                    "subtitle": "Count of flagged identities with active access per system",
                    "chart_type": "horizontal_bar",
                    "filter_dimension": None,
                    "data": [
                        {"label": s, "value": c, "color": "#b91c1c"}
                        for s, c in sorted(by_sys.items(), key=lambda kv: -kv[1])
                    ],
                }
            ],
            "paths": [],
            "table": {
                "title": "Flagged Terminated Employees & Privileged Contractors",
                "columns": [
                    {"key": "display_name", "label": "Identity"},
                    {"key": "category", "label": "Risk Category"},
                    {"key": "department", "label": "Department"},
                    {"key": "systems", "label": "Active Systems"},
                    {"key": "privileged_count", "label": "Privileged"},
                    {"key": "risk_score", "label": "Risk"},
                ],
                "rows": flagged_rows,
            },
            "follow_ups": [
                f"Explain {flagged_rows[0]['display_name']}'s access and accounts." if flagged_rows else "Give me an executive summary.",
                "Analyze orphan accounts and correlation health across all systems.",
            ],
            "tools_executed": ["materialize_all_identity_access", "lifecycle_contractor_audit"],
        }
        return _maybe_polish_with_llm(q, resp)

    # 5. Orphans & System Correlation Health
    if is_orphan_corr:
        stats = compute_workspace_statistics(db, workspace_id, system_id=matched_syss[0] if matched_syss else None)
        sys_health = stats["system_correlation_health"]
        orphan_accs = [a for a in wg.accounts.values() if a.is_orphan and a.status == "active"]
        unowned_svc = [a for a in wg.accounts.values() if a.account_type in ("service", "shared", "break_glass") and not a.owner_identity_id]
        worst_sys = min(sys_health, key=lambda x: x["correlation_rate_pct"], default=None)

        resp = {
            "question": q,
            "intent": "correlation_and_orphans",
            "provider_used": "deterministic_engine",
            "headline": "Target System Account Correlation & Orphan Hygiene Analysis",
            "narrative_sections": [
                {
                    "heading": "Reconciliation Posture",
                    "body": (
                        f"Overall workspace account correlation stands at {stats['summary_kpis']['correlation_rate_pct']}% across "
                        f"{len(wg.accounts)} accounts in {len(sys_health)} target system(s). There are currently {len(orphan_accs)} active "
                        f"unmatched orphan account(s) and {len(unowned_svc)} unowned non-human (service/shared) account(s)."
                        + (
                            f" The lowest correlation rate is in {worst_sys['system_name']} ({worst_sys['correlation_rate_pct']}%, "
                            f"{worst_sys['orphan_accounts']} orphan(s))."
                            if worst_sys
                            else ""
                        )
                    ),
                    "bullets": [
                        f"{sh['system_name']}: {sh['linked_accounts']} linked, {sh['service_shared_accounts']} service/shared, {sh['orphan_accounts']} orphans ({sh['correlation_rate_pct']}% reconciled)"
                        for sh in sys_health
                    ],
                }
            ],
            "kpis": [
                {"label": "Correlation Rate", "value": f"{stats['summary_kpis']['correlation_rate_pct']}%", "sub": f"{len(wg.accounts)} total accounts", "tone": "ok" if stats["summary_kpis"]["correlation_rate_pct"] >= 95 else "high"},
                {"label": "Active Orphans", "value": str(len(orphan_accs)), "sub": "Unlinked human accounts", "tone": "critical" if orphan_accs else "ok"},
                {"label": "Unowned Service/Shared", "value": str(len(unowned_svc)), "sub": "Missing human owner", "tone": "high" if unowned_svc else "ok"},
            ],
            "charts": [
                {
                    "id": "corr-health-sys",
                    "title": "Account Reconciliation Rate by System (%)",
                    "subtitle": "Linked + classified non-human accounts as % of total accounts",
                    "chart_type": "horizontal_bar",
                    "filter_dimension": "system_id",
                    "data": [
                        {
                            "label": sh["system_name"],
                            "value": sh["correlation_rate_pct"],
                            "filter_value": sh["system_id"],
                            "color": "#15803d" if sh["correlation_rate_pct"] >= 95 else "#c2410c",
                            "hint": f"{sh['orphan_accounts']} orphan(s)",
                        }
                        for sh in sys_health
                    ],
                },
                {
                    "id": "orphans-by-sys",
                    "title": "Orphan & Privileged Accounts by System",
                    "subtitle": "Orphan count per target system",
                    "chart_type": "bar",
                    "filter_dimension": "system_id",
                    "data": [
                        {"label": sh["system_name"], "value": sh["orphan_accounts"], "filter_value": sh["system_id"], "color": "#b91c1c"}
                        for sh in sys_health
                    ],
                },
            ],
            "paths": [],
            "table": {
                "title": "Active Orphan & Unowned Service/Shared Accounts",
                "columns": [
                    {"key": "system", "label": "System"},
                    {"key": "username", "label": "Account"},
                    {"key": "account_type", "label": "Type"},
                    {"key": "issue", "label": "Issue"},
                    {"key": "privileged", "label": "Privileged"},
                ],
                "rows": [
                    {
                        "system": wg.systems[a.system_id].name if a.system_id in wg.systems else "",
                        "username": a.username,
                        "account_type": a.account_type,
                        "issue": "Orphan (Unmatched)" if a.is_orphan else "Unowned Non-Human",
                        "privileged": "Yes" if a.is_privileged else "No",
                    }
                    for a in (orphan_accs + unowned_svc)[:25]
                ],
            },
            "follow_ups": [
                "Show all terminated employees and privileged contractors.",
                "Give me an executive security & compliance briefing.",
            ],
            "tools_executed": ["compute_workspace_statistics", "account_hygiene_scan"],
        }
        return _maybe_polish_with_llm(q, resp)

    # 6. Policy Compliance & SoD Analysis
    if is_policy_sod:
        scorecard = build_compliance_scorecard(db, workspace_id)
        pol_findings = (
            db.query(Finding)
            .filter_by(workspace_id=workspace_id, finding_kind="policy_violation")
            .filter(Finding.status.in_(["open", "in_review"]))
            .order_by(Finding.risk_score.desc())
            .all()
        )
        rules_by_id = {r.id: r for r in db.query(PolicyRule).filter_by(workspace_id=workspace_id).all()}
        by_rule_type: dict[str, int] = {}
        sod_paths = []
        for f in pol_findings:
            rt = rules_by_id[f.rule_id].rule_type if f.rule_id in rules_by_id else "other"
            by_rule_type[rt] = by_rule_type.get(rt, 0) + 1
            for cs in (f.evidence or {}).get("conflicting_sets", []):
                if cs.get("paths") and len(sod_paths) < 4:
                    sod_paths.append({"label": f"{f.subject_label} — {cs['conflict_side']} ({cs['system']})", "path": cs["paths"][0]})

        failing_clauses = [
            f"{c['clause_ref']} {c['heading']} ({c['open_findings']} violation(s))"
            for d in scorecard["documents"]
            for c in d["clauses"]
            if c["compliance_status"] == "violated"
        ]
        pending_clauses = [
            f"{c['clause_ref']} {c['heading']} (manual attestation needed)"
            for d in scorecard["documents"]
            for c in d["clauses"]
            if c["compliance_status"] == "pending_attestation"
        ]

        resp = {
            "question": q,
            "intent": "policy_and_sod",
            "provider_used": "deterministic_engine",
            "headline": f"Policy Compliance & SoD Assessment ({scorecard['overall_compliance_pct']}% Compliant)",
            "narrative_sections": [
                {
                    "heading": "Policy Scorecard Overview",
                    "body": (
                        f"Across {scorecard['documents_count']} policy document(s) ({scorecard['total_assessed_clauses']} assessed clauses), "
                        f"{scorecard['total_compliant_clauses']} clause(s) are compliant ({scorecard['overall_compliance_pct']}%), "
                        f"{len(failing_clauses)} clause(s) have active violations ({len(pol_findings)} open policy findings), and "
                        f"{len(pending_clauses)} procedural clause(s) await manual attestation."
                    ),
                    "bullets": failing_clauses[:6] + pending_clauses[:2],
                }
            ],
            "kpis": [
                {"label": "Overall Compliance", "value": f"{scorecard['overall_compliance_pct']}%", "sub": f"{scorecard['total_compliant_clauses']}/{scorecard['total_assessed_clauses']} clauses", "tone": "ok" if scorecard["overall_compliance_pct"] >= 80 else "critical"},
                {"label": "Open Policy Findings", "value": str(len(pol_findings)), "sub": f"{by_rule_type.get('sod', 0)} SoD conflicts", "tone": "critical" if pol_findings else "ok"},
                {"label": "Violated Clauses", "value": str(len(failing_clauses)), "sub": f"{len(pending_clauses)} pending attestation", "tone": "high" if failing_clauses else "ok"},
            ],
            "charts": [
                {
                    "id": "policy-by-type",
                    "title": "Open Policy Violations by Rule Type",
                    "subtitle": "Deterministic Policy DSL violation distribution",
                    "chart_type": "horizontal_bar",
                    "filter_dimension": None,
                    "data": [
                        {"label": rt.replace("_", " "), "value": cnt, "color": "#b91c1c" if rt == "sod" else "#0f4c81"}
                        for rt, cnt in sorted(by_rule_type.items(), key=lambda kv: -kv[1])
                    ],
                }
            ],
            "paths": sod_paths,
            "table": {
                "title": "Active Policy Violations (Sorted by Risk)",
                "columns": [
                    {"key": "severity", "label": "Severity"},
                    {"key": "subject_label", "label": "Subject"},
                    {"key": "title", "label": "Violation"},
                    {"key": "risk_score", "label": "Risk"},
                ],
                "rows": [
                    {
                        "severity": f.severity.upper(),
                        "subject_label": f.subject_label,
                        "title": f.title,
                        "risk_score": f.risk_score,
                        "_drill_identity_id": f.subject_id if f.subject_type == "identity" else None,
                    }
                    for f in pol_findings[:20]
                ],
            },
            "follow_ups": [
                "What happens if we remove the nested group link GRP-FIN-AP-L1 to GRP-FIN-AP-L2?",
                "Compare privileged access and outliers across all departments.",
            ],
            "tools_executed": ["build_compliance_scorecard", "query_policy_findings"],
        }
        return _maybe_polish_with_llm(q, resp)

    # 7. Blast Radius, Escalation Paths & Graph Topology
    if is_blast_esc:
        blast = compute_blast_radius(wg, top_n=10)
        cycles = detect_hierarchy_cycles(wg)
        stats = compute_workspace_statistics(db, workspace_id)
        esc_findings = (
            db.query(Finding)
            .filter_by(workspace_id=workspace_id, anomaly_type="privilege_escalation_path")
            .filter(Finding.status.in_(["open", "in_review"]))
            .all()
        )
        esc_paths = []
        for f in esc_findings[:3]:
            for t in (f.evidence or {}).get("targets", []):
                if t.get("paths"):
                    esc_paths.append({"label": f"{f.subject_label} → {t['name']} (ESCALATION)", "path": t["paths"][0]})

        top_g = blast["top_groups"][0] if blast["top_groups"] else None
        resp = {
            "question": q,
            "intent": "blast_radius_and_topology",
            "provider_used": "deterministic_engine",
            "headline": "Graph Topology, Blast Radius & Privilege Escalation Analysis",
            "narrative_sections": [
                {
                    "heading": "Structural Risk Highlights",
                    "body": (
                        f"Graph analysis identified {len(esc_findings)} identity/identities with indirect privilege escalation paths "
                        f"(IMPERSONATES / CAN_DELEGATE), {len(cycles)} circular group nesting loop(s), and a maximum access chain depth "
                        f"of {stats['summary_kpis']['max_hop_depth']} hops."
                        + (
                            f" The highest blast-radius group is '{top_g['name']}' ({top_g['system_name']}), transitively unlocking "
                            f"{top_g['downstream_privileged_count']} privileged target(s) for {top_g['holder_count']} user(s)."
                            if top_g
                            else ""
                        )
                    ),
                    "bullets": [
                        f"Escalation: {f.title}" for f in esc_findings[:4]
                    ]
                    + [f"Circular Group Loop: {' ↔ '.join(n['label'] for n in c)}" for c in cycles[:3]],
                }
            ],
            "kpis": [
                {"label": "Escalation Paths", "value": str(len(esc_findings)), "sub": "Indirect admin takeover", "tone": "critical" if esc_findings else "ok"},
                {"label": "Circular Loops", "value": str(len(cycles)), "sub": "Tarjan SCC cycles", "tone": "high" if cycles else "ok"},
                {"label": "Max Nesting Depth", "value": f"{stats['summary_kpis']['max_hop_depth']} hops", "sub": "Deepest effective path", "tone": "high" if stats["summary_kpis"]["max_hop_depth"] > 5 else "ok"},
                {"label": "High-Impact Groups", "value": str(len(blast["top_groups"])), "sub": "Unlocking privileged targets", "tone": "neutral"},
            ],
            "charts": [
                {
                    "id": "blast-groups",
                    "title": "Top Blast-Radius Groups & Roles",
                    "subtitle": "Composite blast score based on holder count × downstream privileged targets",
                    "chart_type": "horizontal_bar",
                    "filter_dimension": None,
                    "data": [
                        {"label": g["name"], "value": g["blast_score"], "color": "#c2410c", "hint": f"{g['holder_count']} users → {g['downstream_privileged_count']} priv targets"}
                        for g in blast["top_groups"][:8]
                    ],
                },
                {
                    "id": "topo-hops",
                    "title": "Effective Access Hop-Depth Histogram",
                    "subtitle": "Distribution of direct vs deeply nested effective access grants",
                    "chart_type": "bar",
                    "filter_dimension": None,
                    "data": [
                        {"label": h["bucket"], "value": h["grants"], "color": "#b91c1c" if "6+" in h["bucket"] else "#0f4c81"}
                        for h in stats["hop_depth_distribution"]
                    ],
                },
            ],
            "paths": esc_paths,
            "table": {
                "title": "Highest Blast-Radius Identities",
                "columns": [
                    {"key": "display_name", "label": "Identity"},
                    {"key": "department", "label": "Department"},
                    {"key": "privileged_count", "label": "Privileged"},
                    {"key": "critical_count", "label": "Critical"},
                    {"key": "escalation_targets", "label": "Escalations"},
                    {"key": "blast_score", "label": "Blast Score"},
                ],
                "rows": [
                    {**b, "_drill_identity_id": b["identity_id"]}
                    for b in blast["top_identities"][:12]
                ],
            },
            "follow_ups": [
                f"Explain {esc_findings[0].subject_label}'s escalation path and effective access." if esc_findings else "Give me an executive briefing.",
                "What happens if we remove the nested group link GRP-FIN-AP-L1 to GRP-FIN-AP-L2?",
            ],
            "tools_executed": ["compute_blast_radius", "detect_hierarchy_cycles", "compute_workspace_statistics"],
        }
        return _maybe_polish_with_llm(q, resp)

    # 8. Department Comparison & Peer Outliers (or Executive Briefing default)
    target_dept = matched_depts[0] if matched_depts else None
    stats = compute_workspace_statistics(
        db,
        workspace_id,
        department=target_dept,
        system_id=matched_syss[0] if matched_syss else None,
    )
    k = stats["summary_kpis"]
    dept_mat = stats["department_privilege_matrix"]
    top_dept = dept_mat[0] if dept_mat else None

    intent_name = "department_comparison" if (is_dept_compare or target_dept) else "executive_briefing"
    headline = (
        f"Department Privilege & Outlier Drill-Down: {target_dept}"
        if target_dept
        else (
            "Cross-Department Privilege & Peer-Group Outlier Comparison"
            if is_dept_compare
            else f"Executive IAM Security & Compliance Briefing — {ws.name if ws else 'Workspace'}"
        )
    )

    resp = {
        "question": q,
        "intent": intent_name,
        "provider_used": "deterministic_engine",
        "headline": headline,
        "narrative_sections": [
            {
                "heading": "Executive Posture & Statistical Highlights",
                "body": (
                    f"In scope: {k['identities_in_scope']} identities holding an average of {k['avg_effective_access']} effective "
                    f"entitlements each (up to {k['max_hop_depth']} hops deep), with {k['privileged_holders']} identity/identities "
                    f"reaching privileged or critical targets. Policy compliance is {k['compliance_pct']}% with "
                    f"{k['open_findings_in_scope']} open finding(s) in scope and {k['orphan_accounts']} active orphan account(s)."
                    + (
                        f" Across departments, {top_dept['department']} leads with {top_dept['privileged_identities']} privileged "
                        f"identity/identities ({top_dept['privileged_pct']}% of dept) and {top_dept['open_findings']} open finding(s)."
                        if top_dept and not target_dept
                        else ""
                    )
                ),
                "bullets": [
                    f"{d['department']}: {d['identities']} users · {d['privileged_identities']} privileged ({d['privileged_pct']}%) · avg {d['avg_effective_access']} entitlements · {d['outliers']} outlier(s)"
                    for d in dept_mat[:6]
                ],
            }
        ],
        "kpis": [
            {"label": "Identities in Scope", "value": str(k["identities_in_scope"]), "sub": f"{k['privileged_holders']} privileged holders", "tone": "neutral"},
            {"label": "Policy Compliance", "value": f"{k['compliance_pct']}%", "sub": f"{k['open_findings_in_scope']} open findings", "tone": "ok" if k["compliance_pct"] >= 80 else "critical"},
            {"label": "Avg Entitlements / User", "value": str(k["avg_effective_access"]), "sub": f"Max depth {k['max_hop_depth']} hops", "tone": "high" if k["max_hop_depth"] > 5 else "neutral"},
            {"label": "Correlation Health", "value": f"{k['correlation_rate_pct']}%", "sub": f"{k['orphan_accounts']} active orphans", "tone": "ok" if k["orphan_accounts"] == 0 else "high"},
        ],
        "charts": [
            {
                "id": "dept-priv-chart",
                "title": "Privileged Identities & Open Findings by Department",
                "subtitle": "Click any department bar to drill into that department",
                "chart_type": "horizontal_bar",
                "filter_dimension": "department",
                "data": [
                    {
                        "label": d["department"],
                        "value": d["privileged_identities"],
                        "secondary": d["open_findings"],
                        "filter_value": d["department"],
                        "color": "#0f4c81",
                        "hint": f"{d['open_findings']} findings · {d['outliers']} outliers",
                    }
                    for d in dept_mat
                ],
            },
            {
                "id": "sev-breakdown-chart",
                "title": "Open Findings by Severity (Policy vs Anomaly)",
                "subtitle": "Click a severity bar to filter findings",
                "chart_type": "stacked_bar",
                "filter_dimension": "severity",
                "data": [
                    {
                        "label": row["severity"].upper(),
                        "value": row["policy_violation"],
                        "secondary": row["anomaly"],
                        "filter_value": row["severity"],
                        "color": "#b91c1c" if row["severity"] == "critical" else "#c2410c" if row["severity"] == "high" else "#a16207" if row["severity"] == "medium" else "#1d4ed8",
                    }
                    for row in stats["findings_by_severity"]
                ],
            },
        ],
        "paths": [],
        "table": {
            "title": f"Highest-Risk Identities ({target_dept or 'All Departments'})",
            "columns": [
                {"key": "display_name", "label": "Identity"},
                {"key": "department", "label": "Department"},
                {"key": "status", "label": "Status"},
                {"key": "effective_access_count", "label": "Entitlements"},
                {"key": "privileged_count", "label": "Privileged"},
                {"key": "open_findings", "label": "Findings"},
                {"key": "risk_score", "label": "Risk"},
            ],
            "rows": [
                {**row, "_drill_identity_id": row["id"]}
                for row in stats["drilldown_identities"][:15]
            ],
        },
        "follow_ups": [
            f"Explain why {stats['drilldown_identities'][0]['display_name']} is high risk." if stats["drilldown_identities"] else "Which policy clauses are failing?",
            "Show all terminated employees with active access and privileged contractors.",
            "Which groups have the highest blast radius and who has escalation paths?",
        ],
        "tools_executed": ["compute_workspace_statistics", "build_compliance_scorecard"],
    }
    return _maybe_polish_with_llm(q, resp)
