from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.db.models import AccessEdge, AccessElement, Identity
from app.db.session import create_db_engine, get_db, init_db
from app.graph.engine import graph_manager
from app.main import app


def _make_client():
    eng = create_db_engine("sqlite:///:memory:")
    init_db(eng)
    TestSession = sessionmaker(bind=eng, autoflush=False, autocommit=False)
    graph_manager.clear_all()

    def _override_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app), TestSession


def test_full_enterprise_demo_workbench_flow():
    client, SessionCls = _make_client()

    # 1. Health & Seed Enterprise Demo Pack
    assert client.get("/api/v1/health").status_code == 200
    seed_resp = client.post("/api/v1/demo/seed")
    assert seed_resp.status_code == 200, seed_resp.text
    seed = seed_resp.json()
    ws_id = seed["workspace_id"]
    assert seed["policy_compilation"]["rules_generated"] >= 9
    assert seed["policy_compilation"]["manual_attestation_clauses"] >= 2

    # 2. Executive Overview KPIs
    ov = client.get(f"/api/v1/workspaces/{ws_id}/overview").json()
    assert ov["kpis"]["identities"] >= 60
    assert ov["kpis"]["open_findings"] > 10
    assert ov["kpis"]["orphan_accounts"] >= 2

    # 3. Verify Policy Findings (SoD, Leaver, Contractor Mainframe, Circular, Global Admin Cap, Deep Nesting)
    pol_findings = client.get(f"/api/v1/workspaces/{ws_id}/findings?finding_kind=policy_violation").json()
    titles = [f["title"] for f in pol_findings]
    assert any("SoD Violation" in t and "Alice Virtanen" in t for t in titles), titles
    assert any("Leaver Violation" in t and "Carol Nieminen" in t for t in titles), titles
    assert any("Bob Lindqvist" in t for t in titles), titles
    assert any("Circular Group Nesting" in t for t in titles), titles
    assert any("Privilege Cap Exceeded" in t and "Global Administrator" in t for t in titles), titles
    assert any("Excessive Nesting Depth" in t and "Alice Virtanen" in t for t in titles), titles

    # 4. Verify Anomaly Suite (Peer-Group Outlier on David Salonen, Escalation on Eva Holm, Blast Radius)
    anoms = client.get(f"/api/v1/workspaces/{ws_id}/findings?finding_kind=anomaly").json()
    anom_types = {a["anomaly_type"] for a in anoms}
    assert "peer_group_outlier" in anom_types
    assert "privilege_escalation_path" in anom_types
    assert "circular_group_nesting" in anom_types
    assert any(a["subject_label"] == "David Salonen" and a["anomaly_type"] in ("peer_group_outlier", "privilege_creep") for a in anoms)
    assert any(a["subject_label"] == "Eva Holm" and a["anomaly_type"] == "privilege_escalation_path" for a in anoms)

    # 5. Effective Access & Peer-Group Comparison API
    with SessionCls() as db:
        alice = db.query(Identity).filter_by(workspace_id=ws_id, employee_id="E1001").first()
        david = db.query(Identity).filter_by(workspace_id=ws_id, employee_id="E1004").first()
        g_ap1 = db.query(AccessElement).filter_by(workspace_id=ws_id, native_id="GRP-FIN-AP-L1").first()
        g_ap2 = db.query(AccessElement).filter_by(workspace_id=ws_id, native_id="GRP-FIN-AP-L2").first()
        edge_ap = (
            db.query(AccessEdge)
            .filter_by(workspace_id=ws_id, source_id=g_ap1.id, target_id=g_ap2.id)
            .first()
        )
        alice_id, david_id, edge_ap_id = alice.id, david.id, edge_ap.id

    eff_alice = client.get(f"/api/v1/workspaces/{ws_id}/identities/{alice_id}/effective-access").json()
    eff_names = {e["name"] for e in eff_alice["effective_access"]}
    assert "ERP Vendor Master Create" in eff_names
    assert "Payment Release Approver" in eff_names

    peer_david = client.get(f"/api/v1/workspaces/{ws_id}/analytics/peer-groups/{david_id}").json()
    assert peer_david["outlier_count"] >= 1

    # 6. What-If Impact Simulator: Breaking GRP-FIN-AP-L1 -> GRP-FIN-AP-L2 resolves Alice's SoD & deep nesting!
    sim = client.post(
        f"/api/v1/workspaces/{ws_id}/simulate/what-if",
        json={"actions": [{"action": "remove_edge", "edge_id": edge_ap_id}]},
    ).json()
    assert sim["summary"]["violations_resolved"] >= 3
    assert sim["summary"]["violations_introduced"] == 0
    assert (
        sim["summary"]["policy_violations_before"] - sim["summary"]["violations_resolved"]
        == sim["summary"]["policy_violations_after"]
    )
    assert any("SoD Violation" in v["title"] and "Alice Virtanen" in v["title"] for v in sim["resolved_violations"])
    assert sim["summary"]["identities_impacted"] >= 2  # Alice AND David impacted!

    # 7. Waive a finding & Attest a manual clause -> verify Compliance Scorecard updates
    sod_finding = next(f for f in pol_findings if "SoD Violation" in f["title"] and "Alice Virtanen" in f["title"])
    waive_resp = client.post(
        f"/api/v1/workspaces/{ws_id}/findings/{sod_finding['id']}/waive",
        json={"reason": "Compensating dual-review control approved by CFO", "approved_by": "cfo@nordicfin.test", "expires_in_days": 60},
    )
    assert waive_resp.status_code == 200
    assert waive_resp.json()["status"] == "waived"

    scorecard = client.get(f"/api/v1/workspaces/{ws_id}/policy-assessment/scorecard").json()
    manual_clause = next(
        c for d in scorecard["documents"] for c in d["clauses"] if c["automation_status"] == "manual_attestation"
    )
    att_resp = client.post(
        f"/api/v1/workspaces/{ws_id}/policy-clauses/{manual_clause['clause_id']}/attest",
        json={"attestation_status": "compliant", "attestation_note": "Signed off by CISO Q4 2026"},
    )
    assert att_resp.status_code == 200

    # 8. Exports (CSV, JSON, HTML)
    assert client.get(f"/api/v1/workspaces/{ws_id}/reports/export?format=csv").status_code == 200
    assert client.get(f"/api/v1/workspaces/{ws_id}/reports/export?format=json").status_code == 200
    html_rep = client.get(f"/api/v1/workspaces/{ws_id}/reports/export?format=html")
    assert html_rep.status_code == 200
    assert "IAM Policy &amp; Analytics Executive Report" in html_rep.text or "IAM Policy & Analytics Executive Report" in html_rep.text
