from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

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
    return TestClient(app)


def test_statistical_dashboard_cross_filtering_and_conversational_assistant():
    client = _make_client()
    ws_id = client.post("/api/v1/demo/seed").json()["workspace_id"]

    # 1. Statistical Dashboard (unfiltered + cross-filtered by department & severity)
    stats_all = client.get(f"/api/v1/workspaces/{ws_id}/analytics/statistics").json()
    assert stats_all["summary_kpis"]["identities_in_scope"] >= 60
    assert len(stats_all["department_privilege_matrix"]) >= 5
    assert len(stats_all["system_correlation_health"]) >= 4
    assert len(stats_all["hop_depth_distribution"]) == 4
    # Verify graph cache reflects fresh identity risk scores (not stale 0.0)
    crit_bucket = next(b for b in stats_all["risk_score_distribution"] if "Critical" in b["bucket"])
    assert crit_bucket["identities"] >= 3
    assert stats_all["drilldown_identities"][0]["risk_score"] > 0

    stats_fin = client.get(f"/api/v1/workspaces/{ws_id}/analytics/statistics?department=Finance").json()
    assert stats_fin["applied_filters"]["department"] == "Finance"
    assert 0 < stats_fin["summary_kpis"]["identities_in_scope"] < stats_all["summary_kpis"]["identities_in_scope"]
    assert all(row["department"] == "Finance" for row in stats_fin["drilldown_identities"])
    assert all("RACF OPERATIONS" not in f["title"] for f in stats_fin["drilldown_findings"])

    stats_crit = client.get(f"/api/v1/workspaces/{ws_id}/analytics/statistics?severity=critical").json()
    assert stats_crit["applied_filters"]["severity"] == "critical"
    assert all(row["severity"] == "critical" for row in stats_crit["drilldown_findings"])

    # 2. Contextual Suggested Questions
    sugs = client.get(f"/api/v1/workspaces/{ws_id}/assistant/suggestions").json()
    assert len(sugs) >= 6

    # 3. Identity Deep-Dive Inquiry (Alice Virtanen)
    r_alice = client.post(
        f"/api/v1/workspaces/{ws_id}/assistant/query",
        json={"question": "Explain why Alice Virtanen is high risk and show her effective access."},
    ).json()
    assert r_alice["intent"] == "identity_deep_dive"
    assert "Alice Virtanen" in r_alice["headline"]
    assert r_alice["kpis"][0]["value"] != "0/100"
    assert len(r_alice["charts"]) >= 2
    assert len(r_alice["paths"]) >= 1
    assert len(r_alice["table"]["rows"]) >= 5

    # 4. Reverse Effective Access Lookup ("Who has access to ERP Vendor Master Create?")
    r_who = client.post(
        f"/api/v1/workspaces/{ws_id}/assistant/query",
        json={"question": "Who has effective access to ERP Vendor Master Create and how many hops?"},
    ).json()
    assert r_who["intent"] == "who_has_access"
    assert len(r_who["table"]["rows"]) >= 3
    assert any(row["display_name"] == "Alice Virtanen" for row in r_who["table"]["rows"])

    # 5. Leavers & Contractors Audit
    r_lc = client.post(
        f"/api/v1/workspaces/{ws_id}/assistant/query",
        json={"question": "Show all terminated employees and contractors with privileged mainframe access."},
    ).json()
    assert r_lc["intent"] == "leavers_and_contractors"
    names = {row["display_name"] for row in r_lc["table"]["rows"]}
    assert "Carol Nieminen" in names
    assert "Bob Lindqvist" in names

    # 6. Orphans & System Correlation Health
    r_orph = client.post(
        f"/api/v1/workspaces/{ws_id}/assistant/query",
        json={"question": "Analyze orphan accounts and correlation health across every system."},
    ).json()
    assert r_orph["intent"] == "correlation_and_orphans"
    assert len(r_orph["charts"]) >= 2

    # 7. Policy Compliance & SoD
    r_pol = client.post(
        f"/api/v1/workspaces/{ws_id}/assistant/query",
        json={"question": "Which policy clauses are failing and show SoD violations?"},
    ).json()
    assert r_pol["intent"] == "policy_and_sod"
    assert len(r_pol["paths"]) >= 1

    # 8. What-If Simulation via Natural Language
    r_sim = client.post(
        f"/api/v1/workspaces/{ws_id}/assistant/query",
        json={"question": "What happens if we remove GRP-FIN-AP-L1 to GRP-FIN-AP-L2?"},
    ).json()
    assert r_sim["intent"] == "what_if_simulation"
    assert any("Resolved" in k["label"] for k in r_sim["kpis"])
    assert len(r_sim["table"]["rows"]) >= 2

    # 9. Blast Radius & Escalation
    r_blast = client.post(
        f"/api/v1/workspaces/{ws_id}/assistant/query",
        json={"question": "Which groups have the highest blast radius and who has privilege escalation paths?"},
    ).json()
    assert r_blast["intent"] == "blast_radius_and_topology"
    assert len(r_blast["paths"]) >= 1

    # 10. Executive Briefing (even when phrasing mentions compliance)
    r_exec = client.post(
        f"/api/v1/workspaces/{ws_id}/assistant/query",
        json={"question": "Give me an executive security & compliance summary of this workspace."},
    ).json()
    assert r_exec["intent"] == "executive_briefing"
    assert len(r_exec["charts"]) >= 2
