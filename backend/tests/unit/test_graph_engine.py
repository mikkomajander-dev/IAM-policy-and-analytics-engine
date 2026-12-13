from __future__ import annotations

import time

from sqlalchemy.orm import sessionmaker

from app.db.models import AccessEdge, AccessElement, Account, Identity, System, Workspace
from app.db.session import create_db_engine, init_db
from app.graph.effective_access import (
    GraphOverlay,
    detect_hierarchy_cycles,
    find_paths_between,
    get_neighborhood,
    resolve_effective_access,
)
from app.graph.engine import WorkspaceGraph


def _make_session():
    eng = create_db_engine("sqlite:///:memory:")
    init_db(eng)
    return sessionmaker(bind=eng, autoflush=False, autocommit=False)()


def test_nested_groups_cycles_and_escalation():
    db = _make_session()
    ws = Workspace(name="Test", slug="test-ws")
    db.add(ws)
    db.flush()

    sys_ad = System(workspace_id=ws.id, name="Active Directory", kind="ad")
    sys_mf = System(workspace_id=ws.id, name="Mainframe RACF", kind="mainframe_racf")
    db.add_all([sys_ad, sys_mf])
    db.flush()

    alice = Identity(
        workspace_id=ws.id,
        external_key="E001",
        employee_id="E001",
        display_name="Alice Smith",
        email="alice@corp.test",
        status="active",
        department="Finance",
    )
    db.add(alice)
    db.flush()

    acc_ad = Account(
        workspace_id=ws.id,
        system_id=sys_ad.id,
        native_id="asmith",
        username="asmith",
        status="active",
        identity_id=alice.id,
        correlation_method="exact",
        correlation_confidence=1.0,
    )
    acc_disabled = Account(
        workspace_id=ws.id,
        system_id=sys_ad.id,
        native_id="asmith_old",
        username="asmith_old",
        status="disabled",
        identity_id=alice.id,
    )
    db.add_all([acc_ad, acc_disabled])
    db.flush()

    g1 = AccessElement(workspace_id=ws.id, system_id=sys_ad.id, native_id="G1", name="FIN-CLERKS", kind="group")
    g2 = AccessElement(workspace_id=ws.id, system_id=sys_ad.id, native_id="G2", name="FIN-BRIDGE", kind="group")
    g_cyc_a = AccessElement(workspace_id=ws.id, system_id=sys_ad.id, native_id="GA", name="CYCLE-A", kind="group")
    g_cyc_b = AccessElement(workspace_id=ws.id, system_id=sys_ad.id, native_id="GB", name="CYCLE-B", kind="group")
    ds_pay = AccessElement(
        workspace_id=ws.id,
        system_id=sys_mf.id,
        native_id="PAYROLL.**",
        name="PAYROLL.MASTER.**",
        kind="dataset",
        is_privileged=True,
        sensitivity="critical",
    )
    g_admin = AccessElement(
        workspace_id=ws.id,
        system_id=sys_ad.id,
        native_id="DA",
        name="Domain Admins",
        kind="group",
        is_privileged=True,
        sensitivity="critical",
    )
    g_disabled_only = AccessElement(
        workspace_id=ws.id, system_id=sys_ad.id, native_id="OLD", name="OLD-APP", kind="group"
    )
    db.add_all([g1, g2, g_cyc_a, g_cyc_b, ds_pay, g_admin, g_disabled_only])
    db.flush()

    edge_g1_g2 = AccessEdge(
        workspace_id=ws.id,
        source_type="access_element",
        source_id=g1.id,
        target_type="access_element",
        target_id=g2.id,
        edge_type="MEMBER_OF",
    )
    db.add_all(
        [
            AccessEdge(
                workspace_id=ws.id,
                source_type="account",
                source_id=acc_ad.id,
                target_type="access_element",
                target_id=g1.id,
                edge_type="MEMBER_OF",
            ),
            edge_g1_g2,
            AccessEdge(
                workspace_id=ws.id,
                source_type="access_element",
                source_id=g2.id,
                target_type="access_element",
                target_id=ds_pay.id,
                edge_type="GRANTS",
                access_level="ALTER",
            ),
            # Circular nesting: G1 -> CYCLE-A <-> CYCLE-B
            AccessEdge(
                workspace_id=ws.id,
                source_type="access_element",
                source_id=g1.id,
                target_type="access_element",
                target_id=g_cyc_a.id,
                edge_type="MEMBER_OF",
            ),
            AccessEdge(
                workspace_id=ws.id,
                source_type="access_element",
                source_id=g_cyc_a.id,
                target_type="access_element",
                target_id=g_cyc_b.id,
                edge_type="MEMBER_OF",
            ),
            AccessEdge(
                workspace_id=ws.id,
                source_type="access_element",
                source_id=g_cyc_b.id,
                target_type="access_element",
                target_id=g_cyc_a.id,
                edge_type="MEMBER_OF",
            ),
            # Escalation path: G2 IMPERSONATES Domain Admins
            AccessEdge(
                workspace_id=ws.id,
                source_type="access_element",
                source_id=g2.id,
                target_type="access_element",
                target_id=g_admin.id,
                edge_type="IMPERSONATES",
            ),
            # Disabled account membership
            AccessEdge(
                workspace_id=ws.id,
                source_type="account",
                source_id=acc_disabled.id,
                target_type="access_element",
                target_id=g_disabled_only.id,
                edge_type="MEMBER_OF",
            ),
        ]
    )
    db.commit()

    wg = WorkspaceGraph.from_db(db, ws.id)

    # Normal effective access (active accounts, no escalation)
    eff = resolve_effective_access(wg, "identity", alice.id, include_escalation=False, active_accounts_only=True)
    assert ds_pay.id in eff
    assert eff[ds_pay.id]["effective_level"] == "ALTER"
    assert eff[ds_pay.id]["min_hops"] == 4
    assert g_admin.id not in eff
    assert g_disabled_only.id not in eff

    # With escalation included
    eff_esc = resolve_effective_access(wg, "identity", alice.id, include_escalation=True)
    assert g_admin.id in eff_esc
    assert eff_esc[g_admin.id]["via_escalation"] is True

    # Cycle detection
    cycles = detect_hierarchy_cycles(wg)
    assert len(cycles) == 1
    assert {c["label"] for c in cycles[0]} == {"CYCLE-A", "CYCLE-B"}

    # Overlay What-If removal of G1 -> G2 removes PAYROLL.MASTER.** without touching DB
    eff_overlay = resolve_effective_access(
        wg, "identity", alice.id, overlay=GraphOverlay(removed_edge_ids={edge_g1_g2.id})
    )
    assert ds_pay.id not in eff_overlay
    assert g1.id in eff_overlay

    # Path finder & neighborhood
    paths = find_paths_between(wg, "identity", alice.id, "access_element", ds_pay.id)
    assert len(paths) == 1
    assert paths[0]["hops"] == 4

    hood = get_neighborhood(wg, "identity", alice.id, direction="out", depth=4)
    assert len(hood["nodes"]) >= 5


def test_graph_scale_hydration_performance():
    db = _make_session()
    ws = Workspace(name="Scale", slug="scale-ws")
    db.add(ws)
    db.flush()
    sys_ad = System(workspace_id=ws.id, name="AD", kind="ad")
    db.add(sys_ad)
    db.flush()

    # 1,000 identities, 1,000 accounts, 50 groups, ~3,000 edges
    identities = [
        Identity(
            workspace_id=ws.id,
            external_key=f"E{i:04d}",
            employee_id=f"E{i:04d}",
            display_name=f"User {i}",
            department=f"Dept-{i % 10}",
        )
        for i in range(1000)
    ]
    db.add_all(identities)
    db.flush()

    groups = [
        AccessElement(workspace_id=ws.id, system_id=sys_ad.id, native_id=f"G{i}", name=f"Group-{i}", kind="group")
        for i in range(50)
    ]
    db.add_all(groups)
    db.flush()

    accounts = [
        Account(
            workspace_id=ws.id,
            system_id=sys_ad.id,
            native_id=f"u{i}",
            username=f"u{i}",
            identity_id=identities[i].id,
        )
        for i in range(1000)
    ]
    db.add_all(accounts)
    db.flush()

    edges = [
        AccessEdge(
            workspace_id=ws.id,
            source_type="account",
            source_id=accounts[i].id,
            target_type="access_element",
            target_id=groups[i % 50].id,
            edge_type="MEMBER_OF",
        )
        for i in range(1000)
    ]
    edges.extend(
        AccessEdge(
            workspace_id=ws.id,
            source_type="access_element",
            source_id=groups[i].id,
            target_type="access_element",
            target_id=groups[(i + 1) % 50].id,
            edge_type="MEMBER_OF",
        )
        for i in range(49)
    )
    db.add_all(edges)
    db.commit()

    t0 = time.perf_counter()
    wg = WorkspaceGraph.from_db(db, ws.id)
    elapsed = time.perf_counter() - t0
    assert len(wg.identities) == 1000
    assert elapsed < 3.0
