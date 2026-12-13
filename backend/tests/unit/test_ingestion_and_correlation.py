from __future__ import annotations

from sqlalchemy.orm import sessionmaker

from app.db.models import AccessElement, Account, Identity, System, Workspace
from app.db.session import create_db_engine, init_db
from app.ingestion.correlation import run_correlation, upsert_correlation_override
from app.ingestion.mapper import BUILTIN_TEMPLATES, execute_ingestion, propose_mapping


def _make_session():
    eng = create_db_engine("sqlite:///:memory:")
    init_db(eng)
    return sessionmaker(bind=eng, autoflush=False, autocommit=False)()


SAMPLE_HR_CSV = b"""employee_id,display_name,email,status,employment_type,department,title,location,manager_id
E1001,Alice Smith,alice.smith@acme.test,active,employee,Finance,Senior Accountant,Helsinki,
E1002,Bob Korhonen,bob.korhonen@acme.test,active,contractor,Engineering,Consultant,Helsinki,E1001
E1003,Carol Niemi,carol.niemi@acme.test,terminated,employee,Finance,AP Clerk,Stockholm,E1001
"""

SAMPLE_LEGACY_PAYROLL_CSV = b"""acct_id,login_user,full_name,role_codes,state
P1001,P1001,Alice Smith,PY01;PY04,active
P9999,legacy_ghost,Mystery Operator,PY04,active
svc_payroll,svc_payroll,Payroll Batch Runner,PY02,active
"""

SAMPLE_LEGACY_DOC = """
# Legacy Payroll Access Management Guide

Account IDs are prefixed with 'P' followed by the HR employee ID (e.g., `P1001`).

| Code | Role Name | Description | Sensitivity |
|---|---|---|---|
| PY01 | Payroll Viewer | Read-only payroll ledger | Low |
| PY02 | Batch Processor | Automated payroll run | Medium |
| PY04 | Payment Release | Approves outgoing wire transfers (Privileged) | Critical |
"""

SAMPLE_RACF_TXT = b"""
INFORMATION FOR GROUP FINPROD
  SUPERIOR GROUP=FINANCE
  OWNER=SYS1

USER=ASMITH NAME=ALICE SMITH OWNER=SYS1
  ATTRIBUTES=NONE LAST-ACCESS=2026-11-10
  GROUP=FINPROD

USER=BKORHON NAME=BOB KORHONEN OWNER=SYS1
  ATTRIBUTES=SPECIAL LAST-ACCESS=2026-01-05
  GROUP=FINPROD

INFORMATION FOR DATASET PAYROLL.RELEASE.** (G)
  UACC=NONE
  ID       ACCESS
  -------- ------
  FINPROD  ALTER
"""


def test_mapping_studio_racf_and_manual_override_persistence():
    db = _make_session()
    ws = Workspace(name="Reconcile", slug="reconcile-ws")
    db.add(ws)
    db.flush()

    sys_hr = System(workspace_id=ws.id, name="Workday HR", kind="hr", is_authoritative_hr=True)
    sys_pay = System(workspace_id=ws.id, name="Legacy Payroll", kind="legacy_app")
    sys_mf = System(workspace_id=ws.id, name="Mainframe RACF", kind="mainframe_racf")
    db.add_all([sys_hr, sys_pay, sys_mf])
    db.commit()

    # 1. Ingest HR
    execute_ingestion(
        db,
        workspace_id=ws.id,
        system_id=sys_hr.id,
        mapping_spec=BUILTIN_TEMPLATES["hr"],
        filename="hr.csv",
        content=SAMPLE_HR_CSV,
    )
    assert db.query(Identity).filter_by(workspace_id=ws.id).count() == 3

    # 2. Propose mapping for unknown Legacy Payroll CSV + Markdown docs
    proposal = propose_mapping(
        "payroll_users.csv",
        SAMPLE_LEGACY_PAYROLL_CSV,
        doc_text=SAMPLE_LEGACY_DOC,
        system_kind="legacy_app",
    )
    assert "PY04" in proposal["proposed_mapping"]["role_enrichments"]
    assert proposal["proposed_mapping"]["role_enrichments"]["PY04"]["is_privileged"] is True
    assert proposal["suggested_correlation_rule"]["transform_expr"] == "strip_prefix:P"
    # Verify PII redaction on sample
    assert all("alice.smith@acme.test" not in str(r) for r in proposal["redacted_sample"])

    # Execute legacy payroll ingestion using proposed mapping
    execute_ingestion(
        db,
        workspace_id=ws.id,
        system_id=sys_pay.id,
        mapping_spec=proposal["proposed_mapping"],
        filename="payroll_users.csv",
        content=SAMPLE_LEGACY_PAYROLL_CSV,
    )
    py04 = db.query(AccessElement).filter_by(workspace_id=ws.id, native_id="PY04").first()
    assert py04 is not None
    assert py04.name == "Payment Release"
    assert py04.is_privileged is True

    # 3. Ingest RACF native text
    execute_ingestion(
        db,
        workspace_id=ws.id,
        system_id=sys_mf.id,
        mapping_spec=BUILTIN_TEMPLATES["mainframe_racf"],
        filename="racf_extract.txt",
        content=SAMPLE_RACF_TXT,
    )
    assert db.query(Account).filter_by(workspace_id=ws.id, system_id=sys_mf.id).count() == 2

    # 4. Run multi-stage correlation
    stats = run_correlation(db, ws.id)
    assert stats["service_or_shared_classified"] == 1  # svc_payroll
    # RACF ASMITH & BKORHON should match Alice Smith & Bob Korhonen via 7-char first_initial_last pattern!
    racf_alice = db.query(Account).filter_by(workspace_id=ws.id, native_id="ASMITH").first()
    racf_bob = db.query(Account).filter_by(workspace_id=ws.id, native_id="BKORHON").first()
    alice = db.query(Identity).filter_by(workspace_id=ws.id, employee_id="E1001").first()
    bob = db.query(Identity).filter_by(workspace_id=ws.id, employee_id="E1002").first()
    assert racf_alice.identity_id == alice.id
    assert racf_bob.identity_id == bob.id

    # Mystery ghost account should be flagged orphan
    ghost = db.query(Account).filter_by(workspace_id=ws.id, native_id="P9999").first()
    assert ghost.is_orphan is True

    # 5. Apply manual override pinning P9999 to Carol and verify it survives re-correlation & re-ingestion!
    carol = db.query(Identity).filter_by(workspace_id=ws.id, employee_id="E1003").first()
    upsert_correlation_override(
        db,
        workspace_id=ws.id,
        account_id=ghost.id,
        override_type="pin_link",
        identity_id=carol.id,
        reason="Confirmed via ticket IAM-42",
    )
    stats2 = run_correlation(db, ws.id)
    assert stats2["manual_overrides_applied"] == 1
    db.refresh(ghost)
    assert ghost.identity_id == carol.id
    assert ghost.correlation_method == "manual_override"
    assert ghost.is_orphan is False
