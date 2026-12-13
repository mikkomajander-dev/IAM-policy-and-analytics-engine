from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.analytics.suite import run_anomaly_suite
from app.db.models import (
    AccessEdge,
    AccessElement,
    Account,
    CorrelationRule,
    IngestionProfile,
    PolicyRule,
    System,
    Workspace,
)
from app.db.session import record_audit
from app.graph.engine import graph_manager
from app.ingestion.correlation import ensure_default_correlation_rules, run_correlation
from app.ingestion.mapper import BUILTIN_TEMPLATES, execute_ingestion, propose_mapping
from app.policy.compiler import compile_policy_document, ingest_policy_document
from app.policy.evaluator import evaluate_policy_rules, persist_findings

LEGACY_PAYROLL_DOC = """# Legacy Payroll Application — Access Management Reference

Legacy Payroll has no automated SCIM/LDAP provisioning. Access reports are exported weekly as CSV.
Account IDs are prefixed with 'P' followed by the HR employee ID (for example, `P1001` corresponds to HR employee `E1001`).

## Role Catalog

| Code | Role Name | Description | Sensitivity |
|---|---|---|---|
| PY01 | Payroll Viewer | Read-only access to payroll reports | Low |
| PY02 | Payroll Batch Operator | Runs scheduled payroll calculation jobs | Medium |
| PY03 | Payroll Adjustments | Enters bonus and overtime adjustments | High |
| PY04 | Payment Release Approver | Releases outgoing payroll & vendor bank wires (Privileged) | Critical |
| PY05 | Payroll Admin | Full legacy payroll configuration & user administration (Privileged) | Critical |
"""

CORPORATE_POLICY_MD = """# Corporate Identity & Access Control Policy (IAM-POL-2026)

## §1.1 Segregation of Duties — Vendor Creation vs Payment Release
No identity may hold both Vendor Creation / Maintenance access and Payment Release or Payroll Approval effective access across any combination of ERP, Active Directory, Mainframe, or Legacy Payroll systems.

## §1.2 Leaver Access Revocation
All terminated employee accounts and effective accesses must be revoked within 24 hours of the HR termination date.

## §1.3 Prohibition of Orphan Accounts
Every active account across all target systems must be correlated to an authoritative HR identity or explicitly registered and classified as a non-human account.

## §1.4 Dormant Privileged Account Hygiene
Privileged accounts that have not logged in for more than 90 days must be disabled or de-privileged.

## §1.5 Non-Human Account Ownership
Every service account, shared account, or break-glass account must have a designated accountable human owner.

## §1.6 Contractor Mainframe Restriction
Contractors and external vendors must not hold privileged mainframe (RACF) access or datasets.

## §1.7 Directory Nesting Depth Limit
Effective access inheritance through nested groups must not exceed 5 hops.

## §1.8 Prohibition of Circular Group Nesting
Circular group nesting topologies in Active Directory or directory systems are strictly prohibited.

## §1.9 Global Administrator Cardinality Cap
No more than 5 identities may hold effective Global Administrator access in Microsoft Entra ID.

## §1.10 Annual CISO Policy Review
This access control policy must be reviewed and signed off by the CISO and Internal Audit committee annually.

## §1.11 Security Awareness Training Prerequisite
All personnel must complete annual security awareness training prior to receiving production system access.
"""


def seed_enterprise_demo_workspace(
    db: Session,
    *,
    workspace_id: str | None = None,
    actor: str = "local-analyst",
) -> dict[str, Any]:
    """Seed a rich, realistic multi-system enterprise IAM workspace for immediate analytics & testing."""
    if workspace_id:
        ws = db.query(Workspace).filter(Workspace.id == workspace_id).first()
        if ws is None:
            raise ValueError("Workspace not found")
    else:
        ws = db.query(Workspace).filter(Workspace.slug == "nordic-finserv-demo").first()
        if ws is None:
            ws = Workspace(
                name="Nordic FinServ — IAM Assessment Demo",
                slug="nordic-finserv-demo",
                description=(
                    "Realistic multi-system enterprise dataset spanning Workday HR, Active Directory (deep & circular nesting), "
                    "Entra ID (Global Admins & PIM), IBM Mainframe RACF, Legacy Payroll CSV + documentation, and Corporate IAM Policy."
                ),
            )
            db.add(ws)
            db.flush()

    # Clear existing workspace data if re-seeding
    existing_systems = db.query(System).filter(System.workspace_id == ws.id).count()
    if existing_systems > 0:
        graph_manager.invalidate(ws.id)
        return {
            "workspace_id": ws.id,
            "workspace_name": ws.name,
            "already_seeded": True,
        }

    now = datetime.now(UTC)
    recent = (now - timedelta(days=3)).strftime("%Y-%m-%d")
    stale_140d = (now - timedelta(days=140)).strftime("%Y-%m-%d")
    term_10d = (now - timedelta(days=10)).strftime("%Y-%m-%d")

    # 1. Create Systems
    sys_hr = System(workspace_id=ws.id, name="Workday HR", kind="hr", criticality="critical", is_authoritative_hr=True)
    sys_ad = System(workspace_id=ws.id, name="Active Directory", kind="ad", criticality="critical")
    sys_entra = System(workspace_id=ws.id, name="Microsoft Entra ID", kind="entra_id", criticality="critical")
    sys_racf = System(workspace_id=ws.id, name="Mainframe RACF", kind="mainframe_racf", criticality="critical")
    sys_pay = System(workspace_id=ws.id, name="Legacy Payroll App", kind="legacy_app", criticality="high")
    db.add_all([sys_hr, sys_ad, sys_entra, sys_racf, sys_pay])
    db.flush()

    # 2. Build realistic HR roster (~60 identities across 5 departments + contractors + leavers)
    departments = [
        ("Finance", "Senior Accountant", "Helsinki", 12),
        ("Engineering", "Software Engineer", "Helsinki", 16),
        ("IT Infrastructure", "Systems Engineer", "Stockholm", 10),
        ("Procurement", "Procurement Specialist", "Helsinki", 10),
        ("HR", "HR Partner", "Stockholm", 6),
    ]
    first_names = [
        "Aino", "Mikko", "Sanna", "Jari", "Laura", "Pekka", "Katri", "Timo", "Emilia", "Antti",
        "Hanna", "Olli", "Sofia", "Ville", "Noora", "Matti", "Riikka", "Juha", "Tiina", "Sami",
        "Erik", "Astrid", "Johan", "Freja", "Lars", "Maja", "Henrik", "Klara", "Nils", "Linnea",
    ]
    last_names = [
        "Korhonen", "Virtanen", "Makinen", "Nieminen", "Hamalainen", "Laine", "Heikkinen",
        "Koskinen", "Jarvinen", "Lehtonen", "Lindqvist", "Bergstrom", "Holm", "Nystrom",
        "Salonen", "Rantanen", "Tuominen", "Kallio", "Aaltonen", "Salo",
    ]

    hr_lines = ["employee_id,display_name,email,status,employment_type,department,title,location,manager_id,termination_date"]
    roster: list[dict[str, str]] = []

    # Named focal personas for crystal-clear demo narratives
    named_personas = [
        # Alice: Cross-system SoD violator (AD nested -> Vendor Create AND Legacy Payroll PY04 Payment Release) + deep nesting!
        ("E1001", "Alice Virtanen", "alice.virtanen@nordicfin.test", "active", "employee", "Finance", "Senior Accountant", "Helsinki", "E1000", ""),
        # Finance Manager
        ("E1000", "Helena Koskinen", "helena.koskinen@nordicfin.test", "active", "employee", "Finance", "Finance Director", "Helsinki", "", ""),
        # Bob: Contractor who mistakenly holds RACF SPECIAL privileged mainframe access!
        ("E1002", "Bob Lindqvist", "bob.lindqvist@nordicfin.test", "active", "contractor", "IT Infrastructure", "External Consultant", "Stockholm", "E1005", ""),
        # Carol: Terminated leaver (10 days ago) who still has active AD & Entra accounts!
        ("E1003", "Carol Nieminen", "carol.nieminen@nordicfin.test", "terminated", "employee", "Finance", "Senior Accountant", "Helsinki", "E1000", term_10d),
        # David: Mover from Finance -> Engineering who kept Finance & Procurement access (Privilege Creep & Peer Outlier!)
        ("E1004", "David Salonen", "david.salonen@nordicfin.test", "active", "employee", "Engineering", "Software Engineer", "Helsinki", "E1006", ""),
        # IT Infra Manager
        ("E1005", "Petri Korhonen", "petri.korhonen@nordicfin.test", "active", "employee", "IT Infrastructure", "IT Infra Manager", "Stockholm", "", ""),
        # Engineering Manager
        ("E1006", "Katri Makinen", "katri.makinen@nordicfin.test", "active", "employee", "Engineering", "VP Engineering", "Helsinki", "", ""),
        # Eva: Standard Helpdesk user with hidden AD WriteDacl escalation path to Domain Admins!
        ("E1007", "Eva Holm", "eva.holm@nordicfin.test", "active", "employee", "IT Infrastructure", "Systems Engineer", "Stockholm", "E1005", ""),
        # Second terminated leaver retaining Legacy Payroll access
        ("E1008", "Markus Laine", "markus.laine@nordicfin.test", "terminated", "employee", "Procurement", "Procurement Specialist", "Helsinki", "E1000", term_10d),
    ]

    for p in named_personas:
        hr_lines.append(",".join(p))
        roster.append(
            {
                "employee_id": p[0],
                "display_name": p[1],
                "email": p[2],
                "status": p[3],
                "employment_type": p[4],
                "department": p[5],
                "title": p[6],
                "location": p[7],
                "manager_id": p[8],
            }
        )

    seq = 1010
    for dept, title, loc, count in departments:
        mgr_id = "E1000" if dept in ("Finance", "Procurement") else ("E1005" if dept == "IT Infrastructure" else "E1006")
        for idx in range(count):
            fn = first_names[(seq + idx) % len(first_names)]
            ln = last_names[(seq * 3 + idx) % len(last_names)]
            emp_id = f"E{seq}"
            disp = f"{fn} {ln}"
            email = f"{fn.lower()}.{ln.lower()}.{seq}@nordicfin.test"
            hr_lines.append(f"{emp_id},{disp},{email},active,employee,{dept},{title},{loc},{mgr_id},")
            roster.append(
                {
                    "employee_id": emp_id,
                    "display_name": disp,
                    "email": email,
                    "status": "active",
                    "employment_type": "employee",
                    "department": dept,
                    "title": title,
                    "location": loc,
                    "manager_id": mgr_id,
                }
            )
            seq += 1

    execute_ingestion(
        db,
        workspace_id=ws.id,
        system_id=sys_hr.id,
        mapping_spec=BUILTIN_TEMPLATES["hr"],
        filename="workday_hr_roster.csv",
        content="\n".join(hr_lines).encode("utf-8"),
        actor=actor,
    )

    # 3. Active Directory accounts + rich nested group hierarchy + cycle + escalation + orphan + dormant
    ad_lines = ["sAMAccountName,userPrincipalName,mail,displayName,status,account_type,is_privileged,lastLogonDate,memberOf"]
    for person in roster:
        uname = person["email"].split("@")[0]
        dept = person["department"]
        groups = ["GRP-ALL-STAFF"]
        if dept == "Finance":
            groups.append("GRP-FIN-BASE")
        elif dept == "Engineering":
            groups.append("GRP-ENG-DEVS")
        elif dept == "IT Infrastructure":
            groups.append("GRP-IT-OPS")
        elif dept == "Procurement":
            groups.append("GRP-PROC-BUYERS")
        elif dept == "HR":
            groups.append("GRP-HR-PARTNERS")

        is_priv = "false"
        last_login = recent
        if person["employee_id"] == "E1001":  # Alice -> enters 6-hop chain reaching Vendor Create!
            groups.extend(["GRP-FIN-AP-L1", "GRP-LEGACY-A"])
        elif person["employee_id"] == "E1004":  # David (Mover) kept Finance & Procurement groups!
            groups.extend(["GRP-FIN-BASE", "GRP-PROC-BUYERS", "GRP-FIN-AP-L1"])
        elif person["employee_id"] == "E1005":  # Petri -> Domain Admins
            groups.append("Domain Admins")
            is_priv = "true"
        elif person["employee_id"] == "E1007":  # Eva -> Helpdesk group with escalation edge
            groups.append("GRP-HELPDESK-L2")

        ad_lines.append(
            f"{uname},{person['email']},{person['email']},{person['display_name']},active,personal,{is_priv},{last_login},{';'.join(groups)}"
        )

    # Add special AD accounts: dormant privileged admin, orphan ghost account, unowned service account, fuzzy-name candidate
    ad_lines.append(f"adm_legacy,adm_legacy@nordicfin.test,,Legacy Admin Account,active,privileged,true,{stale_140d},Domain Admins")
    ad_lines.append(f"ghost_jdoe,ghost_jdoe@nordicfin.test,,John Former Contractor,active,personal,false,{stale_140d},GRP-FIN-BASE;GRP-PROC-BUYERS")
    ad_lines.append(f"svc_erp_sync,svc_erp_sync@nordicfin.test,,ERP Sync Service,active,service,true,{recent},GRP-ERP-VENDOR-MAINT")
    ad_lines.append(f"helena_k_alt,helena.kosk@nordicfin.test,,Helena Koskinen (Alt),active,personal,false,{recent},GRP-FIN-BASE")

    execute_ingestion(
        db,
        workspace_id=ws.id,
        system_id=sys_ad.id,
        mapping_spec=BUILTIN_TEMPLATES["ad"],
        filename="ad_users_export.csv",
        content="\n".join(ad_lines).encode("utf-8"),
        actor=actor,
    )

    # Create AD nested group topology (including 6-hop chain, circular loop, and WriteDacl escalation)
    def get_or_create_ae(
        system: System,
        native_id: str,
        name: str,
        kind: str,
        *,
        desc: str = "",
        sensitivity: str = "low",
        is_privileged: bool = False,
        business_domain: str | None = None,
        tags: list[str] | None = None,
    ) -> AccessElement:
        ae = (
            db.query(AccessElement)
            .filter_by(workspace_id=ws.id, system_id=system.id, kind=kind, native_id=native_id)
            .first()
        )
        if ae is None:
            ae = AccessElement(
                workspace_id=ws.id,
                system_id=system.id,
                native_id=native_id,
                name=name,
                kind=kind,
                description=desc,
                sensitivity=sensitivity,
                is_privileged=is_privileged,
                business_domain=business_domain,
                tags=tags or [],
            )
            db.add(ae)
            db.flush()
        else:
            ae.description = desc or ae.description
            ae.sensitivity = sensitivity
            ae.is_privileged = is_privileged or ae.is_privileged
            ae.business_domain = business_domain or ae.business_domain
            ae.tags = list(dict.fromkeys([*(ae.tags or []), *(tags or [])]))
        return ae

    def link_ae(src: AccessElement, tgt: AccessElement, edge_type: str = "MEMBER_OF", level: str | None = None) -> None:
        db.add(
            AccessEdge(
                workspace_id=ws.id,
                source_type="access_element",
                source_id=src.id,
                target_type="access_element",
                target_id=tgt.id,
                edge_type=edge_type,
                access_level=level,
                is_active=True,
            )
        )

    g_fin_base = get_or_create_ae(sys_ad, "GRP-FIN-BASE", "GRP-FIN-BASE", "group", business_domain="Finance")
    g_eng = get_or_create_ae(sys_ad, "GRP-ENG-DEVS", "GRP-ENG-DEVS", "group", business_domain="Engineering")
    g_proc = get_or_create_ae(sys_ad, "GRP-PROC-BUYERS", "GRP-PROC-BUYERS", "group", business_domain="Procurement")
    g_itops = get_or_create_ae(sys_ad, "GRP-IT-OPS", "GRP-IT-OPS", "group", business_domain="IT Infrastructure")

    # 6-hop chain: Account -> GRP-FIN-AP-L1 -> L2 -> L3 -> L4 -> GRP-ERP-VENDOR-MAINT -> PERM-VENDOR-CREATE
    g_ap1 = get_or_create_ae(sys_ad, "GRP-FIN-AP-L1", "GRP-FIN-AP-L1", "group", business_domain="Finance")
    g_ap2 = get_or_create_ae(sys_ad, "GRP-FIN-AP-L2", "GRP-FIN-AP-L2", "group", business_domain="Finance")
    g_ap3 = get_or_create_ae(sys_ad, "GRP-FIN-AP-L3", "GRP-FIN-AP-L3", "group", business_domain="Finance")
    g_ap4 = get_or_create_ae(sys_ad, "GRP-FIN-AP-L4", "GRP-FIN-AP-L4", "group", business_domain="Finance")
    g_vend_grp = get_or_create_ae(
        sys_ad,
        "GRP-ERP-VENDOR-MAINT",
        "GRP-ERP-VENDOR-MAINT",
        "group",
        sensitivity="high",
        is_privileged=True,
        business_domain="Procurement",
        tags=["vendor_create"],
    )
    perm_vendor_create = get_or_create_ae(
        sys_ad,
        "PERM-VENDOR-MASTER-CREATE",
        "ERP Vendor Master Create",
        "permission",
        desc="Create and modify vendor master records & bank accounts in ERP",
        sensitivity="critical",
        is_privileged=True,
        business_domain="Procurement",
        tags=["vendor_create"],
    )
    perm_prod_deploy = get_or_create_ae(
        sys_ad,
        "PERM-PROD-K8S-ADMIN",
        "Production Kubernetes Cluster Admin",
        "permission",
        sensitivity="critical",
        is_privileged=True,
        business_domain="IT Infrastructure",
    )
    perm_fin_ledger = get_or_create_ae(
        sys_ad, "PERM-GL-READ", "General Ledger Read", "permission", sensitivity="medium", business_domain="Finance"
    )
    perm_code_repo = get_or_create_ae(
        sys_ad, "PERM-GIT-REPO", "Source Code Repository Write", "permission", sensitivity="medium", business_domain="Engineering"
    )
    g_da = get_or_create_ae(
        sys_ad,
        "Domain Admins",
        "Domain Admins",
        "group",
        desc="Full Active Directory forest/domain administrative control",
        sensitivity="critical",
        is_privileged=True,
        business_domain="IT Infrastructure",
    )
    g_hd = get_or_create_ae(
        sys_ad, "GRP-HELPDESK-L2", "GRP-HELPDESK-L2", "group", business_domain="IT Infrastructure"
    )
    g_cyc_a = get_or_create_ae(sys_ad, "GRP-LEGACY-A", "GRP-LEGACY-A", "group", business_domain="Finance")
    g_cyc_b = get_or_create_ae(sys_ad, "GRP-LEGACY-B", "GRP-LEGACY-B", "group", business_domain="Finance")

    link_ae(g_ap1, g_ap2, "MEMBER_OF")
    link_ae(g_ap2, g_ap3, "MEMBER_OF")
    link_ae(g_ap3, g_ap4, "MEMBER_OF")
    link_ae(g_ap4, g_vend_grp, "MEMBER_OF")
    link_ae(g_vend_grp, perm_vendor_create, "GRANTS", "UPDATE")
    link_ae(g_fin_base, perm_fin_ledger, "GRANTS", "READ")
    link_ae(g_eng, perm_code_repo, "GRANTS", "UPDATE")
    link_ae(g_proc, perm_vendor_create, "GRANTS", "UPDATE")
    link_ae(g_itops, perm_prod_deploy, "GRANTS", "ADMIN")
    link_ae(g_da, perm_prod_deploy, "GRANTS", "ADMIN")
    # Intentional circular nesting: GRP-LEGACY-A <-> GRP-LEGACY-B
    link_ae(g_cyc_a, g_cyc_b, "MEMBER_OF")
    link_ae(g_cyc_b, g_cyc_a, "MEMBER_OF")
    # Intentional privilege escalation path: Helpdesk L2 has WriteDacl/IMPERSONATES over Domain Admins
    link_ae(g_hd, g_da, "IMPERSONATES", "ADMIN")

    # 4. Microsoft Entra ID (Global Admin cardinality violation: 7 holders > max 5 + PIM elevation)
    entra_lines = ["id,userPrincipalName,mail,displayName,accountEnabled,userType,lastSignInDateTime,assignedRoles"]
    ga_holders = {"E1005", "E1006", "E1007", "E1010", "E1011", "E1012", "E1003"}  # 7 incl. terminated Carol!
    for person in roster[:25]:
        roles = ["M365-Standard-User"]
        if person["employee_id"] in ga_holders:
            roles.append("Global Administrator")
        entra_lines.append(
            f"oid-{person['employee_id']},{person['email']},{person['email']},{person['display_name']},true,Member,{recent},{';'.join(roles)}"
        )
    execute_ingestion(
        db,
        workspace_id=ws.id,
        system_id=sys_entra.id,
        mapping_spec=BUILTIN_TEMPLATES["entra_id"],
        filename="entra_id_directory_export.csv",
        content="\n".join(entra_lines).encode("utf-8"),
        actor=actor,
    )
    get_or_create_ae(
        sys_entra,
        "Global Administrator",
        "Global Administrator",
        "role",
        desc="Full Microsoft Entra ID tenant administrator",
        sensitivity="critical",
        is_privileged=True,
        business_domain="IT Infrastructure",
    )

    # 5. Mainframe RACF native text extract (7-char IDs -> pattern correlated! Bob contractor gets SPECIAL!)
    racf_text = f"""
INFORMATION FOR GROUP FINPROD
  SUPERIOR GROUP=FINANCE
  OWNER=SYS1

INFORMATION FOR GROUP SYSPROG
  SUPERIOR GROUP=SYS1
  OWNER=SYS1

USER=AVIRTAN NAME=ALICE VIRTANEN OWNER=SYS1
  ATTRIBUTES=NONE LAST-ACCESS={recent}
  GROUP=FINPROD

USER=BLINDQV NAME=BOB LINDQVIST OWNER=SYS1
  ATTRIBUTES=SPECIAL LAST-ACCESS={recent}
  GROUP=SYSPROG

USER=PKORHON NAME=PETRI KORHONEN OWNER=SYS1
  ATTRIBUTES=SPECIAL,OPERATIONS LAST-ACCESS={recent}
  GROUP=SYSPROG

USER=HKOSKIN NAME=HELENA KOSKINEN OWNER=SYS1
  ATTRIBUTES=AUDITOR LAST-ACCESS={recent}
  GROUP=FINPROD

USER=DSALONE NAME=DAVID SALONEN OWNER=SYS1
  ATTRIBUTES=NONE LAST-ACCESS={stale_140d}
  GROUP=FINPROD

INFORMATION FOR DATASET PAYROLL.RELEASE.** (G)
  UACC=NONE
  ID       ACCESS
  -------- ------
  FINPROD  ALTER

INFORMATION FOR DATASET SYS1.PARMLIB.** (G)
  UACC=NONE
  ID       ACCESS
  -------- ------
  SYSPROG  ALTER
"""
    execute_ingestion(
        db,
        workspace_id=ws.id,
        system_id=sys_racf.id,
        mapping_spec=BUILTIN_TEMPLATES["mainframe_racf"],
        filename="mainframe_racf_listuser_listdsd.txt",
        content=racf_text.encode("utf-8"),
        actor=actor,
    )

    # 6. Legacy Payroll CSV ingested via Documentation-Assisted Mapping Studio!
    pay_lines = ["acct_id,login_user,full_name,role_codes,state,last_login"]
    # Alice holds PY04 (Payment Release) -> triggers cross-system SoD with AD/ERP Vendor Create!
    pay_lines.append(f"P1001,P1001,Alice Virtanen,PY01;PY04,active,{recent}")
    pay_lines.append(f"P1000,P1000,Helena Koskinen,PY01;PY04;PY05,active,{recent}")
    # Terminated Markus retains active PY03 access
    pay_lines.append(f"P1008,P1008,Markus Laine,PY01;PY03,active,{stale_140d}")
    # Finance peers hold standard PY01
    for person in roster:
        if person["department"] == "Finance" and person["employee_id"] not in ("E1001", "E1000", "E1003"):
            emp_num = person["employee_id"].lstrip("E")
            pay_lines.append(f"P{emp_num},P{emp_num},{person['display_name']},PY01,active,{recent}")
    # Shared unowned legacy payroll account + orphan account
    pay_lines.append(f"shared_payroll_ops,shared_payroll_ops,Payroll Shared Desk,PY02;PY03,active,{recent}")
    pay_lines.append(f"P9876,old_contractor_pay,Unknown Legacy User,PY04,active,{stale_140d}")

    pay_bytes = "\n".join(pay_lines).encode("utf-8")
    pay_proposal = propose_mapping(
        "legacy_payroll_users.csv", pay_bytes, doc_text=LEGACY_PAYROLL_DOC, system_kind="legacy_app"
    )
    # Save reusable IngestionProfile for Legacy Payroll
    profile = IngestionProfile(
        workspace_id=ws.id,
        system_id=sys_pay.id,
        name="Legacy Payroll Weekly CSV (Doc-Assisted)",
        source_format="csv",
        template_kind="legacy_app",
        mapping_spec=pay_proposal["proposed_mapping"],
        doc_notes=LEGACY_PAYROLL_DOC,
    )
    db.add(profile)
    db.flush()

    execute_ingestion(
        db,
        workspace_id=ws.id,
        system_id=sys_pay.id,
        profile_id=profile.id,
        mapping_spec=pay_proposal["proposed_mapping"],
        filename="legacy_payroll_users.csv",
        content=pay_bytes,
        actor=actor,
    )

    # Register Legacy Payroll's suggested correlation rule (strip 'P' -> prepend 'E' or match suffix)
    ensure_default_correlation_rules(db, ws.id)
    db.add(
        CorrelationRule(
            workspace_id=ws.id,
            system_id=sys_pay.id,
            priority=15,
            name="Legacy Payroll P-Prefix to Employee ID",
            match_type="pattern",
            account_field="native_id",
            identity_field="employee_id",
            transform_expr="strip_prefix:P",
            auto_link_threshold=0.95,
            review_threshold=0.80,
        )
    )
    # Also ensure Legacy Payroll accounts carry normalized numeric employee_id hint for clean pattern correlation
    for acc in db.query(Account).filter_by(workspace_id=ws.id, system_id=sys_pay.id).all():
        if acc.native_id.startswith("P") and acc.native_id[1:].isdigit():
            acc.attributes = {**(acc.attributes or {}), "employee_id": f"E{acc.native_id[1:]}"}
    db.commit()

    # 7. Run Multi-Stage Correlation
    corr_stats = run_correlation(db, ws.id, actor=actor)

    # 8. Ingest Corporate IAM Policy Document & Compile Rules (activate automated rules)
    doc = ingest_policy_document(
        db,
        workspace_id=ws.id,
        title="Corporate Access Control Policy (IAM-POL-2026)",
        source_type="inline",
        raw_text=CORPORATE_POLICY_MD,
        version="2026.1",
        actor=actor,
    )
    compile_res = compile_policy_document(
        db,
        workspace_id=ws.id,
        document_id=doc.id,
        auto_activate=True,
        actor=actor,
    )

    # 9. Run Policy Assessment + Anomaly Detection Suite
    wg = graph_manager.get(db, ws.id, force_rebuild=True)
    rules = db.query(PolicyRule).filter(PolicyRule.workspace_id == ws.id, PolicyRule.status == "active").all()
    pol_findings = evaluate_policy_rules(wg, rules, workspace_settings=ws.settings)
    pol_stats = persist_findings(db, workspace_id=ws.id, evaluated=pol_findings, finding_kind="policy_violation", actor=actor)

    anom_findings = run_anomaly_suite(wg, workspace_settings=ws.settings)
    anom_stats = persist_findings(db, workspace_id=ws.id, evaluated=anom_findings, finding_kind="anomaly", actor=actor)

    record_audit(
        db,
        workspace_id=ws.id,
        actor=actor,
        action="demo.seeded",
        entity_type="workspace",
        entity_id=ws.id,
        details={"correlation": corr_stats, "policy_findings": pol_stats, "anomalies": anom_stats},
    )
    db.commit()

    return {
        "workspace_id": ws.id,
        "workspace_name": ws.name,
        "already_seeded": False,
        "correlation": corr_stats,
        "policy_compilation": {
            "document_id": doc.id,
            "rules_generated": compile_res["rules_generated"],
            "manual_attestation_clauses": compile_res["manual_attestation_clauses"],
        },
        "policy_findings": pol_stats,
        "anomaly_findings": anom_stats,
    }
