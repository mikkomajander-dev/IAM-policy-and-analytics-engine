from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.analytics.statistics import compute_workspace_statistics
from app.analytics.suite import compute_blast_radius, get_peer_group_comparison, run_anomaly_suite
from app.assistant.engine import answer_conversational_query, get_suggested_questions
from app.auth.security import (
    ActorContext,
    create_access_token,
    get_current_actor,
    require_role,
    verify_password,
)
from app.config import settings
from app.db.base import utcnow
from app.db.models import (
    AccessEdge,
    AccessElement,
    Account,
    AuditLog,
    CorrelationCandidate,
    CorrelationOverride,
    CorrelationRule,
    Finding,
    Identity,
    IngestionProfile,
    IngestionRun,
    PolicyClause,
    PolicyDocument,
    PolicyRule,
    System,
    User,
    Waiver,
    Workspace,
)
from app.db.session import get_db, record_audit
from app.demo.seeder import seed_enterprise_demo_workspace
from app.graph.effective_access import find_paths_between, get_neighborhood, resolve_effective_access
from app.graph.engine import graph_manager
from app.graph.simulator import simulate_what_if
from app.ingestion.correlation import (
    ensure_default_correlation_rules,
    run_correlation,
    upsert_correlation_override,
)
from app.ingestion.mapper import BUILTIN_TEMPLATES, execute_ingestion, propose_mapping
from app.ingestion.parsers.formats import extract_document_text
from app.policy.compiler import compile_policy_document, ingest_policy_document
from app.policy.dsl import validate_dsl_spec
from app.policy.evaluator import evaluate_policy_rules, persist_findings
from app.policy.scorecard import build_compliance_scorecard
from app.reporting.exporter import export_compliance_json, export_executive_html, export_findings_csv

router = APIRouter(prefix="/api/v1")


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------
class LoginRequest(BaseModel):
    username: str
    password: str


class WorkspaceCreate(BaseModel):
    name: str
    description: str = ""
    settings: dict[str, Any] | None = None


class SystemCreate(BaseModel):
    name: str
    kind: str = "legacy_app"
    criticality: str = "medium"
    is_authoritative_hr: bool = False
    description: str = ""


class IngestionProfileCreate(BaseModel):
    name: str
    system_id: str | None = None
    source_format: str = "csv"
    template_kind: str = "custom"
    mapping_spec: dict[str, Any] = Field(default_factory=dict)
    doc_notes: str = ""


class CorrelationRuleCreate(BaseModel):
    system_id: str | None = None
    priority: int = 50
    name: str
    match_type: str = "exact"
    account_field: str
    identity_field: str
    transform_expr: str | None = None
    auto_link_threshold: float = 0.95
    review_threshold: float = 0.75
    enabled: bool = True


class CorrelationOverrideCreate(BaseModel):
    account_id: str
    override_type: str  # pin_link | pin_unlinked | classify_account
    identity_id: str | None = None
    owner_identity_id: str | None = None
    account_type_override: str | None = None
    reason: str = ""


class CandidateDecision(BaseModel):
    decision: str  # approve | reject
    reason: str = ""


class PolicyDocInlineCreate(BaseModel):
    title: str
    source_type: str = "inline"  # inline | url
    source_uri: str | None = None
    raw_text: str = ""
    version: str = "1.0"
    auto_compile: bool = True
    auto_activate: bool = False


class ClauseAttestationUpdate(BaseModel):
    attestation_status: str  # unreviewed | compliant | non_compliant | not_applicable
    attestation_note: str = ""


class PolicyRuleCreate(BaseModel):
    code: str
    name: str
    description: str = ""
    rule_type: str
    severity: str = "high"
    status: str = "active"
    clause_id: str | None = None
    dsl_spec: dict[str, Any]


class PolicyRuleUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    severity: str | None = None
    status: str | None = None
    dsl_spec: dict[str, Any] | None = None


class FindingTriageRequest(BaseModel):
    status: str  # open | in_review | resolved
    note: str = ""


class FindingWaiveRequest(BaseModel):
    reason: str
    approved_by: str = ""
    expires_in_days: int = 90


class WhatIfRequest(BaseModel):
    actions: list[dict[str, Any]]


# ---------------------------------------------------------------------------
# Auth & Health
# ---------------------------------------------------------------------------
@router.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "auth_enabled": settings.auth_enabled,
        "llm_provider": settings.llm_provider,
    }


@router.post("/auth/login")
def login(req: LoginRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    if not settings.auth_enabled:
        return {"auth_enabled": False, "token": "", "user": {"username": "local-analyst", "role": "admin"}}
    user = db.query(User).filter(User.username == req.username, User.is_active.is_(True)).first()
    if not user or not verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return {
        "auth_enabled": True,
        "token": create_access_token(user),
        "user": {"username": user.username, "display_name": user.display_name, "role": user.role},
    }


@router.get("/auth/me")
def me(actor: ActorContext = Depends(get_current_actor)) -> dict[str, Any]:
    return {
        "auth_enabled": settings.auth_enabled,
        "username": actor.username,
        "display_name": actor.display_name,
        "role": actor.role,
        "authenticated": actor.authenticated,
    }


# ---------------------------------------------------------------------------
# Workspaces & Executive Overview
# ---------------------------------------------------------------------------
@router.get("/workspaces")
def list_workspaces(
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    rows = db.query(Workspace).order_by(Workspace.created_at.desc()).all()
    out = []
    for ws in rows:
        out.append(
            {
                "id": ws.id,
                "name": ws.name,
                "slug": ws.slug,
                "description": ws.description,
                "settings": ws.settings,
                "created_at": ws.created_at.isoformat() if ws.created_at else None,
                "counts": {
                    "systems": db.query(System).filter_by(workspace_id=ws.id).count(),
                    "identities": db.query(Identity).filter_by(workspace_id=ws.id).count(),
                    "accounts": db.query(Account).filter_by(workspace_id=ws.id).count(),
                    "open_findings": db.query(Finding)
                    .filter(Finding.workspace_id == ws.id, Finding.status.in_(["open", "in_review"]))
                    .count(),
                },
            }
        )
    return out


@router.post("/workspaces")
def create_workspace(
    req: WorkspaceCreate,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    base_slug = re.sub(r"[^a-z0-9]+", "-", req.name.lower()).strip("-") or "workspace"
    slug = base_slug
    suffix = 1
    while db.query(Workspace).filter_by(slug=slug).first():
        suffix += 1
        slug = f"{base_slug}-{suffix}"
    ws = Workspace(name=req.name, slug=slug, description=req.description)
    if req.settings:
        ws.settings = {**(ws.settings or {}), **req.settings}
    db.add(ws)
    db.flush()
    ensure_default_correlation_rules(db, ws.id)
    record_audit(db, workspace_id=ws.id, actor=actor.username, action="workspace.created", entity_type="workspace", entity_id=ws.id)
    db.commit()
    return {"id": ws.id, "name": ws.name, "slug": ws.slug, "description": ws.description, "settings": ws.settings}


@router.post("/demo/seed")
def seed_demo(
    workspace_id: str | None = None,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    return seed_enterprise_demo_workspace(db, workspace_id=workspace_id, actor=actor.username)


@router.get("/workspaces/{ws_id}/overview")
def workspace_overview(
    ws_id: str,
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    ws = db.query(Workspace).filter_by(id=ws_id).first()
    if not ws:
        raise HTTPException(status_code=404, detail="Workspace not found")

    wg = graph_manager.get(db, ws_id)
    scorecard = build_compliance_scorecard(db, ws_id)
    findings = db.query(Finding).filter_by(workspace_id=ws_id).all()
    open_findings = [f for f in findings if f.status in ("open", "in_review")]

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in open_findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    kind_counts = {
        "policy_violation": sum(1 for f in open_findings if f.finding_kind == "policy_violation"),
        "anomaly": sum(1 for f in open_findings if f.finding_kind == "anomaly"),
    }

    top_identities = (
        db.query(Identity)
        .filter_by(workspace_id=ws_id)
        .order_by(Identity.risk_score.desc())
        .limit(8)
        .all()
    )
    systems = db.query(System).filter_by(workspace_id=ws_id).all()
    system_cards = []
    for s in systems:
        acc_cnt = db.query(Account).filter_by(workspace_id=ws_id, system_id=s.id).count()
        orphan_cnt = db.query(Account).filter_by(workspace_id=ws_id, system_id=s.id, is_orphan=True, status="active").count()
        ae_cnt = db.query(AccessElement).filter_by(workspace_id=ws_id, system_id=s.id).count()
        system_cards.append(
            {
                "id": s.id,
                "name": s.name,
                "kind": s.kind,
                "criticality": s.criticality,
                "accounts": acc_cnt,
                "orphans": orphan_cnt,
                "access_elements": ae_cnt,
            }
        )

    blast = compute_blast_radius(wg, top_n=6)

    return {
        "workspace": {"id": ws.id, "name": ws.name, "slug": ws.slug, "description": ws.description},
        "kpis": {
            "identities": len(wg.identities),
            "active_identities": sum(1 for i in wg.identities.values() if i.status == "active"),
            "terminated_identities": sum(1 for i in wg.identities.values() if i.status == "terminated"),
            "accounts": len(wg.accounts),
            "correlated_accounts": sum(1 for a in wg.accounts.values() if a.identity_id is not None),
            "orphan_accounts": sum(1 for a in wg.accounts.values() if a.is_orphan and a.status == "active"),
            "access_elements": len(wg.access_elements),
            "access_edges": len(wg.edges_by_id),
            "active_rules": db.query(PolicyRule).filter_by(workspace_id=ws_id, status="active").count(),
            "open_findings": len(open_findings),
            "waived_findings": sum(1 for f in findings if f.status == "waived"),
            "compliance_pct": scorecard["overall_compliance_pct"],
        },
        "severity_breakdown": sev_counts,
        "finding_kind_breakdown": kind_counts,
        "systems": system_cards,
        "top_risk_identities": [
            {
                "id": i.id,
                "display_name": i.display_name,
                "department": i.department,
                "title": i.title,
                "status": i.status,
                "employment_type": i.employment_type,
                "risk_score": i.risk_score,
            }
            for i in top_identities
        ],
        "blast_radius": blast,
        "policy_documents": [
            {
                "document_id": d["document_id"],
                "title": d["title"],
                "compliance_pct": d["compliance_pct"],
                "clauses_violated": d["clauses_violated"],
                "clauses_assessed": d["clauses_assessed"],
            }
            for d in scorecard["documents"]
        ],
    }


@router.get("/workspaces/{ws_id}/audit-log")
def list_audit_log(
    ws_id: str,
    limit: int = Query(50, le=200),
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    rows = (
        db.query(AuditLog)
        .filter_by(workspace_id=ws_id)
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": r.id,
            "actor": r.actor,
            "action": r.action,
            "entity_type": r.entity_type,
            "entity_id": r.entity_id,
            "details": r.details,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


# ---------------------------------------------------------------------------
# Systems, Ingestion & Mapping Studio
# ---------------------------------------------------------------------------
@router.get("/workspaces/{ws_id}/systems")
def list_systems(ws_id: str, db: Session = Depends(get_db), _actor: ActorContext = Depends(get_current_actor)) -> list[dict[str, Any]]:
    return [
        {
            "id": s.id,
            "name": s.name,
            "kind": s.kind,
            "criticality": s.criticality,
            "is_authoritative_hr": s.is_authoritative_hr,
            "description": s.description,
        }
        for s in db.query(System).filter_by(workspace_id=ws_id).order_by(System.name.asc()).all()
    ]


@router.post("/workspaces/{ws_id}/systems")
def create_system(
    ws_id: str,
    req: SystemCreate,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    s = System(
        workspace_id=ws_id,
        name=req.name,
        kind=req.kind,
        criticality=req.criticality,
        is_authoritative_hr=req.is_authoritative_hr,
        description=req.description,
    )
    db.add(s)
    db.flush()
    record_audit(db, workspace_id=ws_id, actor=actor.username, action="system.created", entity_type="system", entity_id=s.id)
    db.commit()
    return {"id": s.id, "name": s.name, "kind": s.kind, "criticality": s.criticality}


@router.get("/ingestion/templates")
def get_builtin_templates(_actor: ActorContext = Depends(get_current_actor)) -> dict[str, Any]:
    return BUILTIN_TEMPLATES


@router.post("/workspaces/{ws_id}/ingestion/analyze-file")
async def analyze_upload_file(
    ws_id: str,
    file: UploadFile = File(...),
    doc_file: UploadFile | None = File(None),
    doc_text: str = Form(""),
    system_kind: str = Form("legacy_app"),
    _actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    content = await file.read()
    combined_doc = doc_text
    if doc_file is not None:
        doc_bytes = await doc_file.read()
        combined_doc = (combined_doc + "\n\n" + extract_document_text(doc_file.filename or "doc.txt", doc_bytes)).strip()
    return propose_mapping(
        file.filename or "report.csv",
        content,
        doc_text=combined_doc,
        system_kind=system_kind,
    )


@router.get("/workspaces/{ws_id}/ingestion/profiles")
def list_profiles(ws_id: str, db: Session = Depends(get_db), _actor: ActorContext = Depends(get_current_actor)) -> list[dict[str, Any]]:
    rows = db.query(IngestionProfile).filter_by(workspace_id=ws_id).order_by(IngestionProfile.updated_at.desc()).all()
    return [
        {
            "id": p.id,
            "name": p.name,
            "system_id": p.system_id,
            "source_format": p.source_format,
            "template_kind": p.template_kind,
            "mapping_spec": p.mapping_spec,
            "doc_notes": p.doc_notes,
        }
        for p in rows
    ]


@router.post("/workspaces/{ws_id}/ingestion/profiles")
def save_profile(
    ws_id: str,
    req: IngestionProfileCreate,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    existing = db.query(IngestionProfile).filter_by(workspace_id=ws_id, name=req.name).first()
    if existing:
        existing.system_id = req.system_id
        existing.source_format = req.source_format
        existing.template_kind = req.template_kind
        existing.mapping_spec = req.mapping_spec
        existing.doc_notes = req.doc_notes
        p = existing
    else:
        p = IngestionProfile(
            workspace_id=ws_id,
            system_id=req.system_id,
            name=req.name,
            source_format=req.source_format,
            template_kind=req.template_kind,
            mapping_spec=req.mapping_spec,
            doc_notes=req.doc_notes,
        )
        db.add(p)
    db.flush()
    record_audit(db, workspace_id=ws_id, actor=actor.username, action="ingestion_profile.saved", entity_type="ingestion_profile", entity_id=p.id)
    db.commit()
    return {"id": p.id, "name": p.name, "mapping_spec": p.mapping_spec}


@router.post("/workspaces/{ws_id}/ingestion/run")
async def run_ingestion_upload(
    ws_id: str,
    system_id: str = Form(...),
    file: UploadFile = File(...),
    mapping_spec_json: str = Form("{}"),
    profile_id: str | None = Form(None),
    template_kind: str = Form(""),
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    import json

    content = await file.read()
    spec: dict[str, Any] = {}
    if profile_id:
        prof = db.query(IngestionProfile).filter_by(id=profile_id, workspace_id=ws_id).first()
        if prof:
            spec = prof.mapping_spec
    if not spec and template_kind in BUILTIN_TEMPLATES:
        spec = BUILTIN_TEMPLATES[template_kind]
    if mapping_spec_json and mapping_spec_json.strip() not in ("", "{}"):
        spec = json.loads(mapping_spec_json)
    if not spec:
        spec = propose_mapping(file.filename or "report.csv", content)["proposed_mapping"]

    run = execute_ingestion(
        db,
        workspace_id=ws_id,
        system_id=system_id,
        mapping_spec=spec,
        filename=file.filename or "upload.csv",
        content=content,
        profile_id=profile_id,
        actor=actor.username,
    )
    return {"id": run.id, "status": run.status, "filename": run.filename, "stats": run.stats, "warnings": run.warnings}


@router.get("/workspaces/{ws_id}/ingestion/runs")
def list_ingestion_runs(ws_id: str, db: Session = Depends(get_db), _actor: ActorContext = Depends(get_current_actor)) -> list[dict[str, Any]]:
    rows = db.query(IngestionRun).filter_by(workspace_id=ws_id).order_by(IngestionRun.created_at.desc()).limit(30).all()
    sys_map = {s.id: s.name for s in db.query(System).filter_by(workspace_id=ws_id).all()}
    return [
        {
            "id": r.id,
            "system_name": sys_map.get(r.system_id or "", "Unknown"),
            "filename": r.filename,
            "status": r.status,
            "stats": r.stats,
            "warnings": r.warnings,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


# ---------------------------------------------------------------------------
# Correlation Workbench & Manual Overrides
# ---------------------------------------------------------------------------
@router.get("/workspaces/{ws_id}/correlation/rules")
def list_corr_rules(ws_id: str, db: Session = Depends(get_db), _actor: ActorContext = Depends(get_current_actor)) -> list[dict[str, Any]]:
    rules = ensure_default_correlation_rules(db, ws_id)
    db.commit()
    return [
        {
            "id": r.id,
            "system_id": r.system_id,
            "priority": r.priority,
            "name": r.name,
            "match_type": r.match_type,
            "account_field": r.account_field,
            "identity_field": r.identity_field,
            "transform_expr": r.transform_expr,
            "auto_link_threshold": r.auto_link_threshold,
            "review_threshold": r.review_threshold,
            "enabled": r.enabled,
        }
        for r in rules
    ]


@router.post("/workspaces/{ws_id}/correlation/rules")
def create_corr_rule(
    ws_id: str,
    req: CorrelationRuleCreate,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    rule = CorrelationRule(workspace_id=ws_id, **req.model_dump())
    db.add(rule)
    db.flush()
    record_audit(db, workspace_id=ws_id, actor=actor.username, action="correlation_rule.created", entity_type="correlation_rule", entity_id=rule.id)
    db.commit()
    return {"id": rule.id, **req.model_dump()}


@router.post("/workspaces/{ws_id}/correlation/run")
def execute_corr(
    ws_id: str,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    return run_correlation(db, ws_id, actor=actor.username)


@router.get("/workspaces/{ws_id}/correlation/candidates")
def list_corr_candidates(
    ws_id: str,
    status: str = Query("pending"),
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    cands = (
        db.query(CorrelationCandidate)
        .filter_by(workspace_id=ws_id, status=status)
        .order_by(CorrelationCandidate.confidence.desc())
        .all()
    )
    accs = {a.id: a for a in db.query(Account).filter_by(workspace_id=ws_id).all()}
    idents = {i.id: i for i in db.query(Identity).filter_by(workspace_id=ws_id).all()}
    syss = {s.id: s.name for s in db.query(System).filter_by(workspace_id=ws_id).all()}
    out = []
    for c in cands:
        a = accs.get(c.account_id)
        i = idents.get(c.identity_id)
        if not a or not i:
            continue
        out.append(
            {
                "id": c.id,
                "account_id": a.id,
                "account_username": a.username,
                "account_display_name": a.display_name,
                "system_name": syss.get(a.system_id, ""),
                "identity_id": i.id,
                "identity_name": i.display_name,
                "identity_email": i.email,
                "identity_department": i.department,
                "confidence": c.confidence,
                "explanation": c.explanation,
                "status": c.status,
            }
        )
    return out


@router.post("/workspaces/{ws_id}/correlation/candidates/{cand_id}/decide")
def decide_candidate(
    ws_id: str,
    cand_id: str,
    req: CandidateDecision,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    cand = db.query(CorrelationCandidate).filter_by(id=cand_id, workspace_id=ws_id).first()
    if not cand:
        raise HTTPException(status_code=404, detail="Candidate not found")
    if req.decision == "approve":
        upsert_correlation_override(
            db,
            workspace_id=ws_id,
            account_id=cand.account_id,
            override_type="pin_link",
            identity_id=cand.identity_id,
            reason=req.reason or "Approved from correlation candidate review queue",
            actor=actor.username,
        )
        cand.status = "approved"
    else:
        cand.status = "rejected"
    db.commit()
    return {"id": cand.id, "status": cand.status}


@router.get("/workspaces/{ws_id}/correlation/overrides")
def list_overrides(ws_id: str, db: Session = Depends(get_db), _actor: ActorContext = Depends(get_current_actor)) -> list[dict[str, Any]]:
    rows = db.query(CorrelationOverride).filter_by(workspace_id=ws_id).order_by(CorrelationOverride.created_at.desc()).all()
    accs = {a.id: a for a in db.query(Account).filter_by(workspace_id=ws_id).all()}
    idents = {i.id: i for i in db.query(Identity).filter_by(workspace_id=ws_id).all()}
    syss = {s.id: s.name for s in db.query(System).filter_by(workspace_id=ws_id).all()}
    return [
        {
            "id": ov.id,
            "account_id": ov.account_id,
            "account_label": f"{syss.get(accs[ov.account_id].system_id, '')}:{accs[ov.account_id].username}" if ov.account_id in accs else ov.account_id,
            "identity_id": ov.identity_id,
            "identity_name": idents[ov.identity_id].display_name if ov.identity_id and ov.identity_id in idents else None,
            "override_type": ov.override_type,
            "account_type_override": ov.account_type_override,
            "reason": ov.reason,
            "created_by": ov.created_by,
            "created_at": ov.created_at.isoformat() if ov.created_at else None,
        }
        for ov in rows
    ]


@router.post("/workspaces/{ws_id}/correlation/overrides")
def save_override(
    ws_id: str,
    req: CorrelationOverrideCreate,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    try:
        ov = upsert_correlation_override(
            db,
            workspace_id=ws_id,
            account_id=req.account_id,
            override_type=req.override_type,
            identity_id=req.identity_id,
            owner_identity_id=req.owner_identity_id,
            account_type_override=req.account_type_override,
            reason=req.reason,
            actor=actor.username,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"id": ov.id, "account_id": ov.account_id, "override_type": ov.override_type, "identity_id": ov.identity_id}


@router.delete("/workspaces/{ws_id}/correlation/overrides/{override_id}")
def delete_override(
    ws_id: str,
    override_id: str,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    ov = db.query(CorrelationOverride).filter_by(id=override_id, workspace_id=ws_id).first()
    if not ov:
        raise HTTPException(status_code=404, detail="Override not found")
    db.delete(ov)
    record_audit(db, workspace_id=ws_id, actor=actor.username, action="correlation.override_deleted", entity_type="correlation_override", entity_id=override_id)
    db.commit()
    return {"deleted": True}


# ---------------------------------------------------------------------------
# Identities, Accounts, Access Elements & Interactive Graph Explorer
# ---------------------------------------------------------------------------
@router.get("/workspaces/{ws_id}/identities")
def list_identities(
    ws_id: str,
    q: str = Query(""),
    department: str = Query(""),
    status: str = Query(""),
    limit: int = Query(100, le=500),
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    query = db.query(Identity).filter_by(workspace_id=ws_id)
    if department:
        query = query.filter(Identity.department == department)
    if status:
        query = query.filter(Identity.status == status)
    rows = query.order_by(Identity.risk_score.desc(), Identity.display_name.asc()).all()
    if q:
        ql = q.lower()
        rows = [
            i
            for i in rows
            if ql in (i.display_name or "").lower()
            or ql in (i.email or "").lower()
            or ql in (i.employee_id or "").lower()
            or ql in (i.department or "").lower()
        ]
    acc_counts: dict[str, int] = {}
    for a in db.query(Account).filter_by(workspace_id=ws_id).all():
        if a.identity_id:
            acc_counts[a.identity_id] = acc_counts.get(a.identity_id, 0) + 1
    return [
        {
            "id": i.id,
            "employee_id": i.employee_id,
            "display_name": i.display_name,
            "email": i.email,
            "status": i.status,
            "employment_type": i.employment_type,
            "department": i.department,
            "title": i.title,
            "location": i.location,
            "risk_score": i.risk_score,
            "account_count": acc_counts.get(i.id, 0),
        }
        for i in rows[:limit]
    ]


@router.get("/workspaces/{ws_id}/identities/{identity_id}/effective-access")
def identity_effective_access(
    ws_id: str,
    identity_id: str,
    include_escalation: bool = Query(True),
    active_accounts_only: bool = Query(True),
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    wg = graph_manager.get(db, ws_id)
    ident = wg.identities.get(identity_id)
    if not ident:
        raise HTTPException(status_code=404, detail="Identity not found")
    eff = resolve_effective_access(
        wg,
        "identity",
        identity_id,
        include_escalation=include_escalation,
        active_accounts_only=active_accounts_only,
    )
    items = sorted(eff.values(), key=lambda x: (-int(x["is_privileged"]), x["min_hops"], x["name"]))
    accounts = [
        {
            "id": a.id,
            "username": a.username,
            "system_name": wg.systems[a.system_id].name if a.system_id in wg.systems else "",
            "status": a.status,
            "is_privileged": a.is_privileged,
            "correlation_method": a.correlation_method,
        }
        for a in wg.accounts.values()
        if a.identity_id == identity_id
    ]
    return {
        "identity": {
            "id": ident.id,
            "display_name": ident.display_name,
            "email": ident.email,
            "department": ident.department,
            "title": ident.title,
            "status": ident.status,
            "employment_type": ident.employment_type,
            "risk_score": ident.risk_score,
        },
        "accounts": accounts,
        "effective_access_count": len(items),
        "effective_access": items,
    }


@router.get("/workspaces/{ws_id}/accounts")
def list_accounts(
    ws_id: str,
    orphans_only: bool = Query(False),
    system_id: str = Query(""),
    q: str = Query(""),
    limit: int = Query(200, le=500),
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    query = db.query(Account).filter_by(workspace_id=ws_id)
    if orphans_only:
        query = query.filter(Account.is_orphan.is_(True))
    if system_id:
        query = query.filter(Account.system_id == system_id)
    rows = query.order_by(Account.is_orphan.desc(), Account.is_privileged.desc(), Account.username.asc()).all()
    if q:
        ql = q.lower()
        rows = [a for a in rows if ql in (a.username or "").lower() or ql in (a.display_name or "").lower()]
    syss = {s.id: s.name for s in db.query(System).filter_by(workspace_id=ws_id).all()}
    idents = {i.id: i.display_name for i in db.query(Identity).filter_by(workspace_id=ws_id).all()}
    return [
        {
            "id": a.id,
            "system_id": a.system_id,
            "system_name": syss.get(a.system_id, ""),
            "native_id": a.native_id,
            "username": a.username,
            "display_name": a.display_name,
            "account_type": a.account_type,
            "status": a.status,
            "is_privileged": a.is_privileged,
            "is_orphan": a.is_orphan,
            "identity_id": a.identity_id,
            "identity_name": idents.get(a.identity_id or "", None),
            "correlation_method": a.correlation_method,
            "correlation_confidence": a.correlation_confidence,
            "last_login_at": a.last_login_at.isoformat() if a.last_login_at else None,
        }
        for a in rows[:limit]
    ]


@router.get("/workspaces/{ws_id}/access-elements")
def list_access_elements(
    ws_id: str,
    q: str = Query(""),
    privileged_only: bool = Query(False),
    limit: int = Query(200, le=500),
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    query = db.query(AccessElement).filter_by(workspace_id=ws_id)
    if privileged_only:
        query = query.filter(AccessElement.is_privileged.is_(True))
    rows = query.order_by(AccessElement.is_privileged.desc(), AccessElement.name.asc()).all()
    if q:
        ql = q.lower()
        rows = [a for a in rows if ql in a.name.lower() or ql in a.native_id.lower()]
    syss = {s.id: s.name for s in db.query(System).filter_by(workspace_id=ws_id).all()}
    return [
        {
            "id": a.id,
            "system_id": a.system_id,
            "system_name": syss.get(a.system_id, ""),
            "native_id": a.native_id,
            "name": a.name,
            "kind": a.kind,
            "description": a.description,
            "sensitivity": a.sensitivity,
            "is_privileged": a.is_privileged,
            "business_domain": a.business_domain,
            "tags": a.tags,
        }
        for a in rows[:limit]
    ]


@router.get("/workspaces/{ws_id}/graph/neighborhood")
def graph_neighborhood(
    ws_id: str,
    node_type: str = Query(...),
    entity_id: str = Query(...),
    direction: str = Query("out"),
    depth: int = Query(6, ge=1, le=10),
    include_escalation: bool = Query(True),
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    wg = graph_manager.get(db, ws_id)
    return get_neighborhood(
        wg,
        node_type,
        entity_id,
        direction=direction,
        depth=depth,
        include_escalation=include_escalation,
    )


@router.get("/workspaces/{ws_id}/graph/paths")
def graph_paths(
    ws_id: str,
    source_type: str = Query(...),
    source_id: str = Query(...),
    target_type: str = Query(...),
    target_id: str = Query(...),
    include_escalation: bool = Query(True),
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    wg = graph_manager.get(db, ws_id)
    paths = find_paths_between(
        wg,
        source_type,
        source_id,
        target_type,
        target_id,
        include_escalation=include_escalation,
    )
    return {"count": len(paths), "paths": paths}


@router.get("/workspaces/{ws_id}/graph/edges")
def list_graph_edges(
    ws_id: str,
    limit: int = Query(200, le=500),
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    wg = graph_manager.get(db, ws_id)
    edges = db.query(AccessEdge).filter_by(workspace_id=ws_id, is_active=True).limit(limit).all()
    out = []
    for e in edges:
        sn = wg.get_node(e.source_type, e.source_id)
        tn = wg.get_node(e.target_type, e.target_id)
        out.append(
            {
                "id": e.id,
                "source_type": e.source_type,
                "source_id": e.source_id,
                "source_label": sn.label if sn else e.source_id,
                "target_type": e.target_type,
                "target_id": e.target_id,
                "target_label": tn.label if tn else e.target_id,
                "edge_type": e.edge_type,
                "access_level": e.access_level,
            }
        )
    return out


# ---------------------------------------------------------------------------
# Policy Studio, Documents, Clauses, Rules & Assessment
# ---------------------------------------------------------------------------
@router.get("/workspaces/{ws_id}/policy-documents")
def list_policy_docs(ws_id: str, db: Session = Depends(get_db), _actor: ActorContext = Depends(get_current_actor)) -> list[dict[str, Any]]:
    docs = db.query(PolicyDocument).filter_by(workspace_id=ws_id).order_by(PolicyDocument.created_at.desc()).all()
    return [
        {
            "id": d.id,
            "title": d.title,
            "source_type": d.source_type,
            "source_uri": d.source_uri,
            "version": d.version,
            "clause_count": len(d.clauses),
            "created_at": d.created_at.isoformat() if d.created_at else None,
        }
        for d in docs
    ]


@router.post("/workspaces/{ws_id}/policy-documents/inline")
def upload_policy_inline(
    ws_id: str,
    req: PolicyDocInlineCreate,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    doc = ingest_policy_document(
        db,
        workspace_id=ws_id,
        title=req.title,
        source_type=req.source_type,
        source_uri=req.source_uri,
        raw_text=req.raw_text,
        version=req.version,
        actor=actor.username,
    )
    comp = None
    if req.auto_compile:
        comp = compile_policy_document(
            db, workspace_id=ws_id, document_id=doc.id, auto_activate=req.auto_activate, actor=actor.username
        )
    return {"document_id": doc.id, "title": doc.title, "compilation": comp}


@router.post("/workspaces/{ws_id}/policy-documents/upload")
async def upload_policy_file(
    ws_id: str,
    title: str = Form(...),
    version: str = Form("1.0"),
    auto_compile: bool = Form(True),
    auto_activate: bool = Form(False),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    content = await file.read()
    doc = ingest_policy_document(
        db,
        workspace_id=ws_id,
        title=title,
        source_type="upload",
        filename=file.filename or "policy.md",
        content=content,
        version=version,
        actor=actor.username,
    )
    comp = None
    if auto_compile:
        comp = compile_policy_document(
            db, workspace_id=ws_id, document_id=doc.id, auto_activate=auto_activate, actor=actor.username
        )
    return {"document_id": doc.id, "title": doc.title, "compilation": comp}


@router.post("/workspaces/{ws_id}/policy-documents/{doc_id}/compile")
def compile_policy_doc_ep(
    ws_id: str,
    doc_id: str,
    auto_activate: bool = Query(False),
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    try:
        return compile_policy_document(
            db, workspace_id=ws_id, document_id=doc_id, auto_activate=auto_activate, actor=actor.username
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/workspaces/{ws_id}/policy-clauses/{clause_id}/attest")
def attest_clause(
    ws_id: str,
    clause_id: str,
    req: ClauseAttestationUpdate,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    clause = (
        db.query(PolicyClause)
        .join(PolicyDocument, PolicyClause.document_id == PolicyDocument.id)
        .filter(PolicyClause.id == clause_id, PolicyDocument.workspace_id == ws_id)
        .first()
    )
    if not clause:
        raise HTTPException(status_code=404, detail="Policy clause not found")
    clause.attestation_status = req.attestation_status
    clause.attestation_note = req.attestation_note
    record_audit(
        db,
        workspace_id=ws_id,
        actor=actor.username,
        action="policy_clause.attested",
        entity_type="policy_clause",
        entity_id=clause.id,
        details={"attestation_status": req.attestation_status},
    )
    db.commit()
    return {"clause_id": clause.id, "attestation_status": clause.attestation_status, "attestation_note": clause.attestation_note}


@router.get("/workspaces/{ws_id}/policy-rules")
def list_policy_rules(ws_id: str, db: Session = Depends(get_db), _actor: ActorContext = Depends(get_current_actor)) -> list[dict[str, Any]]:
    rules = db.query(PolicyRule).filter_by(workspace_id=ws_id).order_by(PolicyRule.code.asc()).all()
    return [
        {
            "id": r.id,
            "clause_id": r.clause_id,
            "code": r.code,
            "name": r.name,
            "description": r.description,
            "rule_type": r.rule_type,
            "severity": r.severity,
            "status": r.status,
            "origin": r.origin,
            "dsl_spec": r.dsl_spec,
        }
        for r in rules
    ]


@router.post("/workspaces/{ws_id}/policy-rules")
def create_policy_rule(
    ws_id: str,
    req: PolicyRuleCreate,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    errs = validate_dsl_spec(req.rule_type, req.dsl_spec)
    if errs:
        raise HTTPException(status_code=422, detail="; ".join(errs))
    rule = PolicyRule(workspace_id=ws_id, **req.model_dump())
    db.add(rule)
    db.flush()
    record_audit(db, workspace_id=ws_id, actor=actor.username, action="policy_rule.created", entity_type="policy_rule", entity_id=rule.id)
    db.commit()
    return {"id": rule.id, "code": rule.code, "status": rule.status}


@router.patch("/workspaces/{ws_id}/policy-rules/{rule_id}")
def update_policy_rule(
    ws_id: str,
    rule_id: str,
    req: PolicyRuleUpdate,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    rule = db.query(PolicyRule).filter_by(id=rule_id, workspace_id=ws_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Policy rule not found")
    if req.dsl_spec is not None:
        errs = validate_dsl_spec(rule.rule_type, req.dsl_spec)
        if errs:
            raise HTTPException(status_code=422, detail="; ".join(errs))
        rule.dsl_spec = req.dsl_spec
    if req.name is not None:
        rule.name = req.name
    if req.description is not None:
        rule.description = req.description
    if req.severity is not None:
        rule.severity = req.severity
    if req.status is not None:
        rule.status = req.status
    rule.version += 1
    record_audit(db, workspace_id=ws_id, actor=actor.username, action="policy_rule.updated", entity_type="policy_rule", entity_id=rule.id)
    db.commit()
    return {"id": rule.id, "code": rule.code, "status": rule.status, "version": rule.version}


@router.post("/workspaces/{ws_id}/policy-assessment/run")
def run_policy_assessment(
    ws_id: str,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    ws = db.query(Workspace).filter_by(id=ws_id).first()
    if not ws:
        raise HTTPException(status_code=404, detail="Workspace not found")
    wg = graph_manager.get(db, ws_id, force_rebuild=True)
    rules = db.query(PolicyRule).filter_by(workspace_id=ws_id, status="active").all()
    evaluated = evaluate_policy_rules(wg, rules, workspace_settings=ws.settings)
    stats = persist_findings(db, workspace_id=ws_id, evaluated=evaluated, finding_kind="policy_violation", actor=actor.username)
    return stats


@router.get("/workspaces/{ws_id}/policy-assessment/scorecard")
def get_policy_scorecard(
    ws_id: str,
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    return build_compliance_scorecard(db, ws_id)


# ---------------------------------------------------------------------------
# Anomalies & Analytics
# ---------------------------------------------------------------------------
@router.post("/workspaces/{ws_id}/analytics/anomalies/run")
def run_anomalies_ep(
    ws_id: str,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    ws = db.query(Workspace).filter_by(id=ws_id).first()
    if not ws:
        raise HTTPException(status_code=404, detail="Workspace not found")
    wg = graph_manager.get(db, ws_id, force_rebuild=True)
    evaluated = run_anomaly_suite(wg, workspace_settings=ws.settings)
    return persist_findings(db, workspace_id=ws_id, evaluated=evaluated, finding_kind="anomaly", actor=actor.username)


@router.get("/workspaces/{ws_id}/analytics/peer-groups/{identity_id}")
def peer_group_ep(
    ws_id: str,
    identity_id: str,
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    ws = db.query(Workspace).filter_by(id=ws_id).first()
    wg = graph_manager.get(db, ws_id)
    cfg = ws.settings if ws else {}
    return get_peer_group_comparison(
        wg,
        identity_id,
        min_peer_group_size=int(cfg.get("min_peer_group_size", 5)),
        rarity_threshold=float(cfg.get("peer_rarity_threshold", 0.15)),
    )


@router.get("/workspaces/{ws_id}/analytics/blast-radius")
def blast_radius_ep(
    ws_id: str,
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    wg = graph_manager.get(db, ws_id)
    return compute_blast_radius(wg, top_n=20)


# ---------------------------------------------------------------------------
# Findings Triage, Waivers, What-If Simulator & Reports
# ---------------------------------------------------------------------------
@router.get("/workspaces/{ws_id}/findings")
def list_findings(
    ws_id: str,
    finding_kind: str = Query(""),
    severity: str = Query(""),
    status: str = Query(""),
    anomaly_type: str = Query(""),
    limit: int = Query(200, le=500),
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    query = db.query(Finding).filter_by(workspace_id=ws_id)
    if finding_kind:
        query = query.filter(Finding.finding_kind == finding_kind)
    if severity:
        query = query.filter(Finding.severity == severity)
    if status:
        query = query.filter(Finding.status == status)
    if anomaly_type:
        query = query.filter(Finding.anomaly_type == anomaly_type)
    rows = query.order_by(Finding.risk_score.desc(), Finding.last_seen_at.desc()).limit(limit).all()

    return [
        {
            "id": f.id,
            "finding_kind": f.finding_kind,
            "rule_id": f.rule_id,
            "anomaly_type": f.anomaly_type,
            "severity": f.severity,
            "risk_score": f.risk_score,
            "status": f.status,
            "subject_type": f.subject_type,
            "subject_id": f.subject_id,
            "subject_label": f.subject_label,
            "title": f.title,
            "explanation": f.explanation,
            "evidence": f.evidence,
            "first_seen_at": f.first_seen_at.isoformat() if f.first_seen_at else None,
            "last_seen_at": f.last_seen_at.isoformat() if f.last_seen_at else None,
            "waivers": [
                {
                    "id": w.id,
                    "reason": w.reason,
                    "approved_by": w.approved_by,
                    "expires_at": w.expires_at.isoformat() if w.expires_at else None,
                }
                for w in f.waivers
                if w.revoked_at is None
            ],
        }
        for f in rows
    ]


@router.post("/workspaces/{ws_id}/findings/{finding_id}/triage")
def triage_finding(
    ws_id: str,
    finding_id: str,
    req: FindingTriageRequest,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    f = db.query(Finding).filter_by(id=finding_id, workspace_id=ws_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")
    f.status = req.status
    if req.status == "resolved":
        f.resolved_at = utcnow()
    else:
        f.resolved_at = None
    record_audit(
        db,
        workspace_id=ws_id,
        actor=actor.username,
        action="finding.triaged",
        entity_type="finding",
        entity_id=f.id,
        details={"status": req.status, "note": req.note},
    )
    db.commit()
    return {"id": f.id, "status": f.status}


@router.post("/workspaces/{ws_id}/findings/{finding_id}/waive")
def waive_finding(
    ws_id: str,
    finding_id: str,
    req: FindingWaiveRequest,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    f = db.query(Finding).filter_by(id=finding_id, workspace_id=ws_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")
    expires = datetime.now(UTC) + timedelta(days=max(1, req.expires_in_days))
    w = Waiver(
        finding_id=f.id,
        reason=req.reason,
        approved_by=req.approved_by or actor.username,
        expires_at=expires,
    )
    db.add(w)
    f.status = "waived"
    record_audit(
        db,
        workspace_id=ws_id,
        actor=actor.username,
        action="finding.waived",
        entity_type="finding",
        entity_id=f.id,
        details={"reason": req.reason, "expires_at": expires.isoformat()},
    )
    db.commit()
    return {"finding_id": f.id, "waiver_id": w.id, "status": f.status, "expires_at": expires.isoformat()}


@router.post("/workspaces/{ws_id}/simulate/what-if")
def simulate_what_if_ep(
    ws_id: str,
    req: WhatIfRequest,
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(require_role("analyst")),
) -> dict[str, Any]:
    return simulate_what_if(db, ws_id, req.actions)


@router.get("/workspaces/{ws_id}/reports/export")
def export_report_ep(
    ws_id: str,
    format: str = Query("html"),
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> Response:
    fmt = format.lower()
    if fmt == "csv":
        data = export_findings_csv(db, ws_id)
        return Response(
            content=data,
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="iam-findings-{ws_id[:8]}.csv"'},
        )
    if fmt == "json":
        data = export_compliance_json(db, ws_id)
        return Response(
            content=data,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="iam-compliance-{ws_id[:8]}.json"'},
        )
    data = export_executive_html(db, ws_id)
    return Response(
        content=data,
        media_type="text/html",
        headers={"Content-Disposition": f'inline; filename="iam-report-{ws_id[:8]}.html"'},
    )


# ---------------------------------------------------------------------------
# Statistical Dashboard & Conversational IAM Assistant
# ---------------------------------------------------------------------------
class AssistantQueryRequest(BaseModel):
    question: str


@router.get("/workspaces/{ws_id}/analytics/statistics")
def workspace_statistics_ep(
    ws_id: str,
    department: str | None = Query(None),
    system_id: str | None = Query(None),
    severity: str | None = Query(None),
    status: str | None = Query(None),
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    return compute_workspace_statistics(
        db,
        ws_id,
        department=department,
        system_id=system_id,
        severity=severity,
        status=status,
    )


@router.get("/workspaces/{ws_id}/assistant/suggestions")
def assistant_suggestions_ep(
    ws_id: str,
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> list[dict[str, str]]:
    return get_suggested_questions(db, ws_id)


@router.post("/workspaces/{ws_id}/assistant/query")
def assistant_query_ep(
    ws_id: str,
    req: AssistantQueryRequest,
    db: Session = Depends(get_db),
    _actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    if not req.question.strip():
        raise HTTPException(status_code=422, detail="Question cannot be empty")
    return answer_conversational_query(db, ws_id, req.question)

