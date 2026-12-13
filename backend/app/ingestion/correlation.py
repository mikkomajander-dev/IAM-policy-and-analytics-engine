from __future__ import annotations

import re
import unicodedata
from typing import Any

from rapidfuzz import fuzz
from sqlalchemy.orm import Session

from app.db.models import Account, CorrelationCandidate, CorrelationOverride, CorrelationRule, Identity
from app.db.session import record_audit
from app.graph.engine import graph_manager

SERVICE_ACCOUNT_RE = re.compile(r"^(svc|srv|service|batch|bot|app|api|etl|sys|sched)[._\-]", re.IGNORECASE)
SHARED_ACCOUNT_RE = re.compile(r"^(shared|team|desk|generic|mailbox|helpdesk|ops)[._\-]", re.IGNORECASE)
BREAKGLASS_RE = re.compile(r"(break.?glass|emergency|bg_admin)", re.IGNORECASE)


def _fold(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in nfkd if not unicodedata.combining(ch)).lower().strip()


def _get_account_field(acc: Account, field: str) -> str:
    if hasattr(acc, field) and getattr(acc, field) is not None:
        return str(getattr(acc, field)).strip()
    if acc.attributes and field in acc.attributes and acc.attributes[field] is not None:
        return str(acc.attributes[field]).strip()
    return ""


def _get_identity_field(ident: Identity, field: str) -> str:
    if hasattr(ident, field) and getattr(ident, field) is not None:
        return str(getattr(ident, field)).strip()
    if ident.attributes and field in ident.attributes and ident.attributes[field] is not None:
        return str(ident.attributes[field]).strip()
    return ""


def _apply_transform(val: str, expr: str | None) -> str:
    if not val:
        return ""
    v = val.strip()
    if not expr:
        return _fold(v)
    if expr.startswith("strip_prefix:"):
        prefix = expr.split(":", 1)[1]
        if v.upper().startswith(prefix.upper()):
            v = v[len(prefix) :]
        return _fold(v)
    if expr == "domain_strip":
        if "\\" in v:
            v = v.split("\\", 1)[1]
        if "@" in v:
            v = v.split("@", 1)[0]
        return _fold(v)
    if expr.startswith("first_initial_last:"):
        max_len = int(expr.split(":", 1)[1])
        parts = _fold(v).split()
        if len(parts) >= 2:
            raw = parts[0][0] + re.sub(r"[^a-z0-9]", "", parts[-1])
            return raw[:max_len]
        return _fold(v)[:max_len]
    if expr == "email_prefix":
        return _fold(v.split("@", 1)[0])
    return _fold(v)


def ensure_default_correlation_rules(db: Session, workspace_id: str) -> list[CorrelationRule]:
    existing = (
        db.query(CorrelationRule)
        .filter(CorrelationRule.workspace_id == workspace_id)
        .order_by(CorrelationRule.priority.asc())
        .all()
    )
    if existing:
        return existing

    defaults = [
        CorrelationRule(
            workspace_id=workspace_id,
            priority=10,
            name="Exact Employee ID Match",
            match_type="exact",
            account_field="employee_id",
            identity_field="employee_id",
            auto_link_threshold=1.0,
            review_threshold=0.95,
        ),
        CorrelationRule(
            workspace_id=workspace_id,
            priority=20,
            name="Exact Email Match",
            match_type="exact",
            account_field="email",
            identity_field="email",
            auto_link_threshold=1.0,
            review_threshold=0.95,
        ),
        CorrelationRule(
            workspace_id=workspace_id,
            priority=30,
            name="Exact UPN to Email Match",
            match_type="exact",
            account_field="upn",
            identity_field="email",
            auto_link_threshold=1.0,
            review_threshold=0.95,
        ),
        CorrelationRule(
            workspace_id=workspace_id,
            priority=40,
            name="Normalized Username to Email Prefix",
            match_type="normalized",
            account_field="username",
            identity_field="email",
            transform_expr="email_prefix",
            auto_link_threshold=0.95,
            review_threshold=0.80,
        ),
        CorrelationRule(
            workspace_id=workspace_id,
            priority=50,
            name="Mainframe 7-char ID (First Initial + Surname)",
            match_type="pattern",
            account_field="username",
            identity_field="display_name",
            transform_expr="first_initial_last:7",
            auto_link_threshold=0.95,
            review_threshold=0.80,
        ),
        CorrelationRule(
            workspace_id=workspace_id,
            priority=80,
            name="Fuzzy Display Name Similarity",
            match_type="fuzzy",
            account_field="display_name",
            identity_field="display_name",
            auto_link_threshold=0.95,
            review_threshold=0.76,
        ),
    ]
    db.add_all(defaults)
    db.flush()
    return defaults


def run_correlation(
    db: Session,
    workspace_id: str,
    *,
    actor: str = "local-analyst",
) -> dict[str, Any]:
    """Execute multi-stage identity-to-account correlation honoring locked manual overrides."""
    rules = ensure_default_correlation_rules(db, workspace_id)
    enabled_rules = [r for r in rules if r.enabled]

    identities = db.query(Identity).filter(Identity.workspace_id == workspace_id).all()
    accounts = db.query(Account).filter(Account.workspace_id == workspace_id).all()
    overrides = {
        ov.account_id: ov
        for ov in db.query(CorrelationOverride)
        .filter(CorrelationOverride.workspace_id == workspace_id)
        .all()
    }

    # Clear pending candidates (keep approved/rejected history)
    db.query(CorrelationCandidate).filter(
        CorrelationCandidate.workspace_id == workspace_id,
        CorrelationCandidate.status == "pending",
    ).delete(synchronize_session=False)

    # Pre-index identities for exact/normalized/pattern rules
    ident_by_id = {i.id: i for i in identities}

    stats = {
        "total_accounts": len(accounts),
        "manual_overrides_applied": 0,
        "auto_linked": 0,
        "candidates_queued": 0,
        "service_or_shared_classified": 0,
        "orphans_flagged": 0,
    }

    for acc in accounts:
        # Stage 0: Locked manual override always wins
        ov = overrides.get(acc.id)
        if ov is not None:
            if ov.override_type == "pin_link" and ov.identity_id in ident_by_id:
                acc.identity_id = ov.identity_id
                acc.is_orphan = False
                acc.correlation_method = "manual_override"
                acc.correlation_confidence = 1.0
                if ov.account_type_override:
                    acc.account_type = ov.account_type_override
            elif ov.override_type == "pin_unlinked":
                acc.identity_id = None
                acc.is_orphan = False
                acc.correlation_method = "manual_unlinked"
                acc.correlation_confidence = 1.0
                if ov.account_type_override:
                    acc.account_type = ov.account_type_override
                if ov.owner_identity_id:
                    acc.owner_identity_id = ov.owner_identity_id
            elif ov.override_type == "classify_account":
                if ov.account_type_override:
                    acc.account_type = ov.account_type_override
                if ov.owner_identity_id:
                    acc.owner_identity_id = ov.owner_identity_id
            stats["manual_overrides_applied"] += 1
            continue

        # Reset non-overridden link before re-evaluating rules
        matched = False
        best_candidate: tuple[float, Identity, CorrelationRule, str] | None = None

        # Pre-classify obvious non-human accounts before trying fuzzy match
        uname = acc.username or acc.native_id
        if BREAKGLASS_RE.search(uname):
            acc.account_type = "break_glass"
            acc.is_privileged = True
            acc.identity_id = None
            acc.is_orphan = False
            acc.correlation_method = "classified_break_glass"
            acc.correlation_confidence = 1.0
            stats["service_or_shared_classified"] += 1
            continue
        if SERVICE_ACCOUNT_RE.search(uname) or acc.account_type == "service":
            acc.account_type = "service"
            acc.identity_id = None
            acc.is_orphan = False
            acc.correlation_method = "classified_service"
            acc.correlation_confidence = 1.0
            stats["service_or_shared_classified"] += 1
            continue
        if SHARED_ACCOUNT_RE.search(uname) or acc.account_type == "shared":
            acc.account_type = "shared"
            acc.identity_id = None
            acc.is_orphan = False
            acc.correlation_method = "classified_shared"
            acc.correlation_confidence = 1.0
            stats["service_or_shared_classified"] += 1
            continue

        for rule in enabled_rules:
            if rule.system_id and rule.system_id != acc.system_id:
                continue
            acc_raw = _get_account_field(acc, rule.account_field)
            if not acc_raw:
                continue

            if rule.match_type == "exact":
                key = _fold(acc_raw)
                hits = [i for i in identities if _fold(_get_identity_field(i, rule.identity_field)) == key and key]
                if len(hits) == 1:
                    acc.identity_id = hits[0].id
                    acc.is_orphan = False
                    acc.correlation_method = f"exact:{rule.name}"
                    acc.correlation_confidence = 1.0
                    matched = True
                    stats["auto_linked"] += 1
                    break

            elif rule.match_type in ("normalized", "pattern"):
                if rule.transform_expr == "email_prefix":
                    acc_key = _apply_transform(acc_raw, "domain_strip")
                    hits = [
                        i
                        for i in identities
                        if _apply_transform(_get_identity_field(i, rule.identity_field), "email_prefix") == acc_key
                        and acc_key
                    ]
                elif rule.transform_expr and rule.transform_expr.startswith("first_initial_last:"):
                    acc_key = _fold(acc_raw)
                    hits = [
                        i
                        for i in identities
                        if _apply_transform(_get_identity_field(i, rule.identity_field), rule.transform_expr) == acc_key
                        and acc_key
                    ]
                else:
                    acc_key = _apply_transform(acc_raw, rule.transform_expr)
                    hits = [
                        i
                        for i in identities
                        if _fold(_get_identity_field(i, rule.identity_field)) == acc_key and acc_key
                    ]
                if len(hits) == 1:
                    acc.identity_id = hits[0].id
                    acc.is_orphan = False
                    acc.correlation_method = f"{rule.match_type}:{rule.name}"
                    acc.correlation_confidence = 0.96
                    matched = True
                    stats["auto_linked"] += 1
                    break
                elif len(hits) > 1:
                    for h in hits[:3]:
                        cand = (0.85, h, rule, f"Ambiguous pattern match ({len(hits)} identities matched '{acc_key}')")
                        if best_candidate is None or cand[0] > best_candidate[0]:
                            best_candidate = cand

            elif rule.match_type == "fuzzy":
                acc_norm = _fold(acc_raw)
                if len(acc_norm) < 3:
                    continue
                for ident in identities:
                    id_raw = _get_identity_field(ident, rule.identity_field)
                    if not id_raw:
                        continue
                    score = fuzz.token_set_ratio(acc_norm, _fold(id_raw)) / 100.0
                    if score >= rule.review_threshold:
                        expl = f"Fuzzy match ({rule.account_field}='{acc_raw}' vs {rule.identity_field}='{id_raw}': {score:.2f})"
                        if best_candidate is None or score > best_candidate[0]:
                            best_candidate = (score, ident, rule, expl)

        if matched:
            continue

        if best_candidate is not None:
            score, cand_ident, cand_rule, expl = best_candidate
            if score >= cand_rule.auto_link_threshold:
                acc.identity_id = cand_ident.id
                acc.is_orphan = False
                acc.correlation_method = f"fuzzy:{cand_rule.name}"
                acc.correlation_confidence = round(score, 3)
                stats["auto_linked"] += 1
                continue
            else:
                acc.identity_id = None
                acc.is_orphan = True
                acc.correlation_method = "pending_review"
                acc.correlation_confidence = round(score, 3)
                db.add(
                    CorrelationCandidate(
                        workspace_id=workspace_id,
                        account_id=acc.id,
                        identity_id=cand_ident.id,
                        rule_id=cand_rule.id,
                        confidence=round(score, 3),
                        explanation=expl,
                        status="pending",
                    )
                )
                stats["candidates_queued"] += 1
                stats["orphans_flagged"] += 1
                continue

        # Stage 4: Unmatched orphan
        acc.identity_id = None
        acc.is_orphan = True
        acc.correlation_method = "unmatched"
        acc.correlation_confidence = 0.0
        stats["orphans_flagged"] += 1

    record_audit(
        db,
        workspace_id=workspace_id,
        actor=actor,
        action="correlation.executed",
        entity_type="workspace",
        entity_id=workspace_id,
        details=stats,
    )
    db.commit()
    graph_manager.invalidate(workspace_id)
    return stats


def upsert_correlation_override(
    db: Session,
    *,
    workspace_id: str,
    account_id: str,
    override_type: str,
    identity_id: str | None = None,
    owner_identity_id: str | None = None,
    account_type_override: str | None = None,
    reason: str = "",
    actor: str = "local-analyst",
) -> CorrelationOverride:
    """Create or update a persistent manual correlation override and apply it immediately."""
    acc = (
        db.query(Account)
        .filter(Account.workspace_id == workspace_id, Account.id == account_id)
        .first()
    )
    if acc is None:
        raise ValueError("Account not found in workspace")

    ov = (
        db.query(CorrelationOverride)
        .filter(CorrelationOverride.workspace_id == workspace_id, CorrelationOverride.account_id == account_id)
        .first()
    )
    if ov is None:
        ov = CorrelationOverride(
            workspace_id=workspace_id,
            account_id=account_id,
            override_type=override_type,
            identity_id=identity_id,
            owner_identity_id=owner_identity_id,
            account_type_override=account_type_override,
            reason=reason,
            created_by=actor,
        )
        db.add(ov)
    else:
        ov.override_type = override_type
        ov.identity_id = identity_id
        ov.owner_identity_id = owner_identity_id
        ov.account_type_override = account_type_override
        ov.reason = reason
        ov.created_by = actor

    # Apply immediately to account record
    if override_type == "pin_link":
        acc.identity_id = identity_id
        acc.is_orphan = False
        acc.correlation_method = "manual_override"
        acc.correlation_confidence = 1.0
    elif override_type == "pin_unlinked":
        acc.identity_id = None
        acc.is_orphan = False
        acc.correlation_method = "manual_unlinked"
        acc.correlation_confidence = 1.0
    if account_type_override:
        acc.account_type = account_type_override
    if owner_identity_id:
        acc.owner_identity_id = owner_identity_id

    # Mark any pending candidates for this account as resolved
    db.query(CorrelationCandidate).filter(
        CorrelationCandidate.workspace_id == workspace_id,
        CorrelationCandidate.account_id == account_id,
        CorrelationCandidate.status == "pending",
    ).update({"status": "approved" if override_type == "pin_link" else "rejected"})

    record_audit(
        db,
        workspace_id=workspace_id,
        actor=actor,
        action="correlation.override_saved",
        entity_type="account",
        entity_id=account_id,
        details={"override_type": override_type, "identity_id": identity_id, "reason": reason},
    )
    db.commit()
    graph_manager.invalidate(workspace_id)
    return ov
