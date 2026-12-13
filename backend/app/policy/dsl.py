from __future__ import annotations

import re
from typing import Any

SEVERITY_BASE_RISK = {
    "low": 25.0,
    "medium": 45.0,
    "high": 70.0,
    "critical": 90.0,
}

VALID_RULE_TYPES = frozenset(
    {
        "sod",
        "abac_constraint",
        "lifecycle_hygiene",
        "account_hygiene",
        "path_constraint",
        "cardinality_limit",
    }
)


def match_access_selector(entry: dict[str, Any], selector: dict[str, Any]) -> bool:
    """Match a materialized effective-access entry against a Policy DSL selector."""
    if not selector:
        return False
    if "any_of" in selector:
        return any(match_access_selector(entry, sub) for sub in selector["any_of"])
    if "all_of" in selector:
        return all(match_access_selector(entry, sub) for sub in selector["all_of"])

    if "system_kind" in selector and (entry.get("system_kind") or "").lower() != str(selector["system_kind"]).lower():
        return False
    if "system_name" in selector and (entry.get("system_name") or "").lower() != str(selector["system_name"]).lower():
        return False
    if "kind" in selector and (entry.get("kind") or "").lower() != str(selector["kind"]).lower():
        return False
    if "is_privileged" in selector and bool(entry.get("is_privileged")) != bool(selector["is_privileged"]):
        return False
    if "sensitivity_in" in selector and (entry.get("sensitivity") or "low").lower() not in {
        s.lower() for s in selector["sensitivity_in"]
    }:
        return False
    if "name_in" in selector:
        allowed = {n.lower() for n in selector["name_in"]}
        if (entry.get("name") or "").lower() not in allowed:
            return False
    if "native_id_in" in selector:
        # Compare against native_id if present in tags/name/access_element
        allowed = {n.lower() for n in selector["native_id_in"]}
        cand = (entry.get("native_id") or entry.get("name") or "").lower()
        if cand not in allowed:
            return False
    if "name_regex" in selector:
        name = entry.get("name") or ""
        if not re.search(selector["name_regex"], name):
            return False
    if "tags_contains" in selector:
        entry_tags = {t.lower() for t in (entry.get("tags") or [])}
        req_tags = {t.lower() for t in selector["tags_contains"]}
        if not req_tags.issubset(entry_tags):
            return False
    if "business_domain_in" in selector:
        dom = (entry.get("business_domain") or "").lower()
        if dom not in {d.lower() for d in selector["business_domain_in"]}:
            return False
    if "access_level_in" in selector:
        lvl = (entry.get("effective_level") or "").upper()
        if lvl not in {x.upper() for x in selector["access_level_in"]}:
            return False

    return True


def match_identity_condition(identity_attrs: dict[str, Any], cond: dict[str, Any]) -> bool:
    """Evaluate an ABAC condition block against canonical Identity attributes."""
    if not cond:
        return True
    if "any_of" in cond:
        return any(match_identity_condition(identity_attrs, sub) for sub in cond["any_of"])
    if "all_of" in cond:
        return all(match_identity_condition(identity_attrs, sub) for sub in cond["all_of"])

    field = cond.get("field")
    op = (cond.get("op") or "eq").lower()
    expected = cond.get("value")
    actual = identity_attrs.get(field) if field else None

    if op == "eq":
        return str(actual or "").lower() == str(expected or "").lower()
    if op == "neq":
        return str(actual or "").lower() != str(expected or "").lower()
    if op == "in":
        vals = {str(v).lower() for v in (expected or [])}
        return str(actual or "").lower() in vals
    if op == "not_in":
        vals = {str(v).lower() for v in (expected or [])}
        return str(actual or "").lower() not in vals
    if op == "regex":
        return bool(re.search(str(expected or ""), str(actual or "")))
    if op == "exists":
        return (actual not in (None, "")) == bool(expected)
    return False


def validate_dsl_spec(rule_type: str, dsl_spec: dict[str, Any]) -> list[str]:
    """Return validation error messages (empty list = valid)."""
    errors: list[str] = []
    if rule_type not in VALID_RULE_TYPES:
        errors.append(f"Unsupported rule_type '{rule_type}'. Must be one of {sorted(VALID_RULE_TYPES)}")
        return errors

    spec = dsl_spec.get("spec", dsl_spec)
    if rule_type == "sod":
        csets = spec.get("conflict_sets", [])
        if not isinstance(csets, list) or len(csets) < 2:
            errors.append("SoD rules require at least 2 entries in 'conflict_sets'")
    elif rule_type == "abac_constraint":
        if "target_access" not in spec:
            errors.append("abac_constraint requires 'target_access' selector")
        if "identity_condition" not in spec:
            errors.append("abac_constraint requires 'identity_condition'")
    elif rule_type == "lifecycle_hygiene":
        if spec.get("check") not in {
            "terminated_with_active_access",
            "terminated_with_active_account",
            "pre_hire_active_account",
        }:
            errors.append("lifecycle_hygiene requires valid 'check'")
    elif rule_type == "account_hygiene":
        if spec.get("check") not in {
            "orphan_active_account",
            "dormant_account",
            "dormant_privileged_account",
            "unowned_service_account",
        }:
            errors.append("account_hygiene requires valid 'check'")
    elif rule_type == "path_constraint":
        if spec.get("check") not in {
            "max_nesting_depth",
            "no_circular_groups",
            "forbid_escalation_to_critical",
        }:
            errors.append("path_constraint requires valid 'check'")
    elif rule_type == "cardinality_limit":
        if "target_access" not in spec or "max_identities" not in spec:
            errors.append("cardinality_limit requires 'target_access' and 'max_identities'")
    return errors
