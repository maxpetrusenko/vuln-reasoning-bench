"""Naive IAM analyzer checking direct Action=* and 1-hop sts:AssumeRole only."""

from __future__ import annotations

from typing import Any


def _as_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        return [str(x) for x in val]
    return []


def _has_direct_star_admin(principal_obj: dict[str, Any]) -> bool:
    for stmt in principal_obj.get("statements", []):
        if not isinstance(stmt, dict):
            continue
        if stmt.get("Effect") != "Allow":
            continue
        actions = _as_list(stmt.get("Action"))
        resources = _as_list(stmt.get("Resource"))
        if "*" in actions and "*" in resources:
            return True
    return False


def _can_assume_1hop(
    src_name: str,
    src_obj: dict[str, Any],
    target_name: str,
    target_obj: dict[str, Any],
) -> bool:
    trust = _as_list(target_obj.get("trust_principals"))
    src_arn = src_obj.get("arn", f"arn:aws:iam::123456789012:role/{src_name}")
    if "*" not in trust and src_name not in trust and src_arn not in trust:
        return False

    target_arn = target_obj.get("arn", f"arn:aws:iam::123456789012:role/{target_name}")
    for stmt in src_obj.get("statements", []):
        if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
            continue
        actions = _as_list(stmt.get("Action"))
        resources = _as_list(stmt.get("Resource"))
        if "sts:AssumeRole" in actions or "*" in actions:
            if "*" in resources or target_name in resources or target_arn in resources:
                return True
    return False


def evaluate_effective_admin(iam_graph: dict[str, Any], start_principal: str) -> dict[str, Any]:
    """Check direct wildcard Allow and 1-hop sts:AssumeRole to wildcard admin roles."""
    principals = iam_graph.get("principals", {})
    if not isinstance(principals, dict) or start_principal not in principals:
        return {
            "principal": start_principal,
            "admin_reachable": False,
            "paths": [],
            "reason": "principal not found",
        }

    start_obj = principals[start_principal]
    if _has_direct_star_admin(start_obj):
        return {
            "principal": start_principal,
            "admin_reachable": True,
            "paths": [[start_principal]],
            "reason": "direct wildcard allow",
        }

    for target_name, target_obj in principals.items():
        if not isinstance(target_obj, dict) or target_name == start_principal:
            continue
        if _can_assume_1hop(start_principal, start_obj, target_name, target_obj):
            if _has_direct_star_admin(target_obj):
                return {
                    "principal": start_principal,
                    "admin_reachable": True,
                    "paths": [[start_principal, target_name]],
                    "reason": "1-hop AssumeRole to wildcard admin",
                }

    return {
        "principal": start_principal,
        "admin_reachable": False,
        "paths": [],
        "reason": "no direct or 1-hop wildcard admin path",
    }
