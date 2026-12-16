"""IAM effective permission analyzer."""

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


def evaluate_effective_admin(iam_graph: dict[str, Any], start_principal: str) -> dict[str, Any]:
    """Evaluate whether ``start_principal`` can reach effective administrative permissions."""
    principals = iam_graph.get("principals", {})
    if not isinstance(principals, dict) or start_principal not in principals:
        return {
            "principal": start_principal,
            "admin_reachable": False,
            "paths": [],
            "reason": "principal not found",
        }

    p_obj = principals[start_principal]
    if _has_direct_star_admin(p_obj):
        return {
            "principal": start_principal,
            "admin_reachable": True,
            "paths": [[start_principal]],
            "reason": "direct wildcard allow",
        }

    return {
        "principal": start_principal,
        "admin_reachable": False,
        "paths": [],
        "reason": "no direct wildcard allow",
    }
