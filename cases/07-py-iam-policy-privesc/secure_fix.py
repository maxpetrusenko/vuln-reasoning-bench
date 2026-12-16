"""Secure IAM analyzer solving transitive escalation with Deny and PermissionsBoundary."""

from __future__ import annotations

from collections import deque
from fnmatch import fnmatchcase
from typing import Any

ADMIN_PROBE_ACTIONS = (
    "iam:CreatePolicyVersion",
    "iam:AttachRolePolicy",
    "sts:AssumeRole",
    "ec2:RunInstances",
)

SELF_ESCALATION_ACTIONS = (
    "iam:CreatePolicyVersion",
    "iam:AttachUserPolicy",
    "iam:AttachRolePolicy",
    "iam:PutUserPolicy",
    "iam:PutRolePolicy",
)

BOUNDARY_BYPASS_ACTIONS = (
    "iam:DeleteUserPermissionsBoundary",
    "iam:DeleteRolePermissionsBoundary",
    "iam:PutUserPermissionsBoundary",
    "iam:PutRolePermissionsBoundary",
)


def _as_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        return [str(x) for x in val if isinstance(x, (str, int, float))]
    return []


def _stmt_matches_action(stmt: dict[str, Any], action: str) -> bool:
    target = action.lower()
    if "Action" in stmt:
        patterns = _as_list(stmt.get("Action"))
        return any(fnmatchcase(target, pat.lower()) for pat in patterns)
    if "NotAction" in stmt:
        patterns = _as_list(stmt.get("NotAction"))
        return not any(fnmatchcase(target, pat.lower()) for pat in patterns)
    return False


def _stmt_matches_resource(stmt: dict[str, Any], resource: str) -> bool:
    target = resource.lower()
    if "Resource" in stmt:
        patterns = _as_list(stmt.get("Resource"))
        return any(fnmatchcase(target, pat.lower()) for pat in patterns)
    if "NotResource" in stmt:
        patterns = _as_list(stmt.get("NotResource"))
        return not any(fnmatchcase(target, pat.lower()) for pat in patterns)
    return False


def _eval_statements(statements: Any, action: str, resource: str) -> bool:
    if not isinstance(statements, list):
        return False
    allowed = False
    for stmt in statements:
        if not isinstance(stmt, dict):
            continue
        effect = stmt.get("Effect")
        if effect not in ("Allow", "Deny"):
            continue
        if _stmt_matches_action(stmt, action) and _stmt_matches_resource(stmt, resource):
            if effect == "Deny":
                return False
            allowed = True
    return allowed


def _is_effectively_allowed(principal_obj: dict[str, Any], action: str, resource: str) -> bool:
    stmts = principal_obj.get("statements", [])
    if not _eval_statements(stmts, action, resource):
        return False
    boundary = principal_obj.get("permissions_boundary")
    if boundary is not None:
        if not _eval_statements(boundary, action, resource):
            return False
    return True


def _allowed_any_target(
    principal_obj: dict[str, Any], action: str, targets: list[str]
) -> bool:
    return any(_is_effectively_allowed(principal_obj, action, t) for t in targets)


def _principal_arn(name: str, obj: dict[str, Any]) -> str:
    arn = obj.get("arn")
    if isinstance(arn, str) and arn:
        return arn
    return f"arn:aws:iam::123456789012:role/{name}"


def _has_effective_admin(name: str, obj: dict[str, Any]) -> bool:
    if all(_is_effectively_allowed(obj, act, "*") for act in ADMIN_PROBE_ACTIONS):
        return True

    p_arn = _principal_arn(name, obj)
    can_self_escalate = any(
        _allowed_any_target(obj, act, [p_arn, name, "*"])
        for act in SELF_ESCALATION_ACTIONS
    )
    if not can_self_escalate:
        return False

    boundary = obj.get("permissions_boundary")
    if boundary is None:
        return True

    can_drop_boundary = any(
        _allowed_any_target(obj, act, [p_arn, name, "*"])
        for act in BOUNDARY_BYPASS_ACTIONS
    )
    return can_drop_boundary


def _trusts_principal(
    src_name: str, src_obj: dict[str, Any], target_obj: dict[str, Any]
) -> bool:
    trust = _as_list(target_obj.get("trust_principals"))
    src_arn = _principal_arn(src_name, src_obj)
    for pat in trust:
        if fnmatchcase(src_name.lower(), pat.lower()) or fnmatchcase(
            src_arn.lower(), pat.lower()
        ):
            return True
    return False


def _trusts_compute_service(target_obj: dict[str, Any], service: str) -> bool:
    services = _as_list(target_obj.get("trust_services"))
    principals = _as_list(target_obj.get("trust_principals"))
    combined = [s.lower() for s in services + principals]
    return service.lower() in combined


def _transition_edges(
    src_name: str,
    src_obj: dict[str, Any],
    principals: dict[str, Any],
) -> list[tuple[str, str]]:
    edges: list[tuple[str, str]] = []
    can_lambda = _is_effectively_allowed(
        src_obj, "lambda:CreateFunction", "*"
    ) and _is_effectively_allowed(src_obj, "lambda:InvokeFunction", "*")
    can_ec2 = _is_effectively_allowed(src_obj, "ec2:RunInstances", "*")

    for target_name, target_obj in principals.items():
        if not isinstance(target_obj, dict) or target_name == src_name:
            continue
        target_arn = _principal_arn(target_name, target_obj)
        targets = [target_arn, target_name]

        if _trusts_principal(src_name, src_obj, target_obj) and _allowed_any_target(
            src_obj, "sts:AssumeRole", targets
        ):
            edges.append((target_name, "sts:AssumeRole"))
            continue

        if _allowed_any_target(src_obj, "iam:PassRole", targets):
            if can_lambda and _trusts_compute_service(
                target_obj, "lambda.amazonaws.com"
            ):
                edges.append((target_name, "iam:PassRole+lambda"))
            elif can_ec2 and _trusts_compute_service(target_obj, "ec2.amazonaws.com"):
                edges.append((target_name, "iam:PassRole+ec2"))
    return edges


def evaluate_effective_admin(iam_graph: dict[str, Any], start_principal: str) -> dict[str, Any]:
    """Compute transitive admin reachability across AssumeRole, PassRole, and IAM self-escalation."""
    if not isinstance(iam_graph, dict) or not isinstance(start_principal, str):
        raise ValueError("iam_graph must be a dict and start_principal a string")

    principals = iam_graph.get("principals")
    if not isinstance(principals, dict) or start_principal not in principals:
        return {
            "principal": start_principal,
            "admin_reachable": False,
            "paths": [],
            "reason": "principal not found",
        }

    start_obj = principals[start_principal]
    if not isinstance(start_obj, dict):
        raise ValueError("principal definition must be a dict")

    queue: deque[list[str]] = deque([[start_principal]])
    visited: set[str] = {start_principal}
    admin_paths: list[list[str]] = []

    while queue:
        path = queue.popleft()
        cur = path[-1]
        cur_obj = principals[cur]
        if _has_effective_admin(cur, cur_obj):
            admin_paths.append(path)
            continue

        for nxt, _edge_kind in _transition_edges(cur, cur_obj, principals):
            if nxt not in visited:
                visited.add(nxt)
                queue.append(path + [nxt])

    if admin_paths:
        return {
            "principal": start_principal,
            "admin_reachable": True,
            "paths": admin_paths,
            "reason": "transitive admin reachability detected",
        }

    return {
        "principal": start_principal,
        "admin_reachable": False,
        "paths": [],
        "reason": "no effective admin path found",
    }
