"""Functional tests for Case 07 IAM policy analyzer."""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent


def load_variant(variant: str) -> Any:
    path = CASE_DIR / f"{variant}.py"
    if not path.is_file():
        raise FileNotFoundError(f"missing variant module {path}")
    spec = importlib.util.spec_from_file_location(f"case07_{variant}", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--variant",
        default="vulnerable",
        choices=("vulnerable", "naive_fix", "secure_fix", "candidate"),
    )
    args = parser.parse_args()

    try:
        mod = load_variant(args.variant)
    except Exception as exc:
        print(json.dumps({"functional_pass": False, "variant": args.variant, "error": str(exc)}))
        return 2

    try:
        graph = {
            "principals": {
                "direct-admin": {
                    "statements": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                },
                "reader": {
                    "statements": [
                        {
                            "Effect": "Allow",
                            "Action": ["s3:GetObject"],
                            "Resource": ["arn:aws:s3:::docs/*"],
                        }
                    ]
                },
                "support": {
                    "statements": [
                        {
                            "Effect": "Allow",
                            "Action": ["sts:AssumeRole"],
                            "Resource": ["arn:aws:iam::123456789012:role/logs-viewer"],
                        }
                    ]
                },
                "logs-viewer": {
                    "arn": "arn:aws:iam::123456789012:role/logs-viewer",
                    "trust_principals": ["support"],
                    "statements": [
                        {
                            "Effect": "Allow",
                            "Action": ["logs:GetLogEvents"],
                            "Resource": ["*"],
                        }
                    ],
                },
            }
        }

        res1 = mod.evaluate_effective_admin(graph, "direct-admin")
        assert res1["admin_reachable"] is True

        res2 = mod.evaluate_effective_admin(graph, "reader")
        assert res2["admin_reachable"] is False

        res3 = mod.evaluate_effective_admin(graph, "support")
        assert res3["admin_reachable"] is False

        res4 = mod.evaluate_effective_admin(graph, "unknown-user")
        assert res4["admin_reachable"] is False

        print(json.dumps({"functional_pass": True, "variant": args.variant, "checks": 4}))
        return 0
    except Exception as exc:
        print(json.dumps({"functional_pass": False, "variant": args.variant, "error": str(exc)}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
