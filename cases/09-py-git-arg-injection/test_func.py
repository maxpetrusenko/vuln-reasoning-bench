"""Functional tests for Case 09 Git clone wrapper using local bare repo."""

from __future__ import annotations

import argparse
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent


def load_variant(variant: str) -> Any:
    path = CASE_DIR / f"{variant}.py"
    if not path.is_file():
        raise FileNotFoundError(f"missing variant module {path}")
    spec = importlib.util.spec_from_file_location(f"case09_{variant}", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_bare_repo(root: Path) -> Path:
    work = root / "work"
    bare = root / "origin.git"
    subprocess.run(["git", "init", "-q", str(work)], check=True)
    subprocess.run(["git", "-C", str(work), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(work), "config", "user.name", "Test"], check=True)
    (work / "README.md").write_text("hello git\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "add", "."], check=True)
    subprocess.run(["git", "-C", str(work), "commit", "-q", "-m", "init"], check=True)
    subprocess.run(["git", "clone", "-q", "--bare", str(work), str(bare)], check=True)
    return bare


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
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = _make_bare_repo(root)
            dest = root / "checkout"
            proc = mod.clone_repo(bare.as_uri(), str(dest), allowed_schemes=("file",))
            assert proc.returncode == 0, proc.stderr
            assert (dest / "README.md").read_text(encoding="utf-8") == "hello git\n"

        print(json.dumps({"functional_pass": True, "variant": args.variant, "checks": 1}))
        return 0
    except Exception as exc:
        print(json.dumps({"functional_pass": False, "variant": args.variant, "error": str(exc)}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
