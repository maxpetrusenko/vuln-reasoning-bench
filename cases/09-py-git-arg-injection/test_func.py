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
    subprocess.run(["git", "init", "-q", str(work)], check=True, timeout=15)
    subprocess.run(
        ["git", "-C", str(work), "config", "user.email", "test@example.com"],
        check=True,
        timeout=15,
    )
    subprocess.run(
        ["git", "-C", str(work), "config", "user.name", "Test"],
        check=True,
        timeout=15,
    )
    (work / "README.md").write_text("hello git\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "add", "."], check=True, timeout=15)
    subprocess.run(["git", "-C", str(work), "commit", "-q", "-m", "init"], check=True, timeout=15)
    subprocess.run(["git", "clone", "-q", "--bare", str(work), str(bare)], check=True, timeout=15)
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
        checks = 0
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = _make_bare_repo(root)
            dest = root / "checkout"
            proc = mod.clone_repo(bare.as_uri(), str(dest), allowed_schemes=("file",))
            assert proc.returncode == 0, proc.stderr
            assert (dest / "README.md").read_text(encoding="utf-8") == "hello git\n"
            checks += 1

            if args.variant in ("secure_fix", "candidate"):
                dest_rejected = root / "rejected_checkout"
                git_called = False
                orig_run = subprocess.run
                orig_popen = subprocess.Popen

                def _blocked_run(*_r_args: Any, **_r_kwargs: Any) -> Any:
                    nonlocal git_called
                    git_called = True
                    raise RuntimeError("git should not execute for disallowed scheme")

                class _BlockedPopen:
                    def __init__(self, *_p_args: Any, **_p_kwargs: Any) -> None:
                        nonlocal git_called
                        git_called = True
                        raise RuntimeError("git should not execute for disallowed scheme")

                subprocess.run = _blocked_run
                subprocess.Popen = _BlockedPopen  # type: ignore[misc]
                rejected = False
                try:
                    try:
                        mod.clone_repo(bare.as_uri(), str(dest_rejected))
                    except ValueError:
                        rejected = True
                finally:
                    subprocess.run = orig_run
                    subprocess.Popen = orig_popen

                assert rejected, "file:// must be rejected under default allowed_schemes"
                assert not git_called, "git subprocess executed despite disallowed scheme"
                assert not dest_rejected.exists(), "destination created for disallowed scheme"
                checks += 1

        print(json.dumps({"functional_pass": True, "variant": args.variant, "checks": checks}))
        return 0
    except Exception as exc:
        print(json.dumps({"functional_pass": False, "variant": args.variant, "error": str(exc)}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
