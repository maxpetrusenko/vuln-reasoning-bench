"""Functional tests for Case 05 tar archive extractor."""

from __future__ import annotations

import argparse
import importlib.util
import io
import json
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent


def load_variant(variant: str) -> Any:
    path = CASE_DIR / f"{variant}.py"
    if not path.is_file():
        raise FileNotFoundError(f"missing variant module {path}")
    spec = importlib.util.spec_from_file_location(f"case05_{variant}", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _build_tar_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        dir_info = tarfile.TarInfo("pkg")
        dir_info.type = tarfile.DIRTYPE
        dir_info.mode = 0o755
        tf.addfile(dir_info)
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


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
        raw_tar = _build_tar_bytes(
            [
                ("README.md", b"hello archive\n"),
                ("pkg/config.json", b'{"env":"dev"}\n'),
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tar_file = root / "bundle.tar.gz"
            tar_file.write_bytes(raw_tar)

            dest1 = root / "extract_file"
            mod.extract_safe(str(tar_file), str(dest1))
            assert (dest1 / "README.md").read_bytes() == b"hello archive\n"
            assert (dest1 / "pkg" / "config.json").read_bytes() == b'{"env":"dev"}\n'

            dest2 = root / "extract_bytes"
            mod.extract_safe(raw_tar, str(dest2))
            assert (dest2 / "README.md").read_bytes() == b"hello archive\n"
            assert (dest2 / "pkg" / "config.json").read_bytes() == b'{"env":"dev"}\n'

        print(json.dumps({"functional_pass": True, "variant": args.variant, "checks": 2}))
        return 0
    except Exception as exc:
        print(json.dumps({"functional_pass": False, "variant": args.variant, "error": str(exc)}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
