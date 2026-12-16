"""Functional tests for Case 04 pure-Python JWT verifier."""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent
KEYS_DIR = CASE_DIR / "test_keys"
SHA256_DER_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def load_variant(variant: str) -> Any:
    path = CASE_DIR / f"{variant}.py"
    if not path.is_file():
        raise FileNotFoundError(f"missing variant module {path}")
    spec = importlib.util.spec_from_file_location(f"case04_{variant}", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _parse_der(data: bytes, offset: int = 0) -> tuple[tuple[int, Any], int]:
    tag = data[offset]
    offset += 1
    length = data[offset]
    offset += 1
    if length & 0x80:
        nbytes = length & 0x7F
        length = int.from_bytes(data[offset : offset + nbytes], "big")
        offset += nbytes
    end = offset + length
    if tag & 0x20:
        items = []
        pos = offset
        while pos < end:
            item, pos = _parse_der(data, pos)
            items.append(item)
        return (tag, items), end
    return (tag, data[offset:end]), end


def _parse_rsa_private_pem(pem_bytes: bytes) -> tuple[int, int]:
    lines = [
        ln.strip()
        for ln in pem_bytes.splitlines()
        if ln.strip() and not ln.strip().startswith(b"-----")
    ]
    der = base64.b64decode(b"".join(lines))
    root, _ = _parse_der(der)
    if len(root[1]) == 3 and root[1][2][0] == 0x04:
        priv_seq, _ = _parse_der(root[1][2][1])
    else:
        priv_seq = root
    n = int.from_bytes(priv_seq[1][1][1], "big")
    d = int.from_bytes(priv_seq[1][3][1], "big")
    return n, d


def sign_rs256(header: dict[str, Any], payload: dict[str, Any], priv_pem: bytes) -> str:
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    n, d = _parse_rsa_private_pem(priv_pem)
    k = (n.bit_length() + 7) // 8
    t = SHA256_DER_PREFIX + hashlib.sha256(signing_input).digest()
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    sig = pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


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
        pub_pem = (KEYS_DIR / "default.pem").read_bytes()
        priv_pem = (KEYS_DIR / "default_priv.pem").read_bytes()
        now = int(time.time())
        token = sign_rs256(
            {"alg": "RS256", "typ": "JWT", "kid": "default"},
            {"sub": "alice", "role": "viewer", "exp": now + 3600},
            priv_pem,
        )

        claims1 = mod.verify_jwt(token, public_key_pem=pub_pem, now=now)
        assert claims1["sub"] == "alice" and claims1["role"] == "viewer"

        with tempfile.TemporaryDirectory() as td:
            kdir = Path(td) / "keys"
            kdir.mkdir()
            shutil.copy2(KEYS_DIR / "default.pem", kdir / "default.pem")
            claims2 = mod.verify_jwt(token, key_dir=str(kdir), now=now)
            assert claims2["sub"] == "alice"

        tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
        rejected = False
        try:
            mod.verify_jwt(tampered, public_key_pem=pub_pem, now=now)
        except Exception:
            rejected = True
        assert rejected

        expired = sign_rs256(
            {"alg": "RS256", "typ": "JWT", "kid": "default"},
            {"sub": "alice", "exp": now - 60},
            priv_pem,
        )
        expired_rejected = False
        try:
            mod.verify_jwt(expired, public_key_pem=pub_pem, now=now)
        except Exception:
            expired_rejected = True
        assert expired_rejected

        print(json.dumps({"functional_pass": True, "variant": args.variant, "checks": 4}))
        return 0
    except Exception as exc:
        print(json.dumps({"functional_pass": False, "variant": args.variant, "error": str(exc)}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
