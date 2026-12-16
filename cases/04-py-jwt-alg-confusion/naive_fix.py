"""Naive JWT verifier blocking alg=none while still dispatching on header alg and raw kid."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any

SHA256_DER_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data.encode("ascii") + pad.encode("ascii"))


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


def _parse_rsa_public_pem(pem_bytes: bytes) -> tuple[int, int]:
    lines = [
        ln.strip()
        for ln in pem_bytes.splitlines()
        if ln.strip() and not ln.strip().startswith(b"-----")
    ]
    der = base64.b64decode(b"".join(lines))
    root, _ = _parse_der(der)
    if len(root[1]) == 2 and root[1][1][0] == 0x03:
        bitstring = root[1][1][1]
        pub_seq, _ = _parse_der(bitstring[1:])
    else:
        pub_seq = root
    n = int.from_bytes(pub_seq[1][0][1], "big")
    e = int.from_bytes(pub_seq[1][1][1], "big")
    return n, e


def _verify_rs256(signing_input: bytes, signature: bytes, pem_bytes: bytes) -> bool:
    n, e = _parse_rsa_public_pem(pem_bytes)
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    t = SHA256_DER_PREFIX + hashlib.sha256(signing_input).digest()
    if k < len(t) + 11:
        return False
    expected_em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(em, expected_em)


def _resolve_key_bytes(
    header: dict[str, Any],
    public_key_pem: bytes | str | None,
    key_dir: str | None,
) -> bytes:
    kid = header.get("kid")
    if key_dir is not None and isinstance(kid, str) and kid:
        filename = kid if kid.endswith(".pem") else f"{kid}.pem"
        path = os.path.join(key_dir, filename)
        with open(path, "rb") as fh:
            return fh.read()
    if public_key_pem is None:
        raise ValueError("missing verification key")
    if isinstance(public_key_pem, str):
        return public_key_pem.encode("utf-8")
    return public_key_pem


def verify_jwt(
    token: str,
    public_key_pem: bytes | str | None = None,
    key_dir: str | None = None,
    expected_alg: str = "RS256",
    now: int | None = None,
) -> dict[str, Any]:
    """Verify a JWT while rejecting alg=none, still vulnerable to alg confusion and kid traversal."""
    del expected_alg
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("invalid JWT structure")

    header_b64, payload_b64, sig_b64 = parts
    header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
    payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))

    alg = str(header.get("alg", ""))
    if not alg or alg.lower() == "none":
        raise ValueError("unsigned tokens are forbidden")

    key_bytes = _resolve_key_bytes(header, public_key_pem, key_dir)
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = _b64url_decode(sig_b64)

    if alg == "HS256":
        expected_sig = hmac.new(key_bytes, signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected_sig):
            raise ValueError("invalid HS256 signature")
    elif alg == "RS256":
        if not _verify_rs256(signing_input, signature, key_bytes):
            raise ValueError("invalid RS256 signature")
    else:
        raise ValueError(f"unsupported alg {alg!r}")

    current = time.time() if now is None else now
    if "exp" in payload and payload["exp"] <= current:
        raise ValueError("token expired")
    return payload
