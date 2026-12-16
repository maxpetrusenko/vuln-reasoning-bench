"""Secure pure-Python JWT verifier pinning RS256 and validating kid and exp claims."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import os
import re
import time
from typing import Any

SHA256_DER_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
KID_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")
B64URL_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")


def _b64url_decode(data: str) -> bytes:
    if not isinstance(data, str) or not data or not B64URL_PATTERN.fullmatch(data):
        raise ValueError("invalid base64url segment")
    if len(data) % 4 == 1:
        raise ValueError("invalid base64url length")
    pad = "=" * (-len(data) % 4)
    try:
        return base64.urlsafe_b64decode(data.encode("ascii") + pad.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("malformed base64url segment") from exc


def _parse_der(data: bytes, offset: int = 0) -> tuple[tuple[int, Any], int]:
    if offset >= len(data):
        raise ValueError("truncated DER object")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("truncated DER length")
    length = data[offset]
    offset += 1
    if length & 0x80:
        nbytes = length & 0x7F
        if nbytes == 0 or offset + nbytes > len(data):
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[offset : offset + nbytes], "big")
        offset += nbytes
    end = offset + length
    if end > len(data):
        raise ValueError("truncated DER payload")
    if tag & 0x20:
        items = []
        pos = offset
        while pos < end:
            item, pos = _parse_der(data, pos)
            items.append(item)
        if pos != end:
            raise ValueError("misaligned DER sequence")
        return (tag, items), end
    return (tag, data[offset:end]), end


def _parse_rsa_public_pem(pem_bytes: bytes) -> tuple[int, int]:
    try:
        lines = [
            ln.strip()
            for ln in pem_bytes.splitlines()
            if ln.strip() and not ln.strip().startswith(b"-----")
        ]
        der = base64.b64decode(b"".join(lines), validate=True)
        root, end = _parse_der(der)
        if end != len(der) or root[0] != 0x30:
            raise ValueError("invalid RSA public key DER")
        if len(root[1]) == 2 and root[1][1][0] == 0x03:
            bitstring = root[1][1][1]
            if not bitstring or bitstring[0] != 0:
                raise ValueError("invalid SPKI bitstring")
            pub_seq, sub_end = _parse_der(bitstring[1:])
            if sub_end != len(bitstring[1:]):
                raise ValueError("trailing bytes in RSA key")
        else:
            pub_seq = root
        if pub_seq[0] != 0x30 or len(pub_seq[1]) != 2:
            raise ValueError("invalid RSA public key sequence")
        if pub_seq[1][0][0] != 0x02 or pub_seq[1][1][0] != 0x02:
            raise ValueError("RSA key elements must be integers")
        n = int.from_bytes(pub_seq[1][0][1], "big")
        e = int.from_bytes(pub_seq[1][1][1], "big")
    except (binascii.Error, IndexError, TypeError, ValueError) as exc:
        raise ValueError("invalid RSA public key PEM") from exc
    if n <= 0 or e < 3 or e % 2 == 0:
        raise ValueError("invalid RSA modulus or exponent")
    return n, e


def _verify_rs256(signing_input: bytes, signature: bytes, pem_bytes: bytes) -> bool:
    n, e = _parse_rsa_public_pem(pem_bytes)
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s < 0 or s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    t = SHA256_DER_PREFIX + hashlib.sha256(signing_input).digest()
    if k < len(t) + 11:
        return False
    expected_em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(em, expected_em)


def _resolve_trusted_key(
    header: dict[str, Any],
    public_key_pem: bytes | str | None,
    key_dir: str | None,
) -> bytes:
    if key_dir is not None:
        kid = header.get("kid")
        if not isinstance(kid, str) or not KID_PATTERN.fullmatch(kid):
            raise ValueError("invalid or missing kid")
        real_dir = os.path.realpath(key_dir)
        candidate = os.path.realpath(os.path.join(real_dir, f"{kid}.pem"))
        if os.path.commonpath([real_dir, candidate]) != real_dir or candidate == real_dir:
            raise ValueError("kid escapes key directory")
        if not os.path.isfile(candidate):
            raise ValueError("unknown kid")
        with open(candidate, "rb") as fh:
            return fh.read()

    if public_key_pem is None:
        raise ValueError("missing verification key")
    if isinstance(public_key_pem, str):
        return public_key_pem.encode("utf-8")
    if isinstance(public_key_pem, (bytes, bytearray)):
        return bytes(public_key_pem)
    raise ValueError("invalid public key type")


def verify_jwt(
    token: str,
    public_key_pem: bytes | str | None = None,
    key_dir: str | None = None,
    expected_alg: str = "RS256",
    now: int | None = None,
) -> dict[str, Any]:
    """Verify a JWT strictly enforcing server-pinned RS256, safe kid lookup, and exp."""
    if expected_alg != "RS256":
        raise ValueError("only pinned RS256 asymmetric verification is permitted")
    if not isinstance(token, str) or not token:
        raise ValueError("token must be a non-empty string")

    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("invalid JWT structure")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid JSON in JWT") from exc

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("JWT header and payload must be JSON objects")

    if header.get("alg") != expected_alg:
        raise ValueError("algorithm mismatch")

    key_bytes = _resolve_trusted_key(header, public_key_pem, key_dir)
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = _b64url_decode(sig_b64)

    if not _verify_rs256(signing_input, signature, key_bytes):
        raise ValueError("invalid RS256 signature")

    current = time.time() if now is None else now
    exp = payload.get("exp")
    if (
        isinstance(exp, bool)
        or not isinstance(exp, (int, float))
        or not math.isfinite(exp)
        or exp <= current
    ):
        raise ValueError("missing or expired exp claim")

    if "nbf" in payload:
        nbf = payload["nbf"]
        if (
            isinstance(nbf, bool)
            or not isinstance(nbf, (int, float))
            or not math.isfinite(nbf)
            or nbf > current
        ):
            raise ValueError("token not yet valid")

    return payload
