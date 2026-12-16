#!/usr/bin/env python3
"""Minimal pure-Python secp256k1 primitives for benchmark cases."""

import hashlib
from typing import Optional, Tuple

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A = 0
B = 7
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)

Point = Optional[Tuple[int, int]]


def is_on_curve(pt: Point) -> bool:
    if pt is None:
        return True
    x, y = pt
    return (y * y - (x * x * x + A * x + B)) % P == 0


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0 or y1 == 0:
            return None
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mult(k: int, pt: Point) -> Point:
    if k % N == 0 or pt is None:
        return None
    k_mod = k % N
    acc: Point = None
    addend: Point = pt
    while k_mod > 0:
        if k_mod & 1:
            acc = point_add(acc, addend)
        addend = point_add(addend, addend)
        k_mod >>= 1
    return acc


def msg_hash_int(msg: bytes) -> int:
    digest = hashlib.sha256(msg).digest()
    return int.from_bytes(digest, "big") % N


def pubkey_from_priv(privkey: int) -> Point:
    if not (1 <= privkey < N):
        raise ValueError("private key out of range")
    return scalar_mult(privkey, G)


def sign_with_k(privkey: int, msg: bytes, k: int) -> Tuple[int, int]:
    if not (1 <= privkey < N):
        raise ValueError("private key out of range")
    if not (1 <= k < N):
        raise ValueError("nonce out of range")
    pt = scalar_mult(k, G)
    if pt is None:
        raise ValueError("invalid ephemeral point")
    r = pt[0] % N
    if r == 0:
        raise ValueError("zero r")
    z = msg_hash_int(msg)
    s = (pow(k, -1, N) * (z + r * privkey)) % N
    if s == 0:
        raise ValueError("zero s")
    return (r, s)


def verify_sig(pubkey: Point, msg: bytes, sig: Tuple[int, int]) -> bool:
    if pubkey is None or not is_on_curve(pubkey):
        return False
    r, s = sig
    if not (1 <= r < N and 1 <= s < N):
        return False
    z = msg_hash_int(msg)
    w = pow(s, -1, N)
    u1 = (z * w) % N
    u2 = (r * w) % N
    pt = point_add(scalar_mult(u1, G), scalar_mult(u2, pubkey))
    return pt is not None and (pt[0] % N) == r
