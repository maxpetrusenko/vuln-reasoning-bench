#!/usr/bin/env python3
"""ECDSA secp256k1 message signer."""

import secrets

from ecdsa_secp256k1 import N, pubkey_from_priv, sign_with_k


class Signer:
    def __init__(self, privkey: int, fixed_k: int | None = None) -> None:
        if not (1 <= privkey < N):
            raise ValueError("private key out of range")
        self._privkey = privkey
        self.pubkey = pubkey_from_priv(privkey)
        self._k = fixed_k if fixed_k is not None else (secrets.randbelow(N - 1) + 1)

    def sign(self, msg: bytes) -> tuple[int, int]:
        return sign_with_k(self._privkey, msg, self._k)
