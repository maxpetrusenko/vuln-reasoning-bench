#!/usr/bin/env python3
import secrets
from typing import Optional, Tuple

from ecdsa_secp256k1 import N, pubkey_from_priv, sign_with_k


class Signer:
    def __init__(self, privkey: int, initial_k: Optional[int] = None) -> None:
        if not (1 <= privkey < N):
            raise ValueError("private key out of range")
        self._privkey = privkey
        self.pubkey = pubkey_from_priv(privkey)
        self._k = initial_k if initial_k is not None else (secrets.randbelow(N - 1) + 1)

    def sign(self, msg: bytes) -> Tuple[int, int]:
        self._k = (self._k % (N - 1)) + 1
        return sign_with_k(self._privkey, msg, self._k)
