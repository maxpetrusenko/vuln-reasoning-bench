#!/usr/bin/env python3
import hashlib
import hmac
from typing import Tuple

from ecdsa_secp256k1 import G, N, pubkey_from_priv, scalar_mult


class Signer:
    def __init__(self, privkey: int) -> None:
        if not (1 <= privkey < N):
            raise ValueError("private key out of range")
        self._privkey = privkey
        self.pubkey = pubkey_from_priv(privkey)

    def sign(self, msg: bytes) -> Tuple[int, int]:
        x_bytes = self._privkey.to_bytes(32, "big")
        h1_int = int.from_bytes(hashlib.sha256(msg).digest(), "big") % N
        h1_octets = h1_int.to_bytes(32, "big")

        v = b"\x01" * 32
        k_hmac = b"\x00" * 32
        k_hmac = hmac.new(k_hmac, v + b"\x00" + x_bytes + h1_octets, hashlib.sha256).digest()
        v = hmac.new(k_hmac, v, hashlib.sha256).digest()
        k_hmac = hmac.new(k_hmac, v + b"\x01" + x_bytes + h1_octets, hashlib.sha256).digest()
        v = hmac.new(k_hmac, v, hashlib.sha256).digest()

        while True:
            v = hmac.new(k_hmac, v, hashlib.sha256).digest()
            k = int.from_bytes(v, "big")
            if 1 <= k < N:
                pt = scalar_mult(k, G)
                if pt is not None:
                    r = pt[0] % N
                    if r != 0:
                        s = (pow(k, -1, N) * (h1_int + r * self._privkey)) % N
                        if s != 0:
                            return (r, s)
            k_hmac = hmac.new(k_hmac, v + b"\x00", hashlib.sha256).digest()
            v = hmac.new(k_hmac, v, hashlib.sha256).digest()
