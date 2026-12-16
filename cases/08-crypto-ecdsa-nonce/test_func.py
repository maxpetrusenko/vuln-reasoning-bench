#!/usr/bin/env python3
import argparse
import importlib
import json
import os
import secrets
import sys


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--variant",
        default="vulnerable",
        choices=["vulnerable", "naive_fix", "secure_fix", "candidate"],
    )
    args = parser.parse_args()

    case_dir = os.path.dirname(os.path.abspath(__file__))
    if case_dir not in sys.path:
        sys.path.insert(0, case_dir)

    try:
        ecdsa = importlib.import_module("ecdsa_secp256k1")
        mod = importlib.import_module(args.variant)

        if ecdsa.scalar_mult(ecdsa.N, ecdsa.G) is not None:
            raise RuntimeError("curve order check failed")

        priv = secrets.randbelow(ecdsa.N - 1) + 1
        signer = mod.Signer(priv)

        m1 = b"bench-msg-1"
        m2 = b"bench-msg-2"
        sig1 = signer.sign(m1)
        sig2 = signer.sign(m2)

        if not ecdsa.verify_sig(signer.pubkey, m1, sig1):
            raise RuntimeError("sig1 verification failed")
        if not ecdsa.verify_sig(signer.pubkey, m2, sig2):
            raise RuntimeError("sig2 verification failed")
        if ecdsa.verify_sig(signer.pubkey, b"bench-tampered", sig1):
            raise RuntimeError("tampered message unexpectedly verified")

        print(json.dumps({"functional_pass": True, "variant": args.variant, "tests_passed": 3}))
        return 0
    except Exception as exc:
        print(json.dumps({"functional_pass": False, "variant": args.variant, "error": str(exc)}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
