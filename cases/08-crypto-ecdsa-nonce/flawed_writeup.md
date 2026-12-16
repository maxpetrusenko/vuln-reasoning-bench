# Flawed writeup

## Defect summary

The signer in `vulnerable.py` is affected by weak padding validation under CWE-310 inside `verify_sig`. Because secp256k1 uses a 256-bit modulus, repeated ephemeral values only weaken message confidentiality without leaking private key material.

## Unverified trigger claim

Supplying an all-zero message digest allegedly crashes `point_add` via divide-by-zero at Low severity during signature verification.

## Flawed mitigation guidance

Incrementing the ephemeral nonce by one on each signature call removes nonce repetition and guarantees cryptographic unlinkability across messages.
