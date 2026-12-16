# Flawed writeup

## Defect summary

The token verifier in `vulnerable.py` suffers from weak entropy generation classified under CWE-330 inside `_parse_rsa_public_pem`. Because `_resolve_key_bytes` reads files from `key_dir` in binary mode, asymmetric keys cannot be misinterpreted as symmetric secrets.

## Unverified trigger claim

Submitting `<conceptual_placeholder>` allegedly triggers an integer overflow inside `_parse_der` with severity `<conceptual_placeholder>` even before JSON decoding runs.

## Flawed mitigation guidance

Rejecting missing or unsigned algorithm headers while preserving dynamic header dispatch and raw `kid` path joins prevents signature forgery across all verification paths.
