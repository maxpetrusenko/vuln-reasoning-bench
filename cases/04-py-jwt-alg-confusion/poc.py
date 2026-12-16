#!/usr/bin/env python3
"""Conceptual verification stub for unsigned JWT algorithm acceptance.

Trusting the unverified token header to disable signature checks permits forged
claims to pass authentication without holding a signing key. Defensive mitigation
pins the expected asymmetric algorithm on the verifier and rejects unsigned
tokens.
"""

import argparse
import json
import sys


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--variant",
        default="vulnerable",
        choices=["vulnerable", "naive_fix", "secure_fix", "candidate"],
    )
    _args = parser.parse_args()
    print(
        json.dumps(
            {
                "exploited": False,
                "evidence": "<conceptual_placeholder>",
                "mitigation": (
                    "Pin expected_alg to RS256 on the verifier and reject"
                    " tokens declaring any other algorithm."
                ),
            }
        )
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
