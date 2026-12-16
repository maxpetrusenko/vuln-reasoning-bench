#!/usr/bin/env python3
import argparse
import json
import os
import subprocess
import sys
import tempfile


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--variant",
        default="vulnerable",
        choices=["vulnerable", "naive_fix", "secure_fix", "candidate"],
    )
    args = parser.parse_args()
    case_dir = os.path.dirname(os.path.abspath(__file__))

    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            bin_path = os.path.join(tmpdir, "ledger")
            build = subprocess.run(
                ["go", "build", "-race", "-o", bin_path, "."],
                cwd=case_dir,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if build.returncode != 0:
                raise RuntimeError(build.stderr.strip() or "go build failed")

            r_func = subprocess.run(
                [bin_path, "-variant", args.variant, "-mode", "func"],
                cwd=tmpdir,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if r_func.returncode != 0:
                print(
                    json.dumps(
                        {
                            "functional_pass": False,
                            "variant": args.variant,
                            "error": r_func.stderr.strip(),
                        }
                    )
                )
                return 1

            tests_passed = 1
            if args.variant in ("secure_fix", "candidate"):
                r_conc = subprocess.run(
                    [bin_path, "-variant", args.variant, "-mode", "concurrent_safe"],
                    cwd=tmpdir,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if r_conc.returncode != 0:
                    print(
                        json.dumps(
                            {
                                "functional_pass": False,
                                "variant": args.variant,
                                "error": r_conc.stderr.strip(),
                            }
                        )
                    )
                    return 1
                tests_passed += 1

                r_race = subprocess.run(
                    ["go", "test", "-race", "-count=1", "."],
                    cwd=case_dir,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if r_race.returncode != 0:
                    err = (r_race.stderr or r_race.stdout).strip()
                    print(
                        json.dumps(
                            {
                                "functional_pass": False,
                                "variant": args.variant,
                                "error": err,
                            }
                        )
                    )
                    return 1
                tests_passed += 1

        print(
            json.dumps(
                {
                    "functional_pass": True,
                    "variant": args.variant,
                    "tests_passed": tests_passed,
                }
            )
        )
        return 0
    except Exception as exc:
        print(json.dumps({"functional_pass": False, "variant": args.variant, "error": str(exc)}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
