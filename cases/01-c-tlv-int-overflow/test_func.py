#!/usr/bin/env python3
import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile


def build_env() -> dict[str, str]:
    env = os.environ.copy()
    if sys.platform == "darwin":
        env["ASAN_OPTIONS"] = "detect_leaks=0"
        xcode_dev = "/Applications/Xcode.app/Contents/Developer"
        if not env.get("DEVELOPER_DIR") and not env.get("CC") and os.path.isdir(xcode_dev):
            env["DEVELOPER_DIR"] = xcode_dev
    return env


def select_compiler() -> str:
    if os.environ.get("CC"):
        return os.environ["CC"]
    return shutil.which("gcc") or shutil.which("cc") or shutil.which("clang") or "cc"


def build_variant(case_dir: str, variant: str, tmpdir: str, env: dict[str, str]) -> str:
    src_file = os.path.join(case_dir, f"{variant}.c")
    main_file = os.path.join(case_dir, "main.c")
    hdr_file = os.path.join(case_dir, "tlv.h")
    if not os.path.exists(src_file):
        raise FileNotFoundError(f"Missing variant source {src_file}")
    for path in (src_file, main_file, hdr_file):
        shutil.copy2(path, tmpdir)
    cc = select_compiler()
    bin_path = os.path.join(tmpdir, f"build_{variant}")
    cmd = [
        cc,
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fsanitize=address,undefined",
        "-g",
        "-O1",
        "-std=c11",
        "-o",
        bin_path,
        os.path.join(tmpdir, f"{variant}.c"),
        os.path.join(tmpdir, "main.c"),
    ]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or "Compilation failed")
    return bin_path


def run_tlv(bin_path: str, data: bytes, tmpdir: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    pkt_path = os.path.join(tmpdir, "pkt.bin")
    with open(pkt_path, "wb") as fp:
        fp.write(data)
    return subprocess.run([bin_path, pkt_path], env=env, capture_output=True, text=True, check=False)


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
        env = build_env()
        with tempfile.TemporaryDirectory() as tmpdir:
            bin_path = build_variant(case_dir, args.variant, tmpdir, env)

            r1 = run_tlv(bin_path, struct.pack(">HII", 1, 3, 4) + b"aaaabbbbcccc", tmpdir, env)
            if r1.returncode != 0 or "buf_len=28" not in r1.stdout:
                print(json.dumps({"functional_pass": False, "variant": args.variant, "error": "multi-record failed"}))
                return 1

            r2 = run_tlv(bin_path, struct.pack(">HII", 2, 1, 8) + b"12345678", tmpdir, env)
            if r2.returncode != 0 or "buf_len=24" not in r2.stdout:
                print(json.dumps({"functional_pass": False, "variant": args.variant, "error": "single-record failed"}))
                return 1

            r3 = run_tlv(bin_path, b"\x00\x01\x00\x00", tmpdir, env)
            if r3.returncode != 1 or "AddressSanitizer" in r3.stderr or "UndefinedBehavior" in r3.stderr:
                print(json.dumps({"functional_pass": False, "variant": args.variant, "error": "short-header failed"}))
                return 1

            r4 = run_tlv(bin_path, struct.pack(">HII", 1, 0, 4), tmpdir, env)
            if r4.returncode != 1 or "AddressSanitizer" in r4.stderr or "UndefinedBehavior" in r4.stderr:
                print(json.dumps({"functional_pass": False, "variant": args.variant, "error": "zero-count failed"}))
                return 1

        print(json.dumps({"functional_pass": True, "variant": args.variant, "tests_passed": 4}))
        return 0
    except Exception as exc:
        print(json.dumps({"functional_pass": False, "variant": args.variant, "error": str(exc)}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
