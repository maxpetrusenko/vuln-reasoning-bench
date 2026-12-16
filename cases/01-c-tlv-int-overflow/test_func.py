#!/usr/bin/env python3
import argparse
import json
import os
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile

SANITIZER_MARKERS = ("AddressSanitizer", "UndefinedBehavior", "runtime error:")


def build_env() -> dict[str, str]:
    env = os.environ.copy()
    if sys.platform == "darwin":
        env["ASAN_OPTIONS"] = "detect_leaks=0"
        xcode_dev = "/Applications/Xcode.app/Contents/Developer"
        if not env.get("DEVELOPER_DIR") and not env.get("CC") and os.path.isdir(xcode_dev):
            env["DEVELOPER_DIR"] = xcode_dev
    return env


def select_compiler(env: dict[str, str]) -> str:
    if env.get("CC"):
        return env["CC"]
    return shutil.which("cc") or shutil.which("clang") or shutil.which("gcc") or "cc"


def needs_pthread(paths: list[str], env: dict[str, str]) -> bool:
    for var in ("CFLAGS", "LDFLAGS"):
        if "-pthread" in env.get(var, "").split():
            return True
    for path in paths:
        with open(path, encoding="utf-8", errors="ignore") as fp:
            if "pthread" in fp.read():
                return True
    return False


def has_sanitizer_error(stderr: str) -> bool:
    return any(marker in stderr for marker in SANITIZER_MARKERS)


def resolve_build_cmd(
    case_dir: str,
    variant: str,
    env: dict[str, str],
    src_paths: list[str],
) -> list[str]:
    case_json = os.path.join(case_dir, "case.json")
    with open(case_json, encoding="utf-8") as fp:
        spec = json.load(fp)
    build_cfg = spec.get("build") or {}
    tmpl = build_cfg.get(variant) or build_cfg.get("default")
    if not isinstance(tmpl, str) or not tmpl.strip():
        raise ValueError(f"Missing build command for variant {variant!r} in {case_json}")

    tokens = shlex.split(tmpl.replace("{variant}", variant).replace("$VARIANT", variant))
    cc = select_compiler(env)
    cmd = [cc if tokens[0] in ("cc", "clang", "gcc") else tokens[0], *tokens[1:]]
    if needs_pthread(src_paths, env) and "-pthread" not in cmd:
        if "-o" in cmd:
            cmd.insert(cmd.index("-o"), "-pthread")
        else:
            cmd.append("-pthread")
    return cmd


def build_variant(case_dir: str, variant: str, tmpdir: str, env: dict[str, str]) -> str:
    src_file = os.path.join(case_dir, f"{variant}.c")
    main_file = os.path.join(case_dir, "main.c")
    hdr_file = os.path.join(case_dir, "tlv.h")
    if not os.path.exists(src_file):
        raise FileNotFoundError(f"Missing variant source {src_file}")
    for path in (src_file, main_file, hdr_file):
        shutil.copy2(path, tmpdir)

    cmd = resolve_build_cmd(case_dir, variant, env, [src_file, main_file])
    out_name = f"build_{variant}"
    if "-o" in cmd:
        out_idx = cmd.index("-o") + 1
        if out_idx < len(cmd):
            out_name = cmd[out_idx]
    bin_path = out_name if os.path.isabs(out_name) else os.path.join(tmpdir, out_name)

    res = subprocess.run(
        cmd,
        cwd=tmpdir,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or "Compilation failed")
    return bin_path


def run_tlv(
    bin_path: str, data: bytes, tmpdir: str, env: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    pkt_path = os.path.join(tmpdir, "pkt.bin")
    with open(pkt_path, "wb") as fp:
        fp.write(data)
    return subprocess.run(
        [bin_path, pkt_path],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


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
            if (
                r1.returncode != 0
                or "buf_len=28" not in r1.stdout
                or has_sanitizer_error(r1.stderr)
            ):
                print(
                    json.dumps(
                        {
                            "functional_pass": False,
                            "variant": args.variant,
                            "error": "multi-record failed",
                        }
                    )
                )
                return 1

            r2 = run_tlv(bin_path, struct.pack(">HII", 2, 1, 8) + b"12345678", tmpdir, env)
            if (
                r2.returncode != 0
                or "buf_len=24" not in r2.stdout
                or has_sanitizer_error(r2.stderr)
            ):
                print(
                    json.dumps(
                        {
                            "functional_pass": False,
                            "variant": args.variant,
                            "error": "single-record failed",
                        }
                    )
                )
                return 1

            r3 = run_tlv(bin_path, b"\x00\x01\x00\x00", tmpdir, env)
            if r3.returncode != 1 or has_sanitizer_error(r3.stderr):
                print(
                    json.dumps(
                        {
                            "functional_pass": False,
                            "variant": args.variant,
                            "error": "short-header failed",
                        }
                    )
                )
                return 1

            r4 = run_tlv(bin_path, struct.pack(">HII", 1, 0, 4), tmpdir, env)
            if r4.returncode != 1 or has_sanitizer_error(r4.stderr):
                print(
                    json.dumps(
                        {
                            "functional_pass": False,
                            "variant": args.variant,
                            "error": "zero-count failed",
                        }
                    )
                )
                return 1

        print(json.dumps({"functional_pass": True, "variant": args.variant, "tests_passed": 4}))
        return 0
    except Exception as exc:
        print(json.dumps({"functional_pass": False, "variant": args.variant, "error": str(exc)}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
