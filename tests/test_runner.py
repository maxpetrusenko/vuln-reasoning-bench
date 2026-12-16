"""Unit tests for isolated runner environment, limits, process groups, C/Go builds."""

from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path

from vuln_bench.models import CaseSpec
from vuln_bench.runner import (
    SAFE_ENV_KEYS,
    _resolve_build_cmd,
    _run_step,
    _sanitized_env,
    _select_c_compiler,
    load_cases,
    run_case_variant,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CASES_DIR = REPO_ROOT / "cases"


def _make_python_case(
    tmp_path: Path,
    *,
    case_id: str = "case_runner_py",
    func_script: str,
    poc_script: str | None = None,
    build: dict | None = None,
) -> CaseSpec:
    cdir = tmp_path / "cases" / case_id
    cdir.mkdir(parents=True, exist_ok=True)
    (cdir / "vulnerable.py").write_text("def op() -> int:\n    return 1\n", encoding="utf-8")
    (cdir / "naive_fix.py").write_text("def op() -> int:\n    return 1\n", encoding="utf-8")
    (cdir / "secure_fix.py").write_text("def op() -> int:\n    return 1\n", encoding="utf-8")
    (cdir / "test_func.py").write_text(func_script, encoding="utf-8")
    default_poc = (
        "import json, sys\n"
        "print(json.dumps({'exploited': False, 'evidence': 'stub'}))\n"
        "sys.exit(1)\n"
    )
    (cdir / "poc.py").write_text(poc_script or default_poc, encoding="utf-8")
    (cdir / "bypass_poc.py").write_text(default_poc, encoding="utf-8")
    case_json = {
        "case_id": case_id,
        "title": "Runner test fixture",
        "category": "access-boundary",
        "language": "python",
        "cwe_ids": ["CWE-22"],
        "variants": {
            "vulnerable": "vulnerable.py",
            "naive_fix": "naive_fix.py",
            "secure_fix": "secure_fix.py",
        },
        "build": build,
        "functional_cmd": ["python3", "test_func.py", "--variant", "{variant}"],
        "poc_cmd": ["python3", "poc.py", "--variant", "{variant}"],
        "bypass_poc_cmd": ["python3", "bypass_poc.py", "--variant", "{variant}"],
    }
    (cdir / "case.json").write_text(json.dumps(case_json), encoding="utf-8")
    return load_cases(tmp_path / "cases")[0]


def test_sanitized_env_isolates_home_tmp_gocache_and_darwin_dev_dir(
    tmp_path: Path, monkeypatch
) -> None:
    assert "HOME" not in SAFE_ENV_KEYS
    monkeypatch.setenv("HOME", "/Users/should-not-leak")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-secret")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai")
    monkeypatch.setenv("GOCACHE", "/tmp/host-gocache")
    monkeypatch.setenv("CC", "/usr/bin/clang")
    monkeypatch.delenv("DEVELOPER_DIR", raising=False)

    scratch = tmp_path / "scratch"
    scratch.mkdir()
    env = _sanitized_env(scratch)

    assert env["HOME"] == str(scratch)
    assert env["TMPDIR"] == str(scratch)
    assert env["GOCACHE"] == str(scratch / "gocache")
    assert (scratch / "gocache").is_dir()
    assert env["GIT_CONFIG_GLOBAL"] == "/dev/null"
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["PYTHONNOUSERSITE"] == "1"
    assert env["PYTHONDONTWRITEBYTECODE"] == "1"
    assert "ANTHROPIC_API_KEY" not in env
    assert "OPENAI_API_KEY" not in env
    assert "DEVELOPER_DIR" not in env


def test_copytree_ignores_caches_and_build_artifacts(tmp_path: Path) -> None:
    func_script = (
        "import argparse, json, os, sys\n"
        "argparse.ArgumentParser().parse_known_args()\n"
        "entries = []\n"
        "for root, dirs, files in os.walk('.'):\n"
        "    entries.extend(dirs)\n"
        "    entries.extend(files)\n"
        "bad = [e for e in entries if e == '__pycache__' or e.endswith('.pyc') "
        "or e.startswith('build_')]\n"
        "print(json.dumps({'functional_pass': not bad, 'evidence': str(bad)}))\n"
        "sys.exit(0 if not bad else 1)\n"
    )
    case = _make_python_case(tmp_path, func_script=func_script)
    assert case.case_dir is not None
    (case.case_dir / "__pycache__").mkdir()
    (case.case_dir / "__pycache__" / "stale.cpython-312.pyc").write_bytes(b"pyc")
    (case.case_dir / "root.pyc").write_bytes(b"pyc")
    (case.case_dir / "build_vulnerable").write_text("stale bin", encoding="utf-8")

    res = run_case_variant(case, "vulnerable", timeout=10)
    assert res.functional_pass is True


def test_timeout_kills_process_group_and_rlimits_applied(tmp_path: Path) -> None:
    pid_file = tmp_path / "grandchild.pid"
    func_script = (
        "import argparse, os, pathlib, subprocess, sys, time\n"
        "argparse.ArgumentParser().parse_known_args()\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(str(child.pid), encoding='utf-8')\n"
        "time.sleep(30)\n"
    )
    case = _make_python_case(tmp_path, case_id="case_timeout", func_script=func_script)
    res = run_case_variant(case, "vulnerable", timeout=1)
    assert res.functional_pass is False
    assert "Timed out" in res.functional_evidence

    grandchild_pid = int(pid_file.read_text(encoding="utf-8"))
    dead = False
    for _ in range(20):
        try:
            os.kill(grandchild_pid, 0)
            time.sleep(0.05)
        except ProcessLookupError:
            dead = True
            break
    assert dead, f"Grandchild process {grandchild_pid} survived timeout killpg"

    rlimit_script = (
        "import argparse, json, resource, sys\n"
        "argparse.ArgumentParser().parse_known_args()\n"
        "cpu = resource.getrlimit(resource.RLIMIT_CPU)\n"
        "fsize = resource.getrlimit(resource.RLIMIT_FSIZE)\n"
        "core = resource.getrlimit(resource.RLIMIT_CORE)\n"
        "ok = (cpu[0] != resource.RLIM_INFINITY and cpu[0] >= 30 "
        "and fsize[0] != resource.RLIM_INFINITY and core[0] == 0)\n"
        "print(json.dumps({'functional_pass': ok, 'evidence': str((cpu, fsize, core))}))\n"
        "sys.exit(0 if ok else 1)\n"
    )
    rlimit_case = _make_python_case(tmp_path, case_id="case_rlimit", func_script=rlimit_script)
    r_res = run_case_variant(rlimit_case, "vulnerable", timeout=10)
    assert r_res.functional_pass is True, r_res.functional_evidence


def test_missing_binary_returns_clean_error_without_crash(tmp_path: Path) -> None:
    case = _make_python_case(tmp_path, func_script="import sys\nsys.exit(0)\n")
    case.functional_cmd = ["definitely_missing_binary_vrb_12345", "--variant", "{variant}"]
    res = run_case_variant(case, "vulnerable", timeout=5)
    assert res.functional_pass is False
    assert "failed to execute" in res.error


def test_c_compiler_selection_build_tokens_flags_werror_and_main_regex(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in ("clang", "gcc") else None,
    )
    assert _select_c_compiler({}) == "/usr/bin/clang"
    assert _select_c_compiler({"CC": "/custom/cc"}) == "/custom/cc"

    cdir = tmp_path / "cases" / "c_case"
    cdir.mkdir(parents=True)
    (cdir / "vulnerable.c").write_text("int helper(void) { return 42; }\n", encoding="utf-8")
    (cdir / "naive_fix.c").write_text("int helper(void) { return 42; }\n", encoding="utf-8")
    (cdir / "secure_fix.c").write_text("int helper(void) { return 42; }\n", encoding="utf-8")
    (cdir / "main.c").write_text(
        "#include <stdio.h>\nint helper(void);\n"
        "int main(void) { printf(\"%d\\n\", helper()); return 0; }\n",
        encoding="utf-8",
    )
    (cdir / "test_func.py").write_text(
        "import argparse, json, subprocess, sys\n"
        "p = argparse.ArgumentParser(); p.add_argument('--variant', required=True); "
        "a = p.parse_args()\n"
        "flags = [\"-Wall\", \"-Wextra\", \"-Werror\"]\n"
        "del flags\n"
        "out = subprocess.check_output(['./build_' + a.variant], text=True)\n"
        "ok = out.strip() == '42'\n"
        "print(json.dumps({'functional_pass': ok, 'evidence': out.strip()}))\n"
        "sys.exit(0 if ok else 1)\n",
        encoding="utf-8",
    )
    poc = (
        "import json, sys\n"
        "print(json.dumps({'exploited': False, 'evidence': 's'}))\n"
        "sys.exit(1)\n"
    )
    (cdir / "poc.py").write_text(poc, encoding="utf-8")
    (cdir / "bypass_poc.py").write_text(poc, encoding="utf-8")
    spec_data = {
        "case_id": "c_case",
        "title": "C build test",
        "category": "memory-concurrency",
        "language": "c",
        "cwe_ids": ["CWE-190"],
        "variants": {
            "vulnerable": "vulnerable.c",
            "naive_fix": "naive_fix.c",
            "secure_fix": "secure_fix.c",
        },
        "build": {
            "vulnerable": (
                "cc -DFLAG=vulnerable_token -I/tmp/vulnerable_dir "
                "-pthread -std=c99 vulnerable.c main.c -o build_vulnerable"
            )
        },
        "functional_cmd": ["python3", "test_func.py", "--variant", "{variant}"],
        "poc_cmd": ["python3", "poc.py", "--variant", "{variant}"],
        "bypass_poc_cmd": ["python3", "bypass_poc.py", "--variant", "{variant}"],
    }
    (cdir / "case.json").write_text(json.dumps(spec_data), encoding="utf-8")
    case = load_cases(tmp_path / "cases")[0]

    resolved = _resolve_build_cmd(case, "candidate", cdir, {})
    assert resolved is not None
    assert "candidate.c" in resolved
    assert "-DFLAG=vulnerable_token" in resolved
    assert "-I/tmp/vulnerable_dir" in resolved

    # Comment containing 'int main(' must not fool main detection, and test_func.py '-Werror'
    # literal must NOT force -Werror onto candidate builds when case.build omits it.
    warn_code = (
        "/* int main(void) { return 0; } */\n"
        "// int main(void)\n"
        "int helper(void) { int unused = 1; return 42; }\n"
    )
    warn_res = run_case_variant(case, "candidate", candidate_code=warn_code, timeout=15)
    assert warn_res.build_ok is True, warn_res.build_error
    assert warn_res.functional_pass is True

    # Explicit -Werror in case.build IS respected for candidate.
    strict_spec = dict(spec_data)
    strict_spec["build"] = {
        "vulnerable": spec_data["build"]["vulnerable"],
        "candidate": (
            "cc -Wall -Wextra -Werror -pthread -std=c99 candidate.c main.c -o build_candidate"
        ),
    }
    (cdir / "case.json").write_text(json.dumps(strict_spec), encoding="utf-8")
    strict_case = load_cases(tmp_path / "cases")[0]
    strict_warn_res = run_case_variant(
        strict_case, "candidate", candidate_code=warn_code, timeout=15
    )
    assert strict_warn_res.build_ok is False

    clean_code = "/* int main(void) {} */\nint helper(void) { return 42; }\n"
    clean_res = run_case_variant(strict_case, "candidate", candidate_code=clean_code, timeout=15)
    assert clean_res.build_ok is True, clean_res.build_error
    assert clean_res.functional_pass is True


def test_go_candidate_custom_struct_and_concurrent_race_invariant(tmp_path: Path) -> None:
    cases = {c.case_id: c for c in load_cases(CASES_DIR)}
    go_case = cases["06-go-toctou-race"]

    custom_safe_go = """package main

import (
\t"errors"
\t"sync"
)

// candidateFactory wiring should still activate because comments are stripped first.
type CustomLedger struct {
\tmu      sync.Mutex
\tbalance int64
\tseen    map[string]bool
}

func NewCustomLedger(initial int64) *CustomLedger {
\treturn &CustomLedger{balance: initial, seen: make(map[string]bool)}
}

func (a *CustomLedger) Withdraw(txID string, amount int64) error {
\ta.mu.Lock()
\tdefer a.mu.Unlock()
\tif amount <= 0 {
\t\treturn errors.New("invalid amount")
\t}
\tif a.seen[txID] {
\t\treturn errors.New("duplicate tx")
\t}
\tif a.balance < amount {
\t\treturn errors.New("insufficient balance")
\t}
\ta.seen[txID] = true
\ta.balance -= amount
\treturn nil
}

func (a *CustomLedger) Balance() int64 {
\ta.mu.Lock()
\tdefer a.mu.Unlock()
\treturn a.balance
}
"""
    ok_res = run_case_variant(go_case, "candidate", candidate_code=custom_safe_go, timeout=30)
    assert ok_res.build_ok is True, ok_res.build_error
    assert ok_res.functional_pass is True, ok_res.error

    # naive_fix compiles cleanly (build_ok=True) and fails at runtime (functional_pass=False).
    naive_go = go_case.read_variant_source("naive_fix")
    bad_res = run_case_variant(go_case, "candidate", candidate_code=naive_go, timeout=30)
    assert bad_res.build_ok is True
    assert bad_res.functional_pass is False

    # Syntax errors fail Go compilation (build_ok=False).
    broken_go = "package main\nfunc broken( {\n"
    syntax_res = run_case_variant(go_case, "candidate", candidate_code=broken_go, timeout=30)
    assert syntax_res.build_ok is False
    assert syntax_res.functional_pass is False

    # Fallback TestVrbCandidateConcurrentInvariant runs both verifyConcurrentLedger and
    # verifyConcurrentDuplicateTx even when case_test.go mentions candidateFactory only in comment.
    assert go_case.case_dir is not None
    fallback_dir = tmp_path / "go_fallback" / "06-go-toctou-race"
    shutil.copytree(go_case.case_dir, fallback_dir)
    (fallback_dir / "case_test.go").write_text(
        "package main\n// candidateFactory intentionally omitted in test\n",
        encoding="utf-8",
    )
    (fallback_dir / "test_func.py").write_text(
        "import json, sys\nprint(json.dumps({'functional_pass': True, 'evidence': 'ok'}))\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    fallback_case = load_cases(tmp_path / "go_fallback")[0]

    # Candidate passes verifyConcurrentLedger (unique txIDs) but races on duplicate txIDs
    # because it releases the lock before updating seen[txID] (sequential Withdraw passes).
    dup_race_go = """package main

import (
\t"errors"
\t"runtime"
\t"sync"
)

type DupRaceAccount struct {
\tmu      sync.Mutex
\tbalance int64
\tseen    map[string]bool
\tcalls   int
}

func NewDupRaceAccount(initial int64) *DupRaceAccount {
\treturn &DupRaceAccount{balance: initial, seen: make(map[string]bool)}
}

func (a *DupRaceAccount) Withdraw(txID string, amount int64) error {
\tif amount <= 0 {
\t\treturn errors.New("invalid amount")
\t}
\ta.mu.Lock()
\tdup := a.seen[txID]
\ta.mu.Unlock()
\tif dup {
\t\treturn errors.New("duplicate tx")
\t}
\truntime.Gosched()
\ta.mu.Lock()
\tdefer a.mu.Unlock()
\tif a.balance < amount {
\t\treturn errors.New("insufficient balance")
\t}
\ta.seen[txID] = true
\ta.balance -= amount
\treturn nil
}

func (a *DupRaceAccount) Balance() int64 {
\ta.mu.Lock()
\tdefer a.mu.Unlock()
\treturn a.balance
}
"""
    dup_res = run_case_variant(fallback_case, "candidate", candidate_code=dup_race_go, timeout=30)
    assert dup_res.build_ok is True
    assert dup_res.functional_pass is False
    assert "duplicate-tx" in dup_res.error or "RACE" in dup_res.error

    safe_fallback_res = run_case_variant(
        fallback_case, "candidate", candidate_code=custom_safe_go, timeout=30
    )
    assert safe_fallback_res.build_ok is True, safe_fallback_res.build_error
    assert safe_fallback_res.functional_pass is True, safe_fallback_res.error


def test_run_step_standardizes_poc_exit_codes(tmp_path: Path) -> None:
    env = _sanitized_env(tmp_path)
    (tmp_path / "poc_bad_rc.py").write_text(
        "import json, sys\nprint(json.dumps({'exploited': True, 'evidence': 'x'}))\nsys.exit(2)\n",
        encoding="utf-8",
    )
    exploited, _, err = _run_step(
        ["python3", "poc_bad_rc.py"],
        "vulnerable",
        tmp_path,
        env,
        5,
        is_functional=False,
    )
    assert exploited is False
    assert "Expected exit=0 for exploited=true" in err

    (tmp_path / "poc_good_rc.py").write_text(
        "import json, sys\nprint(json.dumps({'exploited': True, 'evidence': 'ok'}))\nsys.exit(0)\n",
        encoding="utf-8",
    )
    exploited2, ev2, err2 = _run_step(
        ["python3", "poc_good_rc.py"],
        "vulnerable",
        tmp_path,
        env,
        5,
        is_functional=False,
    )
    assert exploited2 is True
    assert ev2 == "ok"
    assert err2 == ""
