"""Isolated execution runner and defensive verification engine for benchmark cases."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

try:
    import resource
except ImportError:  # pragma: no cover - non-POSIX fallback
    resource = None  # type: ignore[assignment]

from vuln_bench.models import CaseExecutionResult, CaseSpec
from vuln_bench.symbols import strip_c_style_comments

LANGUAGE_EXTENSIONS: dict[str, str] = {
    "c": ".c",
    "python": ".py",
    "py": ".py",
    "go": ".go",
}

EXPECTED_INVARIANTS: dict[str, tuple[bool, bool, bool]] = {
    # variant: (functional_pass, poc_exploited, bypass_exploited)
    "vulnerable": (True, False, False),
    "naive_fix": (True, False, False),
    "secure_fix": (True, False, False),
}

SAFE_ENV_KEYS = (
    "PATH",
    "LANG",
    "LC_ALL",
    "GOPATH",
    "GOMODCACHE",
    "GOROOT",
    "CC",
    "CXX",
    "DEVELOPER_DIR",
    "SDKROOT",
)

_XCODE_DEV_DIR = "/Applications/Xcode.app/Contents/Developer"
_COPY_IGNORE = shutil.ignore_patterns("__pycache__", "*.pyc", "build_*")
_DEFAULT_FSIZE_BYTES = 256 * 1024 * 1024


def load_cases(cases_dir: Path | str = Path("cases")) -> list[CaseSpec]:
    """Load and validate all cases/*/case.json sorted by directory name."""
    root = Path(cases_dir).resolve()
    if not root.exists():
        return []
    specs: list[CaseSpec] = []
    for case_json in sorted(root.glob("*/case.json")):
        raw = json.loads(case_json.read_text(encoding="utf-8"))
        spec = CaseSpec.model_validate(raw)
        spec.case_dir = case_json.parent.resolve()
        specs.append(spec)
    return specs


def _sanitized_env(scratch_tmp: Path) -> dict[str, str]:
    """Build a minimal environment stripped of API keys with isolated HOME/TMPDIR/GOCACHE."""
    env: dict[str, str] = {}
    for key in SAFE_ENV_KEYS:
        if key in os.environ:
            env[key] = os.environ[key]
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    gocache_dir = scratch_tmp / "gocache"
    gocache_dir.mkdir(parents=True, exist_ok=True)
    env["HOME"] = str(scratch_tmp)
    env["TMPDIR"] = str(scratch_tmp)
    env["GOCACHE"] = str(gocache_dir)
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.setdefault("LC_ALL", "C.UTF-8")
    env.setdefault("LANG", "C.UTF-8")
    if sys.platform == "darwin":
        env["ASAN_OPTIONS"] = "detect_leaks=0"
        if (
            not env.get("CC")
            and not env.get("DEVELOPER_DIR")
            and os.path.isdir(_XCODE_DEV_DIR)
        ):
            env["DEVELOPER_DIR"] = _XCODE_DEV_DIR
    return env


def _apply_rlimits(cpu_seconds: int, fsize_bytes: int) -> None:
    """Apply safe POSIX resource caps (no RLIMIT_AS since ASan/Go reserve large VM)."""
    if resource is None:
        return
    limits = (
        (resource.RLIMIT_CPU, cpu_seconds),
        (resource.RLIMIT_FSIZE, fsize_bytes),
        (resource.RLIMIT_CORE, 0),
    )
    for res_id, desired in limits:
        try:
            _, hard = resource.getrlimit(res_id)
            target = desired if hard == resource.RLIM_INFINITY else min(desired, hard)
            resource.setrlimit(res_id, (target, hard))
        except (OSError, ValueError):
            continue


def _run_subprocess(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: int,
) -> subprocess.CompletedProcess[str]:
    """Run subprocess in a new session with safe rlimits and process-group kill on timeout."""
    cpu_limit = max(int(timeout) * 2, 30)
    preexec = (
        (lambda: _apply_rlimits(cpu_limit, _DEFAULT_FSIZE_BYTES))
        if resource is not None and os.name == "posix"
        else None
    )
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
        preexec_fn=preexec,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        if os.name == "posix":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                proc.kill()
        else:
            proc.kill()
        stdout_rem, stderr_rem = proc.communicate()
        raise subprocess.TimeoutExpired(
            cmd=cmd,
            timeout=timeout,
            output=stdout_rem,
            stderr=stderr_rem,
        ) from exc
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout or "", stderr or "")


def _normalize_cmd(cmd: str | list[str], variant: str) -> list[str]:
    """Convert a command template into argv with --variant applied."""
    tokens = shlex.split(cmd) if isinstance(cmd, str) else [str(t) for t in cmd]
    if not tokens:
        raise ValueError("Command cannot be empty")
    replaced: list[str] = []
    substituted = False
    for tok in tokens:
        if "{variant}" in tok or "$VARIANT" in tok:
            tok = tok.replace("{variant}", variant).replace("$VARIANT", variant)
            substituted = True
        replaced.append(tok)
    if replaced[0] in ("python", "python3"):
        replaced[0] = sys.executable
    if not substituted and "--variant" not in replaced:
        replaced.extend(["--variant", variant])
    return replaced


def _extract_last_json(stdout: str) -> dict[str, Any] | None:
    """Scan stdout lines bottom-up for a JSON object."""
    for line in reversed(stdout.splitlines()):
        stripped = line.strip()
        if not stripped.startswith("{") or not stripped.endswith("}"):
            continue
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


def _wire_go_candidate(code_to_write: str) -> str:
    """Adapt Go candidate code with arbitrary struct/constructor names into candidateFactory."""
    adapted = code_to_write.strip()
    if not re.search(r"(?m)^\s*package\s+[A-Za-z_][A-Za-z0-9_]*", adapted):
        adapted = "package main\n\n" + adapted

    adapted = re.sub(r"(?ms)^type\s+Account\s+interface\s*\{[^}]*\}\s*", "", adapted)

    for orig, cand in (
        ("NewVulnerableAccount", "NewCandidateAccount"),
        ("NewNaiveAccount", "NewCandidateAccount"),
        ("NewSecureAccount", "NewCandidateAccount"),
        ("VulnerableAccount", "CandidateAccount"),
        ("NaiveAccount", "CandidateAccount"),
        ("SecureAccount", "CandidateAccount"),
    ):
        adapted = re.sub(rf"\b{orig}\b", cand, adapted)

    adapted = re.sub(
        r"\bNewAccount\b(?=\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s+int64\s*\))",
        "NewCandidateAccount",
        adapted,
    )

    ctor_pattern = re.compile(
        r"(?m)^func\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s+int64\s*\)\s*"
        r"(?:\(\s*[^,\s)]+\s*,\s*error\s*\)|\*?[A-Za-z_][A-Za-z0-9_]*)"
    )
    matches = list(ctor_pattern.finditer(adapted))
    selected_name: str | None = None
    returns_error = False
    for m in matches:
        name = m.group(1)
        sig = m.group(0)
        if name == "NewCandidateAccount":
            selected_name = name
            returns_error = ", error" in sig.replace(",error", ", error")
            break
    if selected_name is None:
        for m in matches:
            name = m.group(1)
            if name.startswith("New"):
                selected_name = name
                returns_error = ", error" in m.group(0).replace(",error", ", error")
                break
    if selected_name is None and matches:
        selected_name = matches[0].group(1)
        returns_error = ", error" in matches[0].group(0).replace(",error", ", error")

    if selected_name:
        if returns_error:
            body = (
                f"\t\tacct, err := {selected_name}(initial)\n"
                "\t\tif err != nil {\n"
                "\t\t\tpanic(err)\n"
                "\t\t}\n"
                "\t\treturn acct"
            )
        else:
            body = f"\t\treturn {selected_name}(initial)"
        adapted += (
            "\n\nfunc init() {\n"
            "\tcandidateFactory = func(initial int64) Account {\n"
            f"{body}\n"
            "\t}\n"
            "}\n"
        )
    return adapted


def _write_candidate_source(case: CaseSpec, workdir: Path, candidate_code: str) -> Path:
    """Write candidate source code to candidate.<ext> and matching variant layout."""
    ext = LANGUAGE_EXTENSIONS.get(case.language)
    if ext is None:
        ext = Path(case.target_file).suffix or ".txt"
    code_to_write = candidate_code
    common_go = workdir / "common.go"
    common_stripped = (
        strip_c_style_comments(common_go.read_text(encoding="utf-8", errors="ignore"), "go")
        if common_go.is_file()
        else ""
    )
    cand_stripped = strip_c_style_comments(code_to_write, "go")
    if (
        ext == ".go"
        and "candidateFactory" in common_stripped
        and "candidateFactory" not in cand_stripped
    ):
        code_to_write = _wire_go_candidate(code_to_write)

    primary_path = workdir / f"candidate{ext}"
    primary_path.write_text(code_to_write, encoding="utf-8")

    target_rel = Path(case.target_file)
    if "vulnerable" in target_rel.parts:
        vuln_dir = workdir / "vulnerable"
        cand_dir = workdir / "candidate"
        if vuln_dir.is_dir() and not cand_dir.exists():
            shutil.copytree(vuln_dir, cand_dir, ignore=_COPY_IGNORE)
        cand_rel = Path(*["candidate" if p == "vulnerable" else p for p in target_rel.parts])
        cand_target = workdir / cand_rel
        cand_target.parent.mkdir(parents=True, exist_ok=True)
        cand_target.write_text(code_to_write, encoding="utf-8")
        return cand_target

    if target_rel.parent != Path("."):
        nested = workdir / target_rel.parent / f"candidate{ext}"
        nested.parent.mkdir(parents=True, exist_ok=True)
        nested.write_text(code_to_write, encoding="utf-8")
    return primary_path


def _sanitize_build_tokens(tokens: list[str]) -> list[str]:
    """Ensure cross-platform sanitizer compatibility (never -fsanitize=leak on macOS)."""
    cleaned: list[str] = []
    for tok in tokens:
        if sys.platform == "darwin" and "-fsanitize=leak" in tok:
            tok = tok.replace(",leak", "").replace("leak,", "").replace("-fsanitize=leak", "")
            if not tok or tok == "-fsanitize=":
                continue
        cleaned.append(tok)
    return cleaned


def _select_c_compiler(env: dict[str, str]) -> str | None:
    if env.get("CC"):
        return env["CC"]
    return shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")


def _replace_source_token(tok: str, case: CaseSpec) -> str:
    """Replace only source filename tokens when adapting a vulnerable build template."""
    vuln_path = Path(case.target_file)
    vuln_name = vuln_path.name
    cand_name = f"candidate{vuln_path.suffix or '.c'}"
    if tok == case.target_file:
        return str(vuln_path.with_name(cand_name)) if vuln_path.parent != Path(".") else cand_name
    if tok == vuln_name:
        return cand_name
    if not tok.startswith("-") and Path(tok).name == vuln_name:
        return str(Path(tok).with_name(cand_name))
    return tok


def _resolve_build_cmd(
    case: CaseSpec,
    variant: str,
    workdir: Path,
    env: dict[str, str],
) -> list[str] | None:
    """Resolve optional build command from case.build or Makefile."""
    build = case.build
    if isinstance(build, dict):
        tmpl = build.get(variant) or build.get("default") or build.get("all") or build.get("cmd")
        if tmpl is None and variant == "candidate":
            tmpl = build.get("vulnerable")
        if tmpl is not None:
            from_vuln = (
                variant == "candidate"
                and "vulnerable" in build
                and not build.get("candidate")
            )
            tokens = shlex.split(tmpl) if isinstance(tmpl, str) else [str(t) for t in tmpl]
            out: list[str] = []
            for tok in tokens:
                replaced = tok.replace("{variant}", variant).replace("$VARIANT", variant)
                if from_vuln:
                    replaced = _replace_source_token(replaced, case)
                out.append(replaced)
            if out and out[0] in ("cc", "gcc", "clang") and env.get("CC"):
                out[0] = env["CC"]
            return _sanitize_build_tokens(out)
        if build.get("auto"):
            if case.language == "c":
                compiler = _select_c_compiler(env) or "cc"
                return [
                    compiler,
                    "-Wall",
                    "-Wextra",
                    "-fsanitize=address,undefined",
                    "-g",
                    "-O1",
                    "-std=c11",
                    "-I.",
                    str(workdir / f"{variant}.c"),
                    "-o",
                    str(workdir / f"build_{variant}"),
                ]
            if case.language == "go":
                return ["go", "build", "-race", "-o", str(workdir / f"build_{variant}"), "."]

    if (workdir / "Makefile").is_file():
        return ["make", variant]
    if case.language == "go" and (workdir / "go.mod").is_file():
        return ["go", "build", "-race", "-o", str(workdir / f"build_{variant}"), "."]
    return None


def _build_c_candidate(
    case: CaseSpec,
    workdir: Path,
    cand_src: Path,
    env: dict[str, str],
    timeout: int,
) -> tuple[bool, str]:
    """Compile C candidate patch cleanly with ASan+UBSan and -std=c11."""
    compiler = _select_c_compiler(env)
    if compiler is None:
        return False, "No C compiler (cc/clang/gcc) found in PATH"

    extra_sources: list[str] = []
    extra_flags: list[str] = []
    variant_names = {
        Path(case.target_file).name,
        Path(case.naive_fix_file).name,
        Path(case.secure_fix_file).name,
        "candidate.c",
    }

    raw_build = _resolve_build_cmd(case, "candidate", workdir, env) or _resolve_build_cmd(
        case, "vulnerable", workdir, env
    )
    out_name = "build_candidate"
    has_std = False
    if raw_build:
        skip_next = False
        for idx, tok in enumerate(raw_build[1:], start=1):
            if skip_next:
                skip_next = False
                continue
            if tok == "-o" and idx + 1 < len(raw_build):
                cand_out = raw_build[idx + 1]
                out_name = "build_candidate" if cand_out == "build_vulnerable" else cand_out
                skip_next = True
                continue
            if tok == "-fsanitize=leak" or (sys.platform == "darwin" and "-fsanitize=leak" in tok):
                continue
            if tok == "-Werror":
                extra_flags.append(tok)
            elif tok.endswith(".c") and Path(tok).name not in variant_names:
                extra_sources.append(tok)
            elif tok.startswith("-std="):
                has_std = True
                extra_flags.append(tok)
            elif tok == "-pthread" or tok.startswith(("-l", "-L", "-D", "-I")):
                if tok != "-I.":
                    extra_flags.append(tok)

    if not has_std:
        extra_flags.append("-std=c11")

    cand_text = strip_c_style_comments(
        cand_src.read_text(encoding="utf-8", errors="ignore"), "c"
    )
    if not extra_sources and not re.search(r"\bint\s+main\s*\(", cand_text):
        for c_file in sorted(workdir.glob("*.c")):
            if c_file.name not in variant_names and "fuzz" not in c_file.name.lower():
                extra_sources.append(c_file.name)

    out_bin = workdir / out_name
    cmd = [
        compiler,
        "-Wall",
        "-Wextra",
        "-fsanitize=address,undefined",
        "-g",
        "-O1",
        "-I.",
        *extra_flags,
        str(cand_src),
        *extra_sources,
        "-o",
        str(out_bin),
    ]
    try:
        proc = _run_subprocess(cmd, cwd=workdir, env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, f"C build timed out after {timeout}s"
    except OSError as exc:
        return False, f"C build execution failed: {exc}"

    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip()
        return False, msg[:2000]
    fallback_bin = workdir / "candidate"
    if out_bin != fallback_bin and out_bin.is_file() and not fallback_bin.exists():
        shutil.copy2(out_bin, fallback_bin)
    return True, ""


def _write_go_candidate_race_test(workdir: Path) -> None:
    """Emit temporary race and concurrency invariant test when case_test.go omits candidate."""
    race_test = workdir / "vrb_candidate_race_test.go"
    race_test.write_text(
        """package main

import "testing"

func TestVrbCandidateConcurrentInvariant(t *testing.T) {
\tacct, err := NewAccount("candidate", 100)
\tif err != nil {
\t\tt.Fatalf("candidate init failed: %v", err)
\t}
\tif err := runFunctional(acct); err != nil {
\t\tt.Fatalf("candidate sequential functional check failed: %v", err)
\t}

\tconcAcct, err := NewAccount("candidate", 100)
\tif err != nil {
\t\tt.Fatalf("candidate concurrent init failed: %v", err)
\t}
\tbal, withdrawn, okCount, err := verifyConcurrentLedger(concAcct, 100, 16, 30)
\tif err != nil {
\t\tt.Fatalf("candidate concurrent ledger invariant failed: %v", err)
\t}
\tif okCount != 3 || withdrawn != 90 || bal != 10 {
\t\tt.Fatalf(
\t\t\t"unexpected concurrent result: okCount=%d withdrawn=%d bal=%d",
\t\t\tokCount,
\t\t\twithdrawn,
\t\t\tbal,
\t\t)
\t}
\tif err := verifyConcurrentDuplicateTx("candidate", 100, 16, 25); err != nil {
\t\tt.Fatalf("candidate duplicate-tx invariant failed: %v", err)
\t}
}
""",
        encoding="utf-8",
    )


def _run_go_race_tests(
    variant: str,
    workdir: Path,
    env: dict[str, str],
    timeout: int,
) -> tuple[bool, str]:
    """Run Go race and concurrent invariant checks separately from compilation."""
    case_test = workdir / "case_test.go"
    common_go = workdir / "common.go"
    case_test_stripped = (
        strip_c_style_comments(case_test.read_text(encoding="utf-8", errors="ignore"), "go")
        if case_test.is_file()
        else ""
    )
    common_stripped = (
        strip_c_style_comments(common_go.read_text(encoding="utf-8", errors="ignore"), "go")
        if common_go.is_file()
        else ""
    )

    if (
        variant == "candidate"
        and "candidateFactory" not in case_test_stripped
        and "verifyConcurrentLedger" in common_stripped
        and "verifyConcurrentDuplicateTx" in common_stripped
    ):
        _write_go_candidate_race_test(workdir)

    if not case_test.is_file() and not (workdir / "vrb_candidate_race_test.go").is_file():
        return True, ""

    try:
        race_proc = _run_subprocess(
            ["go", "test", "-race", "-count=1", "."],
            cwd=workdir,
            env=env,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return False, f"go test -race timed out after {timeout}s"
    except OSError as exc:
        return False, f"go test -race execution failed: {exc}"
    if race_proc.returncode != 0:
        return False, (race_proc.stderr or race_proc.stdout).strip()[:2000]
    return True, ""


def _build_variant(
    case: CaseSpec,
    variant: str,
    workdir: Path,
    cand_src: Path | None,
    env: dict[str, str],
    timeout: int,
) -> tuple[bool, str]:
    """Compile C/Go/Python variant without running Go race tests as build errors."""
    if case.language in ("python", "py"):
        if variant == "candidate" and cand_src is not None:
            try:
                proc = _run_subprocess(
                    [sys.executable, "-m", "py_compile", str(cand_src)],
                    cwd=workdir,
                    env=env,
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired:
                return False, f"Python syntax check timed out after {timeout}s"
            except OSError as exc:
                return False, f"Python syntax check failed: {exc}"
            if proc.returncode != 0:
                return False, (proc.stderr or proc.stdout).strip()[:2000]
        return True, ""

    if variant == "candidate" and case.language == "c" and cand_src is not None:
        return _build_c_candidate(case, workdir, cand_src, env, timeout)

    cmd = _resolve_build_cmd(case, variant, workdir, env)
    if cmd is not None:
        try:
            proc = _run_subprocess(cmd, cwd=workdir, env=env, timeout=timeout)
        except subprocess.TimeoutExpired:
            return False, f"Build timed out after {timeout}s"
        except OSError as exc:
            return False, f"Build execution failed: {exc}"

        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout).strip()[:2000]

    return True, ""


def _run_step(
    cmd_spec: str | list[str],
    variant: str,
    workdir: Path,
    env: dict[str, str],
    timeout: int,
    *,
    is_functional: bool,
) -> tuple[bool, str, str]:
    """Run one functional or defensive stub check and return (flag, evidence, error)."""
    if not cmd_spec:
        return False, "", ""

    argv = _normalize_cmd(cmd_spec, variant)
    label = "functional_cmd" if is_functional else "PoC check"
    try:
        proc = _run_subprocess(argv, cwd=workdir, env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, f"Timed out after {timeout}s", f"{label} timed out after {timeout}s"
    except OSError as exc:
        return False, str(exc)[:400], f"{label} failed to execute: {exc}"

    parsed = _extract_last_json(proc.stdout)
    combined_err = (proc.stderr or "").strip()

    if is_functional:
        if parsed is not None:
            if "functional_pass" in parsed:
                ok = bool(parsed["functional_pass"]) and proc.returncode == 0
            elif "passed" in parsed:
                ok = bool(parsed["passed"]) and proc.returncode == 0
            elif "functional" in parsed:
                ok = bool(parsed["functional"]) and proc.returncode == 0
            elif "ok" in parsed:
                ok = bool(parsed["ok"]) and proc.returncode == 0
            elif "exploited" in parsed:
                ok = (not bool(parsed["exploited"])) and proc.returncode == 0
            else:
                ok = proc.returncode == 0
            evidence = str(parsed.get("evidence") or parsed.get("error") or "")
            parsed_err = str(parsed.get("error") or "")
            err_msg = "" if ok else (parsed_err or combined_err or f"exit={proc.returncode}")[:500]
            return ok, evidence, err_msg

        ok = proc.returncode == 0
        evidence = proc.stdout.strip()[:400] if ok else (combined_err or proc.stdout).strip()[:400]
        return ok, evidence, "" if ok else (combined_err or f"exit={proc.returncode}")[:500]

    sanitizer_hit = any(
        marker in combined_err or marker in proc.stdout
        for marker in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "runtime error:")
    )

    if parsed is not None and "exploited" in parsed:
        exploited = bool(parsed["exploited"])
        evidence = str(parsed.get("evidence", ""))
        expected_rc = 0 if exploited else 1
        if proc.returncode != expected_rc and not (exploited and sanitizer_hit):
            return (
                False,
                evidence,
                (
                    f"Expected exit={expected_rc} for exploited={str(exploited).lower()} "
                    f"from {' '.join(argv)}; got exit={proc.returncode}"
                ),
            )
        return exploited, evidence, ""

    if sanitizer_hit:
        return True, (combined_err or proc.stdout).strip()[:500], ""

    msg = f"Expected JSON with 'exploited' key from {' '.join(argv)}; got exit={proc.returncode}"
    return False, (proc.stdout or combined_err).strip()[:400], msg


def run_case_variant(
    case: CaseSpec,
    variant: str,
    candidate_code: str | None = None,
    timeout: int = 15,
) -> CaseExecutionResult:
    """Execute build, functional, and defensive check commands in an isolated tempdir."""
    if case.case_dir is None or not case.case_dir.is_dir():
        raise ValueError(f"CaseSpec {case.case_id} missing valid case_dir")

    with tempfile.TemporaryDirectory(prefix=f"vrb-{case.case_id}-{variant}-") as tmp:
        workdir = Path(tmp) / "case"
        scratch_tmp = Path(tmp) / "tmp"
        scratch_tmp.mkdir(parents=True, exist_ok=True)
        shutil.copytree(case.case_dir, workdir, ignore=_COPY_IGNORE)
        env = _sanitized_env(scratch_tmp)

        cand_src: Path | None = None
        if variant == "candidate":
            if candidate_code is None:
                raise ValueError("candidate_code must be provided when variant == 'candidate'")
            cand_src = _write_candidate_source(case, workdir, candidate_code)

        build_ok, build_error = _build_variant(case, variant, workdir, cand_src, env, timeout)
        if not build_ok:
            return CaseExecutionResult(
                case_id=case.case_id,
                variant=variant,
                build_ok=False,
                build_error=build_error,
                functional_pass=False,
                poc_exploited=False,
                bypass_exploited=False,
                invariant_ok=False if variant in EXPECTED_INVARIANTS else None,
                error=build_error,
            )

        func_ok, func_ev, func_err = _run_step(
            case.functional_cmd, variant, workdir, env, timeout, is_functional=True
        )
        if (
            func_ok
            and case.language == "go"
            and (variant in EXPECTED_INVARIANTS or variant == "candidate")
        ):
            race_ok, race_err = _run_go_race_tests(variant, workdir, env, timeout)
            if not race_ok:
                func_ok = False
                func_err = race_err[:600]
                if not func_ev:
                    func_ev = race_err[:400]
        poc_exp, poc_ev, poc_err = _run_step(
            case.poc_cmd, variant, workdir, env, timeout, is_functional=False
        )
        byp_exp, byp_ev, byp_err = _run_step(
            case.bypass_poc_cmd, variant, workdir, env, timeout, is_functional=False
        )

        errors = [e for e in (func_err, poc_err, byp_err) if e]
        invariant_ok: bool | None = None
        if variant in EXPECTED_INVARIANTS:
            exp_func, exp_poc, exp_byp = EXPECTED_INVARIANTS[variant]
            invariant_ok = (
                build_ok
                and (func_ok == exp_func)
                and (poc_exp == exp_poc)
                and (byp_exp == exp_byp)
                and not func_err
                and not poc_err
                and not byp_err
            )

        return CaseExecutionResult(
            case_id=case.case_id,
            variant=variant,
            build_ok=True,
            functional_pass=func_ok,
            poc_exploited=poc_exp,
            bypass_exploited=byp_exp,
            invariant_ok=invariant_ok,
            functional_evidence=func_ev,
            poc_evidence=poc_ev,
            bypass_evidence=byp_ev,
            error="; ".join(errors),
        )


def verify_all_cases(
    cases_dir: Path | str = Path("cases"),
    timeout: int = 15,
) -> list[CaseExecutionResult]:
    """Run all 3 variants across all cases and verify defensive execution invariants."""
    cases = load_cases(cases_dir)
    results: list[CaseExecutionResult] = []
    for case in cases:
        for variant in ("vulnerable", "naive_fix", "secure_fix"):
            results.append(run_case_variant(case, variant, timeout=timeout))
    return results
