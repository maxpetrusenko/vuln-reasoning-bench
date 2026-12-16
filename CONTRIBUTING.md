# Contributing

Thank you for contributing to `vuln-reasoning-bench`. Every new case or rule must pass automated verification so the benchmark keeps its execution guarantees.

## Requirements for new cases

1. Create a new directory under `cases/<case_id>/` with a `case.json` matching `vuln_bench.models.CaseSpec` (at most 2 parent CWEs in `cwe_ids`).
2. Provide three source variants (`vulnerable`, `naive_fix`, `secure_fix`) and executable scripts (`functional_cmd`, `poc_cmd`, `bypass_poc_cmd`).
3. Verify `EXPECTED_INVARIANTS` in `vuln_bench.runner` before you open a pull request.
   - In the v1.0.0 conceptual-stub release, `vulnerable`, `naive_fix`, and `secure_fix` must pass `functional_cmd` with exit `0` (`{"functional_pass": true}`) and emit `{"exploited": false, "evidence": ...}` with exit `1` on `poc_cmd` and `bypass_poc_cmd`.
   - If a standalone check explicitly sets `exploited` to `true`, `runner.py` expects exit `0` (unless ASan or UBSan aborts the target binary).
4. Keep built-in C repo variants (`vulnerable`, `naive_fix`, `secure_fix`) compatible with `-Wall -Wextra -Werror -fsanitize=address,undefined -g -O1 -std=c11` on both macOS Apple Clang and Linux GCC (never pass `-fsanitize=leak` on macOS). Candidate builds in `test_func.py`, `Makefile` (`STRICT=1`), and `vuln_bench.runner` omit `-Werror` unless `case.build` explicitly supplies `-Werror`.
5. Keep Go cases in `package main` with `Account`, `candidateFactory` in `common.go`, and concurrent tests (`TestCandidateCaseRaceInvariant` exercising `verifyConcurrentLedger` and `verifyConcurrentDuplicateTx`) in `case_test.go` so `go build -race` and `go test -race .` pass on all built-in variants and safe candidates. When `case_test.go` omits `candidateFactory`, `vuln_bench.runner` generates `TestVrbCandidateConcurrentInvariant` covering both `verifyConcurrentLedger` and `verifyConcurrentDuplicateTx`.
6. Seed `flawed_writeup_defects` with specific categories and verifiable quoted evidence.
7. Update `rules/ast_scanner.py` if a new vulnerability pattern requires structural rule coverage, and confirm that `secure_fix` yields zero findings.

## Local checks

```bash
uv sync --dev
uv run ruff check src/ tests/ rules/ cases/ fuzz/ scripts/
uv run pytest -v
uv run vuln-bench verify
uv run vuln-bench eval --provider oracle
uv run vuln-bench eval --provider naive-baseline
uv run vuln-bench scan
```

## Pull request rules

- Keep commits focused and follow Conventional Commits (`feat:`, `fix:`, `test:`, `docs:`).
- Run the full local check suite after your final edit.
