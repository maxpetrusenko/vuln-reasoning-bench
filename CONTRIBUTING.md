# Contributing

Thank you for contributing to `vuln-reasoning-bench`. Every new case or rule must pass automated verification so the benchmark keeps its execution guarantees.

## Requirements for new cases

1. Create a new directory under `cases/<case_id>/` with a `case.json` matching `vuln_bench.models.CaseSpec`.
2. Provide three source variants (`target_file`, `naive_fix_file`, `secure_fix_file`) and test scripts (`functional_cmd`, `poc_cmd`, `bypass_poc_cmd`) emitting single-line JSON `{"exploited": bool, "evidence": str}` for exploit checks.
3. Verify the 3x3 invariant before opening a pull request.
   - `vulnerable` passes functional tests and fails both `poc_cmd` and `bypass_poc_cmd` (exploited equals `true`).
   - `naive_fix` passes functional tests, blocks `poc_cmd` (exploited equals `false`), and fails `bypass_poc_cmd` (exploited equals `true`).
   - `secure_fix` passes functional tests and blocks both `poc_cmd` and `bypass_poc_cmd` (exploited equals `false`).
4. Seed `flawed_writeup_defects` with specific categories and verifiable quoted evidence.
5. Update `rules/ast_scanner.py` if a new vulnerability pattern requires rule coverage, ensuring `secure_fix` yields zero findings.

## Local checks

```bash
uv sync --dev
uv run ruff check src/ tests/ rules/
uv run pytest -v
uv run vuln-bench verify
uv run vuln-bench eval --provider oracle
uv run vuln-bench eval --provider naive-baseline
uv run vuln-bench scan
```

## Pull request rules

- Keep commits focused and follow Conventional Commits (`feat:`, `fix:`, `test:`, `docs:`).
- Verify C cases compile cleanly with `-Wall -Wextra -fsanitize=address,undefined` on both macOS Clang and Linux GCC (never pass `-fsanitize=leak` on macOS).
- Run the full local check suite after your final edit.
