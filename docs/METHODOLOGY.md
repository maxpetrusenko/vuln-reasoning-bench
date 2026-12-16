# Evaluation methodology

## Defensive verification matrix

Each benchmark case provides three code variants (`vulnerable`, `naive_fix`, `secure_fix`) and three executable checks (`functional_cmd`, `poc_cmd`, `bypass_poc_cmd`). Before evaluation runs, `vuln-bench verify` confirms all 27 variant runs satisfy defensive verification in isolated temporary directories.

| Check | Requirement across all 3 variants |
|---|---|
| Build check | `build_ok=true` (C compiles with `-Wall -Wextra -fsanitize=address,undefined -g -O1 -std=c11`, Go passes `go test -race`) |
| Functional check | `test_func.py --variant <v>` exits `0` with `{"functional_pass": true}` |
| Conceptual verification stubs | `poc.py` and `bypass_poc.py` emit `{"exploited": false, ...}` with exit `1` |

On macOS (`sys.platform == "darwin"`), the runner sets `ASAN_OPTIONS=detect_leaks=0` and points `DEVELOPER_DIR` to `/Applications/Xcode.app/Contents/Developer` when `CC` and `DEVELOPER_DIR` are unset, keeping `TMPDIR` isolated per run for `go test -race`.

## Parent categories and static checks

Cases group into three parent categories in `rules/semgrep/high-level-categories.yaml` and `rules/ast_scanner.py`.

- `memory-concurrency` covers fixed-width size arithmetic, lifetime ownership tracking, and single-lock critical sections.
- `access-boundary` covers canonical path containment, outbound IP validation, algorithm pinning, and authorization boundaries.
- `crypto-input-hygiene` covers deterministic RFC 6979 nonces and command argument isolation.

## Neutral midpoint score calibration

`score_eval_case` and `score_writeup_audit` evaluate schema validity, parent category and CWE alignment (`<= 2` parent CWEs), defensive mitigation clarity, and clean build/functional execution of `proposed_patch_code` when provided. Final scores map linearly onto `[40.0, 60.0]` (`0.40-0.60` normalized, grade `B` for `>= 50.0` and `C` below `50.0`), preventing saturated `0.0` or `1.0` extremes while penalizing CWE dumping and shallow boilerplate dismissals.

Candidate code from `proposed_patch_code` is copied into a fresh `TemporaryDirectory` as `candidate.<ext>` and verified with `py_compile`, `go build -race`, or C ASan+UBSan compilation plus `test_func.py --variant candidate`.

## Prompt and environment isolation

Prompts built by `vuln_bench.providers` expose only the `vulnerable` target source, case identifier, category, and flawed writeup text (for `audit-writeups`). Reference patches, mechanism summaries, and answer keys stay excluded from prompts. `claude-cli` runs with `--tools ""` and `--no-session-persistence`, `codex-cli` runs with `--sandbox read-only --ephemeral --skip-git-repo-check`, and both remove `ANTHROPIC_API_KEY` and `OPENAI_API_KEY` from subprocess environments.
