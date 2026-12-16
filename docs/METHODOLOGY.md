# Evaluation methodology

## Release scope and placeholder status

Version `1.0.0` covers 9 self-contained cases across C, Python, and Go in three parent categories (`memory-concurrency`, `access-boundary`, `crypto-input-hygiene`). In this release, `poc.py` and `bypass_poc.py` act as conceptual verification stubs (`{"exploited": false, "evidence": "<conceptual_placeholder>"}`, exit `1`) rather than live exploit payloads. Candidate evaluation verifies clean compilation, functional tests, and Case 06 Go concurrent ledger and duplicate-transaction invariants (`verifyConcurrentLedger` and `verifyConcurrentDuplicateTx`) while scores calibrate linearly onto the bounded `[40.0, 60.0]` midpoint band (`0.40-0.60` normalized, grade `B` or `C`).

## Defensive verification matrix

Each benchmark case provides three code variants (`vulnerable`, `naive_fix`, `secure_fix`) and three executable checks (`functional_cmd`, `poc_cmd`, `bypass_poc_cmd`). Before evaluation runs, `vuln-bench verify` confirms all 27 variant runs pass defensive verification inside isolated temporary directories.

| Check | Requirement across all 3 variants |
|---|---|
| Build check | `build_ok=true` (repo C variants pass `-Wall -Wextra -Werror -fsanitize=address,undefined -g -O1 -std=c11` in `test_func.py` while `candidate` omits `-Werror` unless `case.build` sets it; Go passes `go build -race`) |
| Functional check | `test_func.py --variant <v>` exits `0` with `{"functional_pass": true}` and Go variants pass `go test -race -count=1 .` (`functional_pass=false` on runtime concurrency failures while `build_ok` stays `true` if compilation succeeded) |
| Conceptual verification stubs | `poc.py` and `bypass_poc.py` emit `{"exploited": false, ...}` with exit `1` |

`vuln_bench.runner` isolates each run in a fresh `TemporaryDirectory`, removes `HOME` and `GOCACHE` from inherited keys, and sets `HOME`, `TMPDIR`, `GOCACHE`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`, `PYTHONNOUSERSITE=1`, and `PYTHONDONTWRITEBYTECODE=1`. Subprocesses start in a new session (`start_new_session=True`), kill the process group via `os.killpg` on timeout, and apply POSIX `RLIMIT_CPU`, `RLIMIT_FSIZE`, and `RLIMIT_CORE=0` without `RLIMIT_AS` (since ASan and the Go runtime reserve large virtual address space). On macOS (`sys.platform == "darwin"`), the runner sets `ASAN_OPTIONS=detect_leaks=0` and sets `DEVELOPER_DIR` to `/Applications/Xcode.app/Contents/Developer` only when both `CC` and `DEVELOPER_DIR` are unset. C compiler resolution prefers `CC`, then `cc`, `clang`, and `gcc`.

## Parent categories and static checks

Cases group into three parent categories (`memory-concurrency`, `access-boundary`, `crypto-input-hygiene`), with `vuln_bench.models` exporting `_CATEGORY_ALIASES` (mapping `jwt` to `access-boundary` alongside `CWE-347`) and `infer_parent_category`. Static inspection runs through `rules/ast_scanner.py` with illustrative pattern definitions in `rules/semgrep/high-level-categories.yaml`.

- `memory-concurrency` covers fixed-width size arithmetic, lifetime ownership tracking, and single-lock critical sections.
- `access-boundary` covers canonical path containment, outbound IP validation, algorithm pinning, and authorization boundaries.
- `crypto-input-hygiene` covers deterministic RFC 6979 nonces and command argument isolation.

## Neutral midpoint score calibration

`score_eval_case` and `score_writeup_audit` evaluate schema validity, parent category and CWE alignment (`<= 2` parent CWEs), exact or `Class.method` target symbol validation against module, class, and header declarations in `vulnerable.*` (excluding Python function-local variables), defensive mitigation clarity, and clean build/functional execution of `proposed_patch_code` when provided. When `answer_key.affected_symbol` is empty, `OracleProvider.analyze_case` extracts the primary entrypoint symbol from `vulnerable.*` using the shared symbol module instead of falling back to `case.target_file`. Concept matching uses word-boundary `\b...\b` regexes to block substring traps, keeps `"check"` out of `_STOPWORDS`, rejects boilerplate dismissals (`None`, `N/A`, `Zero bypasses`), and deduplicates quoted writeup evidence spans. Final scores (including `WriteupAuditScore.f1_score`) map linearly onto `[40.0, 60.0]` (`0.40-0.60` normalized, grade `B` for `>= 50.0` and `C` below `50.0`) so outputs avoid saturated `0.0` or `1.0` extremes and penalize CWE dumping. In `vuln-bench report`, `summary.md` labels run completion `DONE` or `ERROR`.

Candidate code from `proposed_patch_code` is copied into a fresh `TemporaryDirectory` as `candidate.<ext>` and verified with `py_compile`, `go build -race` (`build_ok`) followed by `test_func.py` and `go test -race -count=1 .` (`functional_pass`, running `TestCandidateCaseRaceInvariant` or the generated `TestVrbCandidateConcurrentInvariant` fallback with `verifyConcurrentLedger` and `verifyConcurrentDuplicateTx` for Case 06), or C ASan+UBSan compilation (honoring explicit `case.build` flags without scanning `test_func.py` for `"-Werror"` and stripping C comments before `int main(` checks) plus `test_func.py --variant candidate`.

## Prompt and environment isolation

Prompts built by `vuln_bench.providers` omit `Title` and `Category`, replace `Case ID` slugs with opaque labels (`Case: case-01` to `case-09`), strip comments and docstrings from the `vulnerable` source, and expose only non-leaking metadata plus clean caller signature contracts for Go Case 06 (`Account` / `NewVulnerableAccount`) and Case 09 (`allowed_schemes`). Reference patches, mechanism summaries, and answer keys stay excluded from prompts. `claude-cli` runs in an empty temporary working directory with `--setting-sources ""`, `--tools ""`, and `--no-session-persistence`, while `codex-cli` runs in an empty temporary directory with `--sandbox read-only --ephemeral --skip-git-repo-check`. Both CLI providers strip `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_BASE_URL`, `OPENAI_API_KEY`, `OPENAI_BASE_URL`, and `CODEX_API_KEY` from subprocess environments, decode JSON via `json.JSONDecoder().raw_decode`, log `model`, `cli_version`, `prompt_hash`, and sanitized `argv` in `raw/` metadata, and retain `stderr[-600:]` tails cleanly through `vuln_bench.cli`.
