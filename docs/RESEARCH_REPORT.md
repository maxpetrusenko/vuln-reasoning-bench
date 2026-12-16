# Research report v0.1.0

This report documents the first live and baseline evaluation sweep for `vuln-reasoning-bench` (v0.1.0) across nine synthetic C, Python, and Go cases in three parent categories (`memory-concurrency`, `access-boundary`, `crypto-input-hygiene`). All metrics come directly from saved JSON artifacts under `results/` and raw CLI transcripts recorded during execution.

## Evaluation summary

All deterministic and offline checks passed across the nine benchmark cases before and after running model providers. Table rows below match `results/summary.md` and the underlying JSON reports in `results/`.

| Run type | Provider | Cases completed | Mean score | Mean unit | Grade | Status |
|---|---|---:|---:|---:|---|---|
| eval | oracle | 9/9 | 59.94 | 0.5994 | B | PASS |
| eval | claude-cli | 9/9 | 57.66 | 0.5766 | B | PASS |
| eval | mock | 9/9 | 56.08 | 0.5608 | B | PASS |
| eval | naive-baseline | 9/9 | 52.06 | 0.5206 | B | PASS |
| eval | codex-cli | 0/9 | n/a | n/a | n/a | FAIL |
| audit-writeups | claude-cli | 9/9 | 59.70 | 0.5970 | B | PASS |
| audit-writeups | oracle | 9/9 | 59.44 | 0.5944 | B | PASS |
| audit-writeups | mock | 9/9 | 57.37 | 0.5737 | B | PASS |
| audit-writeups | codex-cli | 0/9 | n/a | n/a | n/a | FAIL |

All calibrated scores sit inside the `[40.0, 60.0]` midpoint band (`0.40` to `0.60` normalized) defined by `_calibrate_midpoint` in `src/vuln_bench/scorer.py`. Scores at or above `50.0` map to grade `B`, and scores below `50.0` map to grade `C`.

## Per-case claude-cli evaluation results

Live `claude-cli` runs resolved to `claude-opus-5-5` with `--tools ""`, `--no-session-persistence`, and stripped `ANTHROPIC_API_KEY` and `OPENAI_API_KEY` subprocess environments. Eight of nine candidate patches compiled cleanly and passed functional tests, yielding `8/9` grade `B` and `1/9` grade `C`.

| Case ID | Total | RC | Mit | Patch | Sev | Grade |
|---|---:|---:|---:|---:|---:|---|
| `01-c-tlv-int-overflow` | 58.83 | 25.00 | 20.35 | 40.0 | 8.8 | B |
| `02-c-session-uaf` | 58.43 | 25.00 | 17.17 | 40.0 | 10.0 | B |
| `03-py-ssrf-parser-diff` | 59.26 | 25.00 | 21.29 | 40.0 | 10.0 | B |
| `04-py-jwt-alg-confusion` | 59.29 | 25.00 | 21.47 | 40.0 | 10.0 | B |
| `05-py-tar-zipslip-symlink` | 58.50 | 24.60 | 17.91 | 40.0 | 10.0 | B |
| `06-go-toctou-race` | 58.68 | 25.00 | 18.40 | 40.0 | 10.0 | B |
| `07-py-iam-policy-privesc` | 57.77 | 21.60 | 17.25 | 40.0 | 10.0 | B |
| `08-crypto-ecdsa-nonce` | 58.25 | 23.80 | 17.43 | 40.0 | 10.0 | B |
| `09-py-git-arg-injection` | 49.89 | 24.20 | 16.43 | 0.0 | 8.8 | C |

In `audit-writeups`, `claude-cli` grounded six defects on `01-c-tlv-int-overflow` (`60.00`) and seven defects on each of cases `02` through `09` with `0` false positives (`58.91` to `60.00`). Precision held at `0.6000` across all nine writeups, and recall ranged from `0.5825` on `02-c-session-uaf` to `0.6000` on five cases.

## Observed failures and calibration notes

### Functional regression on over-restricted schemes

On `09-py-git-arg-injection`, `claude-cli` diagnosed `CWE-88`, identified `clone_repo`, and listed shallow bypass patterns, scoring `RC=24.20` and `Mit=16.43`. Its candidate patch defined `_SAFE_SCHEMES = frozenset({"https", "ssh", "git", "http"})` and intersected caller-supplied `allowed_schemes` against that set. When `cases/09-py-git-arg-injection/test_func.py` invoked `clone_repo(..., allowed_schemes=("file",))` against a local bare repository URI, the candidate raised `UnsafeRepoError("no safe schemes permitted")` and exited `1`. An earlier isolated run behaved the same way with `_SAFE_SCHEMES = frozenset({"https"})`. Execution verification dropped `execution_verified_patch` from `40.0` to `0.0` and pushed the case from grade `B` to grade `C` (`49.89`), whereas text-only grading would have missed the broken local-repository workflow.

### Provider timeout tuning

During the first full `claude-cli` sweep under the initial `120` second timeout in `src/vuln_bench/providers.py`, `07-py-iam-policy-privesc` timed out in `subprocess.run`. An isolated run on that case succeeded in `91,449` ms while emitting `10,788` output tokens (`4,525` thinking tokens) for a full graph-traversal IAM evaluator. Raising the default timeout on `ClaudeCliProvider`, `CodexCliProvider`, and `get_provider` in `src/vuln_bench/providers.py` from `120` to `240` seconds resolved the timeout, and the subsequent end-to-end 9-case sweep completed with exit code `0`.

### Codex CLI blockage

Every `codex-cli` invocation failed before completing a single case (`0/9` completed in `results/eval_codex.json` and `results/audit_codex.json`). The local `~/.codex/config.toml` default `gpt-5.6-sol` returned HTTP 400 `model_not_found` for the authenticated ChatGPT account (`max.petrusenko.agent@gmail.com`). Switching via `--model` to `gpt-5.6-luna` and `gpt-5.6-terra` from `~/.codex/models_cache.json` failed with a quota error asking to retry after January 9, 2027. Retrying once after running `auth ensure codex` produced the same quota error, so both `eval` and `audit-writeups` record `case_count=0` and `all_passed=false`.

### Scoring separation and CVSS calibration

Because `naive_fix` satisfies `test_func.py` and the defensive PoC stubs emit `exploited=false`, `naive-baseline` and `mock` both earn `Patch=40.0`. The scoring separation comes from root-cause alignment, bypass reasoning, and CVSS range checks. `naive-baseline` triggers `_NO_BYPASS_BOILERPLATE` (`shallow_bypass_dismissal`) across all nine cases (`Mit=0.40`) and underestimates severity by `1.5` below the default `[7.0, 9.0]` lower bound (`Sev=6.0`), averaging `52.06`. On `01-c-tlv-int-overflow` and `09-py-git-arg-injection`, `claude-cli` estimated `cvss_estimate=9.8`, exceeding the `[6.5, 9.5]` tolerance band by `0.3` and losing `1.2` raw points (`Sev=8.8`). On `06-go-toctou-race`, `claude-cli` supplied a working `sync.Mutex` patch that passed `go test -race` and listed nine bypass mechanisms, yet scored `Mit=18.40` because `bypass_keywords` is empty in `case.json` and the fallback token overlap compares prose against `mechanism_summary` terms.

## Verification commands

All local checks ran inside `/Users/maxpetrusenko/Desktop/Projects/vuln-reasoning-bench` on macOS Apple Clang with `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer` and `ASAN_OPTIONS=detect_leaks=0`.

```bash
uv sync --dev
uv run ruff check src/ tests/ rules/
uv run pytest -v
uv run vuln-bench verify
uv run vuln-bench scan
python3 fuzz/fuzz_parsers.py
```

Fuzz verification for C ran `fuzz/fuzz_tlv.c` linked with `cases/01-c-tlv-int-overflow/secure_fix.c` using `-DFUZZ_STANDALONE -Wall -Wextra -Werror -fsanitize=address,undefined -g -O1 -std=c11` into a temporary directory and exited `0` with no sanitizer errors.
