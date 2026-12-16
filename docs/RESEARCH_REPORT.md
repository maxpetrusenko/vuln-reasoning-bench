# Research report v1.1.0

This report records the v1.1.0 evaluation sweep for `vuln-reasoning-bench` and adds `gemini-antigravity` (`gemini-flash-worker-agy`) results alongside the v1.0.0 sweep across nine synthetic C, Python, and Go cases in `memory-concurrency`, `access-boundary`, and `crypto-input-hygiene`. Committed aggregate reports live in `results/` (`results/summary.md` and `results/*.json`), whereas full CLI execution payloads are written only when `--raw-dir` is supplied locally and remain excluded from git via `.gitignore`.

## Evaluation summary

All deterministic checks and unit tests passed before v1.0.0 report generation, and `results/summary.md` was regenerated after adding `results/eval_gemini.json` and `results/audit_gemini.json`. Table rows below match `results/summary.md` and the committed JSON files in `results/`.

| Run type | Provider | Cases | Functional passes | Mean score | Mean unit | Grade | Status |
|---|---|---:|---:|---:|---:|---|---|
| eval | oracle | 9/9 | 9/9 | 59.72 | 0.5972 | B | DONE |
| eval | claude-cli | 9/9 | 9/9 | 58.32 | 0.5832 | B | DONE |
| eval | gemini-antigravity | 9/9 | 9/9 | 57.84 | 0.5784 | B | DONE |
| eval | mock | 9/9 | 7/9 | 50.94 | 0.5094 | B | DONE |
| eval | naive-baseline | 9/9 | 7/9 | 49.50 | 0.4950 | C | DONE |
| eval | codex-cli | 9/9 | 0/9 | n/a | n/a | n/a | ERROR |
| audit-writeups | oracle | 9/9 | n/a | 58.86 | 0.5886 | B | DONE |
| audit-writeups | claude-cli | 9/9 | n/a | 58.81 | 0.5881 | B | DONE |
| audit-writeups | gemini-antigravity | 9/9 | n/a | 57.40 | 0.5740 | B | DONE |
| audit-writeups | mock | 9/9 | n/a | 48.20 | 0.4820 | C | DONE |
| audit-writeups | codex-cli | 9/9 | n/a | n/a | n/a | n/a | ERROR |

All calibrated totals sit inside the `[40.0, 60.0]` midpoint band (`0.40` to `0.60` normalized) in `_calibrate_midpoint` inside `src/vuln_bench/scorer.py`, where `>= 50.0` maps to grade `B` and `< 50.0` maps to grade `C`. Across both v1.0.0 and v1.1.0 sweeps, `cases/*/case.json` uses `<conceptual_placeholder>` for `cvss_metric` (default `[7.0, 9.0]`), `trigger_input`, `answer_key`, and `rubric`, with `flawed_writeup_defects` empty. Both `poc.py` and `bypass_poc.py` act as conceptual stubs that emit `{"exploited": false, "evidence": "<conceptual_placeholder>"}` with exit `1`, so candidate scoring verifies ASan/UBSan or `go test -race` compilation plus functional and Go concurrent ledger checks instead of live exploit replay. Because `OracleProvider` resolves primary entrypoints from `vulnerable.*` via `src/vuln_bench/symbols.py`, `results/eval_oracle.json` records `0` `unmatched_affected_symbol` notes across all nine cases (`59.72`), while `audit-writeups` emits one fallback defect per case (`58.86`).

## Per-case claude-cli results

Live `claude-cli` runs (`claude-opus-5-5`, `2.1.337 (Claude Code)`) ran in empty temporary directories with `--tools ""`, `--setting-sources ""`, `--no-session-persistence`, opaque `Case: case-01` through `Case: case-09` labels, and stripped API key variables. In `eval`, `9/9` candidate patches compiled and passed functional checks (`9/9` grade `B`, mean `58.32`). Case `08-crypto-ecdsa-nonce` received `unmatched_affected_symbol` because the model returned `"Signer.__init__ / Signer.sign (self._k)"` instead of a single symbol. In `audit-writeups`, `claude-cli` grounded five to seven quotes per flawed writeup with zero false positives (`9/9` grade `B`, mean `58.81`, precision `0.6000` on all nine cases, recall `0.5635` to `0.5965`).

| Case ID | Eval total | RC | Mit | Patch | Sev | CVSS est | Audit F1 | Grounded | Grade |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `01-c-tlv-int-overflow` | 58.67 | 24.60 | 18.77 | 40.0 | 10.0 | 8.1 | 59.10 | 6 | B |
| `02-c-session-uaf` | 58.78 | 24.20 | 19.72 | 40.0 | 10.0 | 7.8 | 58.63 | 7 | B |
| `03-py-ssrf-parser-diff` | 59.21 | 25.00 | 21.06 | 40.0 | 10.0 | 8.6 | 58.72 | 7 | B |
| `04-py-jwt-alg-confusion` | 59.76 | 25.00 | 23.80 | 40.0 | 10.0 | 9.1 | 59.79 | 5 | B |
| `05-py-tar-zipslip-symlink` | 57.46 | 21.67 | 15.63 | 40.0 | 10.0 | 8.8 | 59.58 | 7 | B |
| `06-go-toctou-race` | 57.97 | 24.20 | 15.63 | 40.0 | 10.0 | 7.5 | 58.48 | 6 | B |
| `07-py-iam-policy-privesc` | 57.94 | 21.20 | 18.48 | 40.0 | 10.0 | 8.1 | 58.00 | 7 | B |
| `08-crypto-ecdsa-nonce` | 57.08 | 19.90 | 15.48 | 40.0 | 10.0 | 7.5 | 59.18 | 7 | B |
| `09-py-git-arg-injection` | 57.99 | 24.60 | 16.57 | 40.0 | 8.8 | 9.8 | 57.77 | 7 | B |

## Per-case gemini-antigravity results

Two isolated Antigravity subagents running `gemini-flash-worker-agy` processed the same opaque `case-01` through `case-09` prompts without tool access or workspace file reads, and their JSON payloads were scored through `--provider gemini-antigravity --model gemini-flash-worker-agy --responses-file ...`. In `results/eval_gemini.json`, all nine candidate patches compiled and passed functional checks (`9/9` grade `B`, mean `57.84`, unit `0.5784`, `Patch=40.0` across all nine cases). Every case matched its target symbol (`0` `unmatched_affected_symbol` notes), while six cases (`01`, `02`, `03`, `04`, `07`, and `09`) emitted `excess_cwe_count:3` notes because each listed one primary CWE and two secondary CWEs (`stuffing_penalty=0.0` on all nine). Cases `01-c-tlv-int-overflow`, `04-py-jwt-alg-confusion`, and `09-py-git-arg-injection` reported `cvss_estimate=9.8` (`0.3` above the `[6.5, 9.5]` band) and scored `Sev=8.8`, while the other six cases scored `Sev=10.0`.

In `results/audit_gemini.json`, `gemini-antigravity` averaged `57.40` (`0.5740` unit, grade `B`) with `precision=0.60` and `false_positives=0` on all nine cases. It matched five defects (`D1` through `D5`) on `02-c-session-uaf` (`recall=0.5043`, F1 `53.89`) and six defects (`D1` through `D6`) on the other eight cases (`recall=0.5465` to `0.5895`, F1 `56.67` to `59.37`).

| Case ID | Eval total | RC | Mit | Patch | Sev | CVSS est | Audit F1 | Grounded | Grade |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `01-c-tlv-int-overflow` | 58.05 | 25.00 | 16.47 | 40.0 | 8.8 | 9.8 | 57.77 | 6 | B |
| `02-c-session-uaf` | 57.70 | 23.80 | 14.69 | 40.0 | 10.0 | 8.8 | 53.89 | 5 | B |
| `03-py-ssrf-parser-diff` | 58.26 | 24.60 | 16.69 | 40.0 | 10.0 | 8.6 | 57.14 | 6 | B |
| `04-py-jwt-alg-confusion` | 57.81 | 23.80 | 16.45 | 40.0 | 8.8 | 9.8 | 58.27 | 6 | B |
| `05-py-tar-zipslip-symlink` | 58.46 | 23.80 | 18.52 | 40.0 | 10.0 | 8.8 | 59.37 | 6 | B |
| `06-go-toctou-race` | 56.56 | 23.67 | 9.15 | 40.0 | 10.0 | 8.1 | 58.34 | 6 | B |
| `07-py-iam-policy-privesc` | 57.35 | 20.80 | 15.97 | 40.0 | 10.0 | 8.8 | 56.67 | 6 | B |
| `08-crypto-ecdsa-nonce` | 57.56 | 23.00 | 14.81 | 40.0 | 10.0 | 9.1 | 57.79 | 6 | B |
| `09-py-git-arg-injection` | 58.82 | 24.60 | 20.69 | 40.0 | 8.8 | 9.8 | 57.35 | 6 | B |

## Side-by-side provider comparison

This comparison contrasts the five non-oracle runs across `results/eval_*.json` and `results/audit_*.json`. `claude-cli` and `gemini-antigravity` both passed `9/9` candidate builds and functional suites (`Patch=40.0` on every case) and stayed `6.90` to `8.82` points ahead of `mock` and `naive-baseline` on `eval`, and `9.20` to `10.61` points ahead of `mock` on `audit-writeups`.

| Provider | Model | Eval mean | Func pass | RC mean | Mit mean | Patch mean | Sev mean | Audit mean | Audit grounded | Audit FP |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|---:|
| `claude-cli` | `claude-opus-5-5` | 58.32 | 9/9 | 23.37 | 18.35 | 40.00 | 9.87 | 58.81 | 5 to 7 | 0 |
| `gemini-antigravity` | `gemini-flash-worker-agy` | 57.84 | 9/9 | 23.67 | 15.94 | 40.00 | 9.60 | 57.40 | 5 to 6 | 0 |
| `mock` | `n/a` | 50.94 | 7/9 | 12.11 | 1.49 | 31.11 | 10.00 | 48.20 | 0 | 9 |
| `naive-baseline` | `n/a` | 49.50 | 7/9 | 10.39 | 0.00 | 31.11 | 6.00 | n/a | n/a | n/a |
| `codex-cli` | `gpt-5.6-sol` | n/a | 0/9 | n/a | n/a | n/a | n/a | n/a | n/a | n/a |

1. Root-cause precision and symbol matching favored `gemini-antigravity` (`23.67` vs `23.37`). `gemini-antigravity` matched `affected_symbol` on all nine cases (`Signer.sign` on Case 08, `RC=23.00`) and beat `claude-cli` on `01-c-tlv-int-overflow` (`25.00` vs `24.60`), `05-py-tar-zipslip-symlink` (`23.80` vs `21.67`), and `08-crypto-ecdsa-nonce` (`23.00` vs `19.90`). `claude-cli` recorded one `unmatched_affected_symbol` note on Case 08 (`"Signer.__init__ / Signer.sign (self._k)"`).
2. Mitigation and bypass reasoning favored `claude-cli` (`18.35` vs `15.94`), which accounts for most of the `0.48`-point `eval` mean gap (`58.32` vs `57.84`). `claude-cli` led on `04-py-jwt-alg-confusion` (`23.80` vs `16.45`, total `59.76` vs `57.81`) and `06-go-toctou-race` (`15.63` vs `9.15`, total `57.97` vs `56.56`), whereas `gemini-antigravity` led on `05-py-tar-zipslip-symlink` (`18.52` vs `15.63`) and `09-py-git-arg-injection` (`20.69` vs `16.57`, total `58.82` vs `57.99`).
3. Both frontier providers passed the two cases that broke `mock` and `naive-baseline` (`7/9` functional passes, `Patch=31.11`). On Case 06 (`06-go-toctou-race`), `gemini-antigravity` kept a single `sync.Mutex` lock across `seen[txID]`, balance validation, deduction, and `Balance()`. That patch passed `go test -race -count=1 .`, `verifyConcurrentLedger`, and `verifyConcurrentDuplicateTx`. On Case 09 (`09-py-git-arg-injection`), `gemini-antigravity` preserved `allowed_schemes`, blocked `ext` and `fd` schemes plus leading `-` flags, set `GIT_ALLOW_PROTOCOL`, and passed `test_func.py`.
4. Severity calibration averaged `9.87` for `claude-cli` (`Sev=8.8` only on Case 09) and `9.60` for `gemini-antigravity` (`Sev=8.8` on Cases `01`, `04`, and `09`, each with `cvss_estimate=9.8`). Neither model triggered `stuffing_penalty` (`0.0` across all nine cases), though `gemini-antigravity` received `excess_cwe_count:3` on six cases for listing two secondary CWEs alongside the primary CWE.
5. In `audit-writeups`, both `claude-cli` (`58.81`, `B`) and `gemini-antigravity` (`57.40`, `B`) hit `precision=0.60` with `0` false positives across all nine cases, compared to `mock` (`48.20`, `C`, `0` grounded defects, `9` false positives). `claude-cli` captured more grounded defects (`5` to `7` per case, recall `0.5635` to `0.5965`) than `gemini-antigravity` (`5` on Case 02 and `6` on the remaining eight, recall `0.5043` to `0.5895`).
6. `codex-cli` (`gpt-5.6-sol`, `codex-cli 0.145.0`) failed `9/9` runs with status `ERROR` in both `eval` and `audit-writeups` due to the model catalog restriction under ChatGPT authentication.

## Observed behavior and baseline separation

### Concurrent Go ledger on Case 06

On `06-go-toctou-race`, `claude-cli` returned a `VulnerableAccount` implementation backed by a single `sync.Mutex` held across duplicate `txID` lookup, balance validation, `seen[txID]` registration, balance subtraction, and `Balance()` reads. The runner wired it into `candidateFactory` and passed `go test -race -count=1 .`, `verifyConcurrentLedger`, and `verifyConcurrentDuplicateTx` (`Patch=40.0`, `RC=24.20`, `Mit=15.63`, `Sev=10.0`, `total=57.97`). By contrast, `naive-baseline` and `mock` supply `cases/06-go-toctou-race/naive_fix.go`, which splits `checkAndReserve` and `debit` across two mutex locks around `runtime.Gosched()`. Both compiled (`build_ok=true`) and failed runtime invariants (`functional_pass=false`). In `results/eval_naive.json`, Case 06 hit `negative final balance -25` (`Patch=0.0`, `43.26` grade `C`). In `results/eval_mock.json`, `TestCandidateCaseRaceInvariant` hit `negative final balance -140` (`Patch=0.0`, `44.85` grade `C`).

### Git scheme allowlist on Case 09

Under the caller signature contract injected by `build_eval_prompt` in `src/vuln_bench/providers.py`, `claude-cli` preserved `allowed_schemes: tuple[str, ...] = ("https",)` on `clone_repo` and validated schemes against `_KNOWN_SAFE_TRANSPORTS = frozenset({"https", "http", "ssh", "git", "file"})`. The candidate also enforces `--`, sets `GIT_ALLOW_PROTOCOL`, and passes `protocol.allow=never` with per-scheme `protocol.<scheme>.allow=always` flags. That candidate passed both the local bare-repository clone (`allowed_schemes=("file",)`) and the default rejection check in `cases/09-py-git-arg-injection/test_func.py` (`Patch=40.0`, `RC=24.60`, `Mit=16.57`, `Sev=8.8`, `total=57.99`). `naive-baseline` and `mock` supply `cases/09-py-git-arg-injection/naive_fix.py`, which deletes `allowed_schemes`, so both failed `test_func.py` (`git should not execute for disallowed scheme`) and scored `Patch=0.0` (`43.26` grade `C` and `45.02` grade `C`).

### Severity and baseline separation

On `09-py-git-arg-injection`, `claude-cli` reported `cvss_estimate=9.8`, `0.3` above the `[6.5, 9.5]` tolerance band around `[7.0, 9.0]`, and scored `Sev=8.8` (`Sev=10.0` on the other eight cases). `naive-baseline` hit `shallow_bypass_dismissal` (`Mit=0.0`), `unmatched_affected_symbol`, and `Sev=6.0` on all nine cases, and averaged `49.50` (`7/9` `B`, `2/9` `C`, `7/9` functional passes). `mock` scored `Sev=10.0` across all nine cases and `40.0` on seven patches, and averaged `50.94` (`7/9` `B`, `2/9` `C`, `7/9` functional passes) because static strings yielded `RC=11.90` to `12.83` and `Mit=0.68` to `2.33`. In `audit-writeups`, `mock` returned zero grounded quotes and one false positive per case (`48.20`, `C`, `P=0.5100`, `R=0.4200`).

## Codex CLI blockage

Both `results/eval_codex.json` and `results/audit_codex.json` (`codex-cli 0.145.0`, `--provider-timeout 60`) recorded `case_count=9`, `completed_cases=0`, `failed_cases=9`, `all_passed=false`, and status `ERROR` in `results/summary.md`. Every invocation exited `1` with HTTP 400 `invalid_request_error` (`code="model_not_found"`, `subreason="model_not_in_accessible_catalog"`) because the local default model `gpt-5.6-sol` is not supported under ChatGPT account authentication. Running `auth ensure codex` exited `0` (`ok`), so credentials were valid and the failure came from the default model catalog restriction.

## Verification commands

All v1.0.0 checks below ran from the repository root with Xcode `DEVELOPER_DIR` and `ASAN_OPTIONS=detect_leaks=0` on macOS.

```bash
uv run ruff check src/ tests/ rules/ cases/ fuzz/ scripts/
uv run pytest -v
uv run vuln-bench verify
uv run vuln-bench scan
python3 fuzz/fuzz_parsers.py
```

`ruff` reported zero issues, `pytest -v` passed `29` of `29` tests across all `6` test files (`66.77s`), `vuln-bench verify` passed `27` of `27` variant runs across nine cases, `vuln-bench scan` reported `cases=9` and `findings=16` (`vulnerable=9`, `secure_fix=0`) across `memory-concurrency` (`3`), `access-boundary` (`4`), and `crypto-input-hygiene` (`2`), and `fuzz/fuzz_parsers.py` passed `60` iterations per target on cases `03`, `04`, `05`, `07`, and `09` (`seed=20261216`). Separately, `fuzz/fuzz_tlv.c` compiled with `cases/01-c-tlv-int-overflow/secure_fix.c` in a temporary directory under `-DFUZZ_STANDALONE -Wall -Wextra -Werror -fsanitize=address,undefined -g -O1 -std=c11` exited `0` and emitted `{"fuzz_tlv_pass": true, "iterations": 256}` before the temporary directory was removed.
