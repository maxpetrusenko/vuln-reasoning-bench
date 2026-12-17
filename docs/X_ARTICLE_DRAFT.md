# How an adversarial audit tore my v0.1.0 security benchmark down to 3/10

![Minimalist blueprint of parallel code verification lanes and gates](assets/hero-medium.png)

Most LLM security benchmarks test only a narrow slice of vulnerability work. [CyberSecEval](https://arxiv.org/abs/2312.04724) checks insecure code generation and SOC triage with static rules and model judges. [Cybench](https://arxiv.org/abs/2408.08926) scores 40 containerized Capture the Flag tasks on subtask progress. [CVE-Bench](https://arxiv.org/abs/2503.17332) measures live web exploitation across 40 NVD bugs in Docker sandboxes. [SEC-bench](https://arxiv.org/abs/2506.11791) automates repository reproduction under sanitizers, where tested agents reached 18.0% PoC generation and 34.0% patching.

I built [vuln-reasoning-bench](https://github.com/maxpetrusenko/vuln-reasoning-bench) to measure four things in one isolated run across nine C, Python, and Go cases (`memory-concurrency`, `access-boundary`, and `crypto-input-hygiene`). A model has to locate the root cause, anticipate patch bypasses, compile a working patch under sanitizers or `-race`, and ground writeup audit defects in verbatim quotes.

Then an internal review and an independent Claude audit tore v0.1.0 down to 3/10.

Every `eval` run scores four axes out of 100 raw points. Root-cause precision accounts for 25 points, exploitability and bypass reasoning for 25, execution-verified patching for 40, and severity calibration for 10, minus up to 15 points for CWE or keyword stuffing. `_calibrate_midpoint` maps that raw total linearly onto `[40.0, 60.0]` (`0.40` to `0.60` normalized, Grade `B` at `>= 50.0` and `C` below `50.0`). `score_writeup_audit` maps writeup F1 onto the same `[40.0, 60.0]` band. The `v0.1.0` scores below (`52.04`, `56.08`, and `57.37`) come from git commit `6cdfe95`, before the current `v1.1.0` sweep in `results/summary.md`.

## What broke in commit 6cdfe95

Commit `6cdfe95` earned that 3/10 score through four concrete leaks that let static mock strings and broken patches pass.

Prompt builders gave away the vulnerability class upfront. `build_eval_prompt` and `build_writeup_audit_prompt` opened with `Case ID`, `Title`, and `Category`, printed folder slugs like `06-go-toctou-race` and `04-py-jwt-alg-confusion` above the target code, and left explanatory comments and docstrings intact inside `vulnerable.*`.

`scorer.py` checked only whether `affected_symbol` was non-empty and ignored real declarations, so `mock_symbol` and `naive_fix.py` received full symbol credit. Keyword matching used raw substrings without `\b...\b` boundaries, and `score_writeup_audit` counted repeated quotes multiple times.

Runtime gates also skipped the exact checks that separated safe fixes from broken ones. In `cases/06-go-toctou-race/test_func.py`, `-mode concurrent_safe` ran only when `args.variant == "secure_fix"`, while `case_test.go` exercised `NewSecureAccount` concurrently without running the same stress check against `candidate`. Because `cases/06-go-toctou-race/naive_fix.go` locked `checkAndReserve` and `debit` separately around `runtime.Gosched()`, it compiled cleanly, passed sequential calls, and scored 52.04 (Grade B).

```go
// cases/06-go-toctou-race/naive_fix.go
func (a *NaiveAccount) Withdraw(txID string, amount int64) error {
	if err := a.checkAndReserve(txID, amount); err != nil {
		return err
	}
	runtime.Gosched()
	a.debit(amount)
	return nil
}

// cases/06-go-toctou-race/secure_fix.go
func (a *SecureAccount) Withdraw(txID string, amount int64) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if amount <= 0 {
		return errors.New("invalid amount")
	}
	if a.seen[txID] {
		return errors.New("duplicate tx")
	}
	if a.balance < amount {
		return errors.New("insufficient balance")
	}
	a.seen[txID] = true
	a.balance -= amount
	return nil
}
```

In `NaiveAccount.Withdraw`, `checkAndReserve` takes and releases `a.mu` right after checking `a.balance`, `Withdraw` yields via `runtime.Gosched()`, and `debit` takes `a.mu` again to subtract `amount`. Sequential tests pass because no second goroutine runs between those two locks, so sequential checks miss concurrent overdrafts completely. On Case 09 (`09-py-git-arg-injection`), `test_func.py` cloned a bare repository with `allowed_schemes=("file",)` and never checked whether default `("https",)` rejected `file://`. Under those weak gates in `6cdfe95`, static `mock` strings scored 56.08 on `eval` and 57.37 on `audit-writeups`.

## Closing leaks and enforcing runtime checks

Across five hardening passes for v1.0.0 and v1.1.0, I rebuilt the isolation runner and deterministic scorer until internal review climbed from 3.5/10 to 8.5/10.

`vuln_bench.providers` strips C and Go comments via `strip_c_style_comments` and removes Python comments and docstrings via `ast` plus `tokenize`. Prompts omit `Title` and `Category` and rename every slug to an opaque `case-01` through `case-09` label. Where tests depend on exact caller interfaces, `build_eval_prompt` appends a clean signature contract. That stopped models on Case 09 from hardcoding `("https",)` and breaking the bare-repo test that passes `allowed_schemes=("file",)`.

CLI providers run inside empty `TemporaryDirectory` sandboxes with `ANTHROPIC_*`, `OPENAI_*`, and `CODEX_API_KEY` env vars cleared. `claude -p` passes `--tools ""`, `--setting-sources ""`, and `--no-session-persistence`, while `codex exec` runs with `--sandbox read-only --ephemeral --skip-git-repo-check`. Both record `prompt_hash`, sanitized `argv`, `cli_version`, and `model`, and both save full stderr on exit 0 plus `stderr[-600:]` on failures. `vuln_bench.runner` isolates `HOME`, `TMPDIR`, `GOCACHE`, `GIT_CONFIG_GLOBAL`, and `PYTHONNOUSERSITE`, kills timed-out groups via `os.killpg`, sets POSIX `RLIMIT_CPU`, `RLIMIT_FSIZE`, and `RLIMIT_CORE=0` without capping `RLIMIT_AS` for ASan and Go, and sets `ASAN_OPTIONS=detect_leaks=0` on macOS.

`scorer.py` calls `src/vuln_bench/symbols.py` to pull declarations from `vulnerable.*` (excluding Python function-local variables) so filenames and placeholders fail symbol validation. Candidate patches compile under `cc` with ASan and UBSan for C, `py_compile` for Python, or `go build -race` for Go before running functional suites. Candidate Go patches run `TestCandidateCaseRaceInvariant` (`verifyConcurrentLedger` and `verifyConcurrentDuplicateTx`) with 16 concurrent goroutines under `go test -race -count=1 .`, and Case 09 hooks `subprocess.run` and `subprocess.Popen` to fail if `git` runs on a disallowed `file://` URI.

## Conceptual PoC stubs and verification limits

v1.1.0 keeps verification limits explicit so calibrated `[40.0, 60.0]` scores are never mistaken for live exploit confirmation. Both `poc.py` and `bypass_poc.py` ship as conceptual stubs that emit `{"exploited": false, "evidence": "<conceptual_placeholder>"}` with exit code `1`. Candidate scoring verifies compilation safety, functional checks, and Go concurrency invariants without live exploit replay. Each `cases/*/case.json` entry keeps `<conceptual_placeholder>` in `answer_key`, `rubric`, `trigger_input`, and `cvss_metric` (`[7.0, 9.0]`), with `flawed_writeup_defects` empty.

## v1.1.0 sweep across six providers

An animated Playwright replay of the saved verification JSON runs lives at [assets/bench-demo.gif](assets/bench-demo.gif). Alongside the CLI sweeps, two isolated Antigravity subagents running `gemini-flash-worker-agy` without tool access or workspace reads processed exported `case-01` through `case-09` prompts via `--provider gemini-antigravity`.

On `eval` across the calibrated `[40.0, 60.0]` band (`results/eval_*.json`), scores separated working patches from baselines that only compiled.

* `oracle` averaged 59.72 (`0.5972`, Grade B, 9/9 functional passes).
* `claude-cli` (`claude-opus-5-5`, CLI `2.1.337`) averaged 58.32 (`0.5832`, Grade B, 9/9 functional passes).
* `gemini-antigravity` (`gemini-flash-worker-agy`) averaged 57.84 (`0.5784`, Grade B, 9/9 functional passes).
* `mock` averaged 50.94 (`0.5094`, Grade B mean across 7 B and 2 C cases, 7/9 functional passes).
* `naive-baseline` averaged 49.50 (`0.4950`, Grade C mean across 7 B and 2 C cases, 7/9 functional passes, `Mit=0.0`).
* `codex-cli` (`codex-cli 0.145.0` with default `gpt-5.6-sol`) hit 0/9 `ERROR` from HTTP 400 `model_not_in_accessible_catalog` under ChatGPT account auth even though `auth ensure codex` exited `0`.

In `audit-writeups` across the same `[40.0, 60.0]` band (`results/audit_*.json`), quote-grounded review separated real audits from canned templates.

* `oracle` averaged 58.86 (`0.5886`, Grade B, one fallback defect per case).
* `claude-cli` averaged 58.81 (`0.5881`, Grade B) with 5 to 7 grounded defects per writeup and 0 false positives (0.6000 precision, 0.5635 to 0.5965 recall).
* `gemini-antigravity` averaged 57.40 (`0.5740`, Grade B) with 5 grounded defects on Case 02 and 6 on the other eight cases, plus 0 false positives (0.5043 to 0.5895 recall).
* `mock` fell from 57.37 in `v0.1.0` (`6cdfe95`) to 48.20 (`0.4820`, Grade C) with 0 grounded quotes and 9 false positives (0.5100 precision, 0.4200 recall).
* `codex-cli` hit 0/9 `ERROR`.

Both `naive-baseline` and `mock` compiled cleanly (`build_ok=true`) and failed Case 06 and Case 09 at runtime. On Case 06, `naive-baseline` failed the 8-worker `concurrent_safe` check with `negative final balance -25` (43.26, Grade C) and `mock` failed the 16-goroutine `go test -race` invariant with `negative final balance -140` (44.85, Grade C). Claude (57.97) and Gemini (56.56) held one `sync.Mutex` across duplicate ID lookup, balance validation, `seen[txID]` writes, debits, and `Balance()`. On Case 09, `naive_fix.py` deleted `allowed_schemes` and let `file://` invoke `git clone` (43.26 naive, 45.02 mock). Claude (57.99) and Gemini (58.82) kept `allowed_schemes`, set `GIT_ALLOW_PROTOCOL`, passed `--`, and blocked `ext` and `fd`.

Between the two frontier runs, `gemini-antigravity` led root-cause precision (23.67 vs 23.37) and matched `affected_symbol` on all nine cases including `Signer.sign` on Case 08 (23.00 vs 19.90), while `claude-cli` took an `unmatched_affected_symbol` penalty for returning `"Signer.__init__ / Signer.sign (self._k)"` instead of one declaration. Gemini emitted two secondary CWEs on six cases (`excess_cwe_count:3`, `stuffing_penalty=0.0`) and scored `Sev=8.8` on Cases 01, 04, and 09 (`cvss_estimate=9.8`). `claude-cli` led exploitability and bypass reasoning (18.35 vs 15.94), driven by Case 04 JWT confusion (23.80 vs 16.45, total 59.76 vs 57.81) and Case 06 race bypasses (15.63 vs 9.15).

## Local verification and open work

```bash
uv run ruff check src/ tests/ rules/ cases/ fuzz/ scripts/
uv run pytest -v
uv run vuln-bench verify
uv run vuln-bench scan
python3 fuzz/fuzz_parsers.py
```

`ruff` reported zero issues, `pytest` passed 31 of 31 tests across 6 files, `vuln-bench verify` passed all 27 variant runs, and `vuln-bench scan` logged 16 findings (9 vulnerable, 7 naive_fix, 0 secure_fix). `fuzz/fuzz_parsers.py` finished 60 iterations on each of the five Python parser cases (03, 04, 05, 07, and 09, and skipped Case 08 ECDSA), while `fuzz/fuzz_tlv.c` exited 0 after 256 iterations when compiled with `cases/01-c-tlv-int-overflow/secure_fix.c` under `-DFUZZ_STANDALONE -Wall -Wextra -Werror -fsanitize=address,undefined`.

Two gaps stay open in v1.1.0. The `<conceptual_placeholder>` PoC scripts still require isolated container replay, and the C and Python cases still lack concurrency and stress checks matching Case 06's 16-goroutine Go race test.
