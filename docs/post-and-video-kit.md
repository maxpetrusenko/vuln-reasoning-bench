# Post and video kit for vuln-reasoning-bench

Ready-to-post drafts and recorded Playwright replay assets in `docs/assets/`.

* `docs/assets/bench-demo.mp4` stores the full-resolution animated Playwright replay of saved verification runs across `claude-cli`, `gemini-antigravity`, and `naive-baseline` for native X and LinkedIn uploads.
* `docs/assets/bench-demo.gif` stores the compressed animated preview embedded in `README.md`.

## 1. X post options

### Option 1 (contrast and Playwright replay video)

Attach `docs/assets/bench-demo.mp4` directly as native video (animated Playwright replay of the saved verification runs).

```text
A security patch can compile cleanly and pass sequential unit tests while still double-spending under load or letting file:// reach git clone.

I built a 9-case benchmark across C, Python, and Go to test patches from scratch in empty temp dirs with comments and slugs stripped. Each candidate runs through ASan/UBSan, py_compile, or go test -race, plus a 16-goroutine concurrent ledger invariant check on Case 06.

Both naive Go and Python fixes compiled and broke at runtime. Splitting Go locks around runtime.Gosched() drained Case 06 to -25 in 8-worker concurrent_safe (-140 under 16-goroutine go test -race in mock), and deleting allowed_schemes let disallowed file:// URLs run git clone.

On the calibrated [40, 60] band (25/25/40/10 max per axis), claude-opus-5-5 passed 9/9 at 58.32 eval and 58.81 writeup audits. Gemini (gemini-flash-worker-agy) passed 9/9 at 57.84 and 57.40, naive-baseline fell to 49.50 (7/9), and codex-cli errored 0/9 (HTTP 400 catalog block on gpt-5.6-sol under ChatGPT auth). PoC scripts remain conceptual stubs in v1.1.0, and the video shows an animated Playwright replay of the saved JSON results.

https://github.com/maxpetrusenko/vuln-reasoning-bench
```

### Option 2 (reusable patch review prompt and runtime check)

Post as text or attach `docs/assets/bench-demo.mp4`.

```text
Sequential unit tests let race conditions and scheme-injection bugs pass review. I run every C, Python, and Go security fix against these four checks before trusting a green diff.
```

Copyable review prompt block.

```text
Audit this patch against four runtime failure modes before approving it.
1. Trace every shared balance, map, or state check and confirm one mutex or atomic transaction guards both validation and commit.
2. Check every subprocess call under shell=False for leading-hyphen option injection, git remote helper syntax (ext or fd), and caller protocol allowlists.
3. Verify C buffer math uses checked size_t bounds and lifetime tracking under ASan and UBSan rather than fixed-width integer truncation.
4. Write one concurrency test with 16 parallel workers hitting duplicate IDs plus overdrafts, and one test proving disallowed URL schemes never spawn a subprocess.
```

Follow-up result line.

```text
I ran this across 9 isolated cases in vuln-reasoning-bench using ASan/UBSan, py_compile, and go test -race with a 16-goroutine ledger invariant check on Case 06. Naive Go and Python fixes compiled cleanly and failed both runtime checks (-25 in 8-worker concurrent_safe, -140 under 16-goroutine go test -race in mock, and git clone ran on file://). On the [40, 60] calibration band (25/25/40/10 axis maxima), naive-baseline dropped to 49.50 versus 58.32 for Claude and 57.84 for Gemini, while codex-cli hit 0/9 ERROR on an HTTP 400 catalog block under ChatGPT auth. PoC scripts remain conceptual stubs in v1.1.0.

https://github.com/maxpetrusenko/vuln-reasoning-bench
```

### Option 3 (short standalone posts under 280 chars)

#### Standalone post A (`file://` signature contract)

```text
I stripped comments on a Python git wrapper and models broke bare-repo file:// tests until I added the allowed_schemes contract. Default calls still blocked file:// (on [40, 60], Claude 57.99, Gemini 58.82, naive 43.26).

https://github.com/maxpetrusenko/vuln-reasoning-bench
```

#### Standalone post B (v0.1.0 `3/10` audit)

```text
An audit gave my v0.1.0 security eval 3/10 for leaking 06-go-toctou-race. I stripped slugs, checked affected_symbol, and stopped MockProvider from copying mechanism_summary. On [40, 60], mock eval fell from 56.08 to 50.94.

https://github.com/maxpetrusenko/vuln-reasoning-bench
```

#### Standalone post C (split Go mutex under `-race` and 16 goroutines)

```text
I wrote a naive Go fix that locked checks and debits separately around runtime.Gosched(). It compiled and passed sequential tests, then hit -140 under 16-goroutine go test -race (-25 in 8-worker concurrent_safe).

https://github.com/maxpetrusenko/vuln-reasoning-bench
```

### Option 4 (long-form incident post)

```text
I built a 9-case security eval across C, Python, and Go, and an adversarial audit tore v0.1.0 down to 3/10.

Prompts were leaking folder slugs like 06-go-toctou-race and explanatory source comments straight into the model context. Case 06 never ran its concurrent Go check on candidate patches, and the scorer gave full symbol points to strings like mock_symbol. Under those loose gates, static mock outputs scored 56.08 on eval and 57.37 on writeup audits on a [40, 60] band (25/25/40/10 axis maxima).

I rebuilt the runner and scorer for v1.1.0. I stripped case slugs, comments, and docstrings into opaque case-01 to case-09 labels, checked affected_symbol against real source declarations, and compiled every candidate patch from scratch under ASan/UBSan, py_compile, and go test -race plus a 16-goroutine concurrent ledger invariant check on Case 06.

I ran claude-cli in empty temp dirs with API keys cleared and scored isolated gemini-antigravity subagent payloads on the same exported prompts. Both codex-cli sweeps errored 0/9 with HTTP 400 model_not_in_accessible_catalog on gpt-5.6-sol under ChatGPT account auth even though local auth exited 0.

After hardening, mock writeup audits dropped to 48.20 with zero grounded quotes and mock eval fell to 50.94 after failing Case 06 (-140 under 16-goroutine go test -race) and Case 09 git clone file://, while naive-baseline dropped to 49.50 (-25 in 8-worker concurrent_safe). On the same [40, 60] band, claude-opus-5-5 hit 58.32 on eval and 58.81 on audits, and gemini-flash-worker-agy hit 57.84 and 57.40.

PoC scripts remain conceptual stubs in v1.1.0, so execution gates verify build safety, functional suites, and Case 06 race invariants without claiming live exploit replay.

https://github.com/maxpetrusenko/vuln-reasoning-bench
```

## 2. LinkedIn post

Attach `docs/assets/bench-demo.mp4` directly as native video (animated Playwright replay of the saved verification runs).

```text
An adversarial audit gave v0.1.0 of my security benchmark 3/10 because the prompts were handing models the answer.

Folders like 06-go-toctou-race leaked the vulnerability class right into the prompt header, comments inside vulnerable files stayed intact, and the scorer gave full symbol credit to placeholder strings like mock_symbol. Meanwhile Case 06 skipped its concurrent Go check on candidate patches, so static mock outputs scored 56.08 on eval and 57.37 on writeup audits on the [40, 60] midpoint band (25 root cause, 25 exploit and bypass, 40 execution patch, and 10 severity max).

I rebuilt the runner and scorer for v1.1.0 across nine C, Python, and Go cases. Every prompt now strips case slugs plus comments and docstrings into opaque case-01 to case-09 labels. CLI providers run inside empty temporary directories with API keys cleared, symbols validate against real declarations in the target source, and every candidate patch builds from scratch under ASan/UBSan, py_compile, or go test -race plus a 16-goroutine concurrent ledger invariant check on Case 06.

Re-running the suite separated models that write safe patches from baselines that only compile. Both naive Go and Python fixes built cleanly and failed at runtime. That dropped naive-baseline to 49.50 (7/9 functional passes, 0.00 mitigation). Splitting Go mutex locks around runtime.Gosched() drove Case 06 to -25 in 8-worker concurrent_safe (-140 under 16-goroutine go test -race in mock), and deleting allowed_schemes let disallowed file:// URLs run git clone.

Claude (claude-opus-5-5) passed 9/9 functional gates at 58.32 eval (23.37 root cause, 18.35 mitigation) and 58.81 on quote-grounded writeup audits with zero false positives. Isolated gemini-flash-worker-agy subagents also passed 9/9 at 57.84 eval and 57.40 on writeup audits. Gemini led root-cause precision at 23.67 and matched all nine target symbols, though it scored 15.94 on mitigation depth. Mock writeup audits fell to 48.20 with zero grounded quotes and 9 false positives. Both codex-cli 0.145.0 sweeps errored 0/9 with HTTP 400 model_not_in_accessible_catalog on gpt-5.6-sol under ChatGPT auth even though local auth exited 0.

PoC scripts remain conceptual stubs in v1.1.0, so evaluation verifies build safety and invariants without claiming live exploit replay. The attached video is an animated Playwright replay of the saved runs, and all code and JSON reports are public under MIT.

https://github.com/maxpetrusenko/vuln-reasoning-bench
```

## 3. Pre-publish verification checklist

Check every post draft against these items before publishing.

* **Substance check.** Every draft names a firsthand failure mode, a concrete number or symbol, a reusable runtime check or caller contract, and explicit scope limits (`[40, 60]` band with `25/25/40/10` axes, conceptual PoC stubs, and `codex-cli` 0/9 HTTP 400 catalog error).
* **Voice check.** Single-person `I`, plain finite verbs, zero em or en dashes, zero mid-sentence colons, zero `-ing` tails, zero multi-bullet changelog tone, and zero promo hooks.
* **Character count check.** Options 3A, 3B, and 3C each stay cleanly under 280 characters including any standalone URL.
* **Media provenance check.** Describe `docs/assets/bench-demo.mp4` and `docs/assets/bench-demo.gif` accurately as animated Playwright replays rendered from saved JSON outputs in `results/`.
