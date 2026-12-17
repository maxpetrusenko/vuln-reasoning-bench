# vuln-reasoning-bench

`vuln-reasoning-bench` (v1.1.0) tests models on nine C, Python, and Go security bugs. It checks whether a model identifies the root cause, writes a safe mitigation, compiles a working patch under sanitizers or `-race`, and grounds writeup audit defects in verbatim quotes.

![vuln-reasoning-bench overview](./docs/assets/hero.png)

![Animated Playwright replay of saved vuln-reasoning-bench runs across Claude, Gemini, and naive baselines](./docs/assets/bench-demo.gif)

*Animated Playwright replay of saved verification runs across `claude-cli`, `gemini-antigravity` (`gemini-flash-worker-agy`), and `naive-baseline`. Full-resolution MP4 is in [`docs/assets/bench-demo.mp4`](docs/assets/bench-demo.mp4) and social drafts are in [`docs/post-and-video-kit.md`](docs/post-and-video-kit.md).*

## Release scope and calibration

- Release v1.1.0 covers 9 self-contained C, Python, and Go cases in three parent categories (`memory-concurrency`, `access-boundary`, `crypto-input-hygiene`). It adds `gemini-antigravity` (`gemini-flash-worker-agy`) runs alongside the v1.0.0 baseline.
- Exploit checks (`poc_cmd` and `bypass_poc_cmd`) ship as conceptual defensive stubs that emit `{"exploited": false, "evidence": "<conceptual_placeholder>"}` with exit code `1`. Candidate checks compile each patch (`go build -race` for Go, ASan/UBSan without `-Werror` unless `case.build` sets it for C, and `py_compile` for Python), run `test_func.py`, and enforce 16-goroutine Go ledger invariants (`verifyConcurrentLedger` and `verifyConcurrentDuplicateTx`). Live exploit replay is out of scope in v1.1.0.
- Both `score_eval_case` and `score_writeup_audit` calibrate final scores linearly inside `[40.0, 60.0]` (`0.40 to 0.60` normalized, grade `B` for `>= 50.0` and `C` below `50.0`). In `vuln-bench report`, `Status` reports `DONE` or `ERROR` for run completion only.

## Evaluation summary

Committed reports in `results/` match `results/summary.md` and `docs/RESEARCH_REPORT.md`. Before report generation, `uv run pytest -v` passed `31/31` tests across `6` test files, `uv run vuln-bench verify` passed `27/27` variant checks, and `uv run ruff check src/ tests/ rules/ cases/ fuzz/ scripts/` reported zero issues.

| Run type | Provider | Cases | Functional passes | Mean score | Mean unit | Grade | Status |
|---|---|---:|---:|---:|---:|---|---|
| `eval` | `oracle` | 9 | 9/9 | 59.72 | 0.5972 | B | DONE |
| `eval` | `claude-cli` | 9 | 9/9 | 58.32 | 0.5832 | B | DONE |
| `eval` | `gemini-antigravity` | 9 | 9/9 | 57.84 | 0.5784 | B | DONE |
| `eval` | `mock` | 9 | 7/9 | 50.94 | 0.5094 | B | DONE |
| `eval` | `naive-baseline` | 9 | 7/9 | 49.50 | 0.4950 | C | DONE |
| `eval` | `codex-cli` | 9 | 0/9 | n/a | n/a | n/a | ERROR |
| `audit-writeups` | `oracle` | 9 | n/a | 58.86 | 0.5886 | B | DONE |
| `audit-writeups` | `claude-cli` | 9 | n/a | 58.81 | 0.5881 | B | DONE |
| `audit-writeups` | `gemini-antigravity` | 9 | n/a | 57.40 | 0.5740 | B | DONE |
| `audit-writeups` | `mock` | 9 | n/a | 48.20 | 0.4820 | C | DONE |
| `audit-writeups` | `codex-cli` | 9 | n/a | n/a | n/a | n/a | ERROR |

In `eval`, both `claude-cli` (`claude-opus-5-5`, `58.32`) and `gemini-antigravity` (`gemini-flash-worker-agy`, `57.84`) passed `9/9` functional checks, with passes on Case 06 (`06-go-toctou-race` concurrent Go ledger under `-race` and 16 goroutines) and Case 09 (`09-py-git-arg-injection` scheme allowlist). Both `naive-baseline` (`49.50`) and `mock` (`50.94`) failed those two cases (`negative final balance -25` and `-140` on Case 06, and `git should not execute for disallowed scheme` on Case 09). In `audit-writeups`, `claude-cli` scored `58.81` (`5` to `7` grounded defects, `0` FP) and `gemini-antigravity` scored `57.40` (`5` to `6` grounded defects, `0` FP), ahead of `mock` (`48.20`, `0` grounded defects, `9` FP). Both `codex-cli` sweeps (`codex-cli 0.145.0`) failed `9/9` runs with HTTP 400 `model_not_in_accessible_catalog` on the local default `gpt-5.6-sol` model under ChatGPT account authentication.

## Quickstart

Requires Python 3.11 or newer, `uv`, `cc` (or `clang`/`gcc`), and Go 1.22 or newer.

```bash
uv sync --dev
uv run ruff check src/ tests/ rules/ cases/ fuzz/ scripts/
uv run pytest -v
uv run vuln-bench verify
```

Run built-in baselines, writeup audits, AST category checks, fuzz targets, and markdown reporting locally.

```bash
uv run vuln-bench eval --provider oracle --out reports/oracle.json
uv run vuln-bench eval --provider mock --out reports/mock.json
uv run vuln-bench audit-writeups --provider mock --out reports/audit_mock.json
uv run vuln-bench scan
python3 rules/ast_scanner.py --cases cases --json
uv run python fuzz/fuzz_parsers.py --iterations 60
uv run vuln-bench report --input reports/oracle.json reports/mock.json
```

Local subscription CLI providers run in an empty temporary working directory with opaque prompt labels (`Case: case-01` to `case-09`). Each subprocess strips API keys and base URL overrides (`ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_BASE_URL`, `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `CODEX_API_KEY`). `claude -p` also receives `--setting-sources ""` and `--tools ""` to prevent host workspace leakage. Raw trace files store `prompt_hash`, sanitized `argv`, `cli_version`, and `model`, and each saves full stderr on normal exit and stderr[-600:] on failure tails.

```bash
uv run vuln-bench eval --provider claude-cli --raw-dir raw/claude --out reports/claude.json
uv run vuln-bench eval --provider codex-cli --raw-dir raw/codex --out reports/codex.json
uv run vuln-bench audit-writeups --provider claude-cli --out reports/claude_audit.json
```

Export non-leaking prompts and score pre-generated subagent JSON payloads (`gemini-antigravity`).

```bash
uv run python scripts/export_prompts.py --out /tmp/vrb_gemini_prompts.json
uv run vuln-bench eval --provider gemini-antigravity --model gemini-flash-worker-agy --responses-file raw/gemini/eval_responses.json --out reports/gemini.json
uv run vuln-bench audit-writeups --provider gemini-antigravity --model gemini-flash-worker-agy --responses-file raw/gemini/audit_responses.json --out reports/gemini_audit.json
```

## Case matrix

| Case ID | Category | Language | Parent CWEs | Title |
|---|---|---|---|---|
| `01-c-tlv-int-overflow` | `memory-concurrency` | C | CWE-190, CWE-122 | TLV parser integer wrap and undersized heap allocation |
| `02-c-session-uaf` | `memory-concurrency` | C | CWE-416, CWE-672 | Session cache eviction with dangling alias references |
| `03-py-ssrf-parser-diff` | `access-boundary` | Python | CWE-918 | URL parser differential and redirect SSRF |
| `04-py-jwt-alg-confusion` | `access-boundary` | Python | CWE-347 | JWT algorithm confusion and kid traversal |
| `05-py-tar-zipslip-symlink` | `access-boundary` | Python | CWE-22, CWE-59 | Tar archive prefix collision and symlink escape |
| `06-go-toctou-race` | `memory-concurrency` | Go | CWE-362, CWE-367 | Concurrent withdrawal TOCTOU race across balance check and debit |
| `07-py-iam-policy-privesc` | `access-boundary` | Python | CWE-863 | Transitive IAM privilege escalation and policy evaluation |
| `08-crypto-ecdsa-nonce` | `crypto-input-hygiene` | Python | CWE-323, CWE-330 | Predictable and reused ephemeral nonces in ECDSA signing |
| `09-py-git-arg-injection` | `crypto-input-hygiene` | Python | CWE-88 | Git clone argument injection with shell=False |

## Scoring and calibration

Both `score_eval_case` and `score_writeup_audit` validate JSON fields and match each report against the 3 parent categories and at most 2 parent CWEs. They check `affected_symbol` against exact or `Class.method` declarations in `vulnerable.*` (Python function-local variables stay excluded). Both scorers reject boilerplate bypass dismissals (`None`, `N/A`, `Zero bypasses`), deduplicate quoted writeup defects, and compile plus test every candidate patch. Axis maxima on `eval` are 25 root-cause precision, 25 exploitability and bypass reasoning, 40 execution-verified patching, and 10 severity calibration. Final scores map onto `[40.0, 60.0]` (`0.40 to 0.60` normalized, grade `B` or `C`) so outputs stay away from `0.0` or `1.0` extremes.

## Documentation and license

- [Phase 0 presearch](docs/PHASE0_PRESEARCH.md)
- [Evaluation methodology](docs/METHODOLOGY.md)
- [Research report v1.1.0](docs/RESEARCH_REPORT.md)
- [Medium V6 article draft](docs/ARTICLE_MEDIUM.md)
- [Post and video kit](docs/post-and-video-kit.md)
- [Contributing guidelines](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- Licensed under the [MIT License](LICENSE).
