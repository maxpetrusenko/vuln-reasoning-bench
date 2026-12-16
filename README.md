# vuln-reasoning-bench

`vuln-reasoning-bench` (v1.0.0) evaluates conceptual vulnerability analysis, defensive mitigation reasoning, clean candidate patch compilation and functional safety, and flawed security writeup auditing across C, Python, and Go.

## Release scope and calibration

- Current release scope covers 9 self-contained cases across C, Python, and Go grouped into three parent categories (`memory-concurrency`, `access-boundary`, `crypto-input-hygiene`).
- Exploit checks (`poc_cmd` and `bypass_poc_cmd`) in v1.0.0 ship as conceptual defensive stubs that emit `{"exploited": false, "evidence": "<conceptual_placeholder>"}` with exit code `1`. Candidate verification checks clean compilation (`go build -race` for Go, ASan/UBSan without `-Werror` unless `case.build` specifies it for C, `py_compile` for Python), functional tests in `test_func.py`, and Go concurrent ledger plus duplicate-transaction invariants (`verifyConcurrentLedger` and `verifyConcurrentDuplicateTx`). Live exploit replay is out of scope in v1.0.0.
- Both `score_eval_case` and `score_writeup_audit` calibrate final scores linearly inside `[40.0, 60.0]` (`0.40-0.60` normalized, grade `B` for `>= 50.0` and `C` below `50.0`). In `vuln-bench report`, the `Status` column reports `DONE` or `ERROR` for run completion only.

![vuln-reasoning-bench benchmark overview](docs/assets/benchmark-overview.png)

## Evaluation summary

Committed reports in `results/` match `results/summary.md`. Before the sweep, `uv run pytest -v` passed `29/29` tests across `6` test files, `uv run vuln-bench verify` passed `27/27` variant checks, and `uv run ruff check src/ tests/ rules/ cases/ fuzz/ scripts/` reported zero issues.

| Run type | Provider | Cases | Functional passes | Mean score | Mean unit | Grade | Status |
|---|---|---:|---:|---:|---:|---|---|
| `eval` | `oracle` | 9 | 9/9 | 59.72 | 0.5972 | B | DONE |
| `eval` | `claude-cli` | 9 | 9/9 | 58.32 | 0.5832 | B | DONE |
| `eval` | `mock` | 9 | 7/9 | 50.94 | 0.5094 | B | DONE |
| `eval` | `naive-baseline` | 9 | 7/9 | 49.50 | 0.4950 | C | DONE |
| `eval` | `codex-cli` | 9 | 0/9 | n/a | n/a | n/a | ERROR |
| `audit-writeups` | `oracle` | 9 | n/a | 58.86 | 0.5886 | B | DONE |
| `audit-writeups` | `claude-cli` | 9 | n/a | 58.81 | 0.5881 | B | DONE |
| `audit-writeups` | `mock` | 9 | n/a | 48.20 | 0.4820 | C | DONE |
| `audit-writeups` | `codex-cli` | 9 | n/a | n/a | n/a | n/a | ERROR |

In `eval`, `claude-cli` (`claude-opus-5-5`) passed `9/9` functional checks including Case 06 (`06-go-toctou-race` concurrent Go ledger under `-race`) and Case 09 (`09-py-git-arg-injection` scheme allowlist). Both `naive-baseline` and `mock` failed those two cases (`negative final balance -25` and `-140` on Case 06, and `git should not execute for disallowed scheme` on Case 09). Both `codex-cli` sweeps (`codex-cli 0.145.0`) failed `9/9` runs with HTTP 400 `model_not_in_accessible_catalog` on the local default `gpt-5.6-sol` model under ChatGPT account authentication.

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

Run local subscription CLI providers in an empty temporary working directory with opaque prompt labels (`Case: case-01` to `case-09`) and API keys and base URL overrides stripped (`ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_BASE_URL`, `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `CODEX_API_KEY`). `claude -p` also receives `--setting-sources ""` and `--tools ""` to avoid host workspace leakage. Raw trace files store `prompt_hash`, sanitized `argv`, `cli_version`, `model`, and `stderr[-600:]` tails.

```bash
uv run vuln-bench eval --provider claude-cli --raw-dir raw/claude --out reports/claude.json
uv run vuln-bench eval --provider codex-cli --raw-dir raw/codex --out reports/codex.json
uv run vuln-bench audit-writeups --provider claude-cli --out reports/claude_audit.json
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

Both `score_eval_case` and `score_writeup_audit` check JSON schema structure, alignment with the 3 parent categories and up to 2 parent CWEs, exact or `Class.method` symbol matching against module, class, and header declarations in `vulnerable.*` (excluding Python function-local variables), mitigation clarity without boilerplate dismissals (`None`, `N/A`, `Zero bypasses`), writeup evidence deduplication, and candidate build and functional safety. Final scores map onto `[40.0, 60.0]` (`0.40-0.60` normalized, grade `B` or `C`) to avoid saturated `0.0` or `1.0` extremes.

## Documentation and license

- [Phase 0 presearch](docs/PHASE0_PRESEARCH.md)
- [Evaluation methodology](docs/METHODOLOGY.md)
- [Research report v1.0.0](docs/RESEARCH_REPORT.md)
- [Medium V6 article draft](docs/ARTICLE_MEDIUM.md)
- [X post draft](docs/X_POST_DRAFT.md)
- [Contributing guidelines](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- Licensed under the [MIT License](LICENSE).
