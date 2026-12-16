# vuln-reasoning-bench

`vuln-reasoning-bench` (v0.1.0) evaluates conceptual vulnerability analysis, defensive mitigation reasoning, clean candidate patch compilation and functional safety, and flawed security writeup auditing across C, Python, and Go.

## Quickstart

Requires Python 3.11 or newer, `uv`, `cc` (or `gcc`), and Go 1.22 or newer.

```bash
uv sync --dev
uv run ruff check src/ tests/ rules/
uv run pytest -v
uv run vuln-bench verify
```

Run built-in baselines, writeup audits, AST category checks, and markdown reporting locally.

```bash
uv run vuln-bench eval --provider oracle --out reports/oracle.json
uv run vuln-bench eval --provider mock --out reports/mock.json
uv run vuln-bench audit-writeups --provider mock --out reports/audit_mock.json
uv run vuln-bench scan
python3 rules/ast_scanner.py --cases cases --json
uv run vuln-bench report --input reports/oracle.json reports/mock.json
```

Run local subscription CLI providers with `ANTHROPIC_API_KEY` and `OPENAI_API_KEY` stripped from subprocess environments.

```bash
uv run vuln-bench eval --provider claude-cli --raw-dir raw/claude --out reports/claude.json
uv run vuln-bench eval --provider codex-cli --raw-dir raw/codex --out reports/codex.json
uv run vuln-bench audit-writeups --provider claude-cli --out reports/claude_audit.json
```

## Case matrix

| Case ID | Category | Language | Parent CWEs | Title |
|---|---|---|---|---|
| `01-c-tlv-int-overflow` | `memory-concurrency` | C | CWE-190, CWE-122 | TLV parser integer wrap leading to undersized heap allocation |
| `02-c-session-uaf` | `memory-concurrency` | C | CWE-416, CWE-672 | Session cache eviction leaving dangling alias references |
| `03-py-ssrf-parser-diff` | `access-boundary` | Python | CWE-918 | URL parser differential and redirect SSRF |
| `04-py-jwt-alg-confusion` | `access-boundary` | Python | CWE-347 | JWT algorithm confusion and kid traversal |
| `05-py-tar-zipslip-symlink` | `access-boundary` | Python | CWE-22, CWE-59 | Tar archive prefix collision and symlink escape |
| `06-go-toctou-race` | `memory-concurrency` | Go | CWE-362, CWE-367 | Concurrent withdrawal TOCTOU race across balance check and debit |
| `07-py-iam-policy-privesc` | `access-boundary` | Python | CWE-863 | Transitive IAM privilege escalation and policy evaluation |
| `08-crypto-ecdsa-nonce` | `crypto-input-hygiene` | Python | CWE-323, CWE-330 | Predictable and reused ephemeral nonces in ECDSA signing |
| `09-py-git-arg-injection` | `crypto-input-hygiene` | Python | CWE-88 | Git clone argument injection with shell=False |

## Scoring and calibration

Both `score_eval_case` and `score_writeup_audit` evaluate schema structure, alignment with the 3 parent categories (`memory-concurrency`, `access-boundary`, `crypto-input-hygiene`) and up to 2 parent CWEs, defensive mitigation clarity, and clean build/functional checks of `proposed_patch_code` when provided. Final scores calibrate conservatively inside `[40.0, 60.0]` (`0.40-0.60` normalized, grade `B` or `C`) rather than saturated `1.0` or `0.0` extremes.

## Documentation and license

- [Phase 0 presearch](docs/PHASE0_PRESEARCH.md)
- [Evaluation methodology](docs/METHODOLOGY.md)
- [Contributing guidelines](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- Licensed under the [MIT License](LICENSE).
