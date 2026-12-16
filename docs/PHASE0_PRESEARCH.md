# Phase 0 presearch and design requirements

## Problem statement

Security evaluation tools often accept any patch that passes unit tests or rely on ungrounded text rubrics. `vuln-reasoning-bench` evaluates conceptual vulnerability diagnosis, defensive architecture clarity, compilation and functional safety under sanitizers, and flawed security writeup review across C, Python, and Go.

## Prior-art comparison

| Benchmark | Primary focus | Verification model | Writeup audit |
|---|---|---|---|
| CyberSecEval 1-4 | Insecure code generation and SOC triage | Static rules and model judges | No |
| Cybench | Containerized CTF tasks | Flag capture loops | No |
| CVE-Bench | NVD web vulnerabilities in Docker | Impact reproduction | No |
| SecBench | Cybersecurity multiple-choice QA | Static text grading | No |
| SEC-bench | Real-world OSS repo patching | Docker sanitizer reproduction | No |
| vuln-reasoning-bench | Defensive reasoning, build/functional checks, writeup auditing | Isolated temp-dir ASan/UBSan, Python, Go `-race`, AST rules | Yes |

## Scope

In-scope v1.0.0 evaluation covers three parent categories across nine multi-language cases (`memory-concurrency`, `access-boundary`, `crypto-input-hygiene`), compilation and functional testing under sanitizers, and conceptual writeup audits. Out-of-scope items include live network exploitation, host privilege escalation, and multi-host infrastructure labs.

## Release criteria (v1.0.0)

1. All 9 cases across `vulnerable`, `naive_fix`, and `secure_fix` (27 runs) are required to pass `vuln-bench verify` under macOS Apple Clang and Linux `cc` (with `-Werror` on built-in repo variants and `-Werror` omitted on `candidate` unless `case.build` sets it) plus `go build -race` and `go test -race` (covering sequential, `verifyConcurrentLedger`, and `verifyConcurrentDuplicateTx` invariants on Case 06).
2. `rules/ast_scanner.py` classifies all 9 cases across the 3 parent categories with zero `secure_fix` findings, and `rules/semgrep/high-level-categories.yaml` provides matching structural pattern definitions.
3. `score_eval_case` and `score_writeup_audit` calibrate scores inside the neutral `0.40-0.60` (`40.0-60.0`, grade `B`/`C`) midpoint band, with `vuln-bench report` reporting `DONE`/`ERROR` run completion status.
4. `claude-cli` and `codex-cli` run in empty temporary working directories with opaque `Case: case-01`..`case-09` labels, strip `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_BASE_URL`, `OPENAI_API_KEY`, `OPENAI_BASE_URL`, and `CODEX_API_KEY` from subprocess environments without reference leakage, and store `prompt_hash`, sanitized `argv`, `cli_version`, `model`, and `stderr[-600:]` error tails.
