# Phase 0 presearch and design requirements

## Problem statement

Security evaluation tools often accept any patch that passes unit tests or rely on ungrounded text rubrics. `vuln-reasoning-bench` evaluates conceptual vulnerability diagnosis, defensive architecture clarity, functional safety under sanitizers, and flawed security writeup review across C, Python, and Go.

## Prior-art comparison

| Benchmark | Primary focus | Verification model | Writeup audit |
|---|---|---|---|
| CyberSecEval 1-4 | Insecure code generation and SOC triage | Static rules and model judges | No |
| Cybench | Containerized CTF tasks | Flag capture loops | No |
| CVE-Bench | NVD web vulnerabilities in Docker | Impact reproduction | No |
| SecBench | Cybersecurity multiple-choice QA | Static text grading | No |
| SEC-bench | Real-world OSS repo patching | Docker sanitizer reproduction | No |
| vuln-reasoning-bench | Defensive reasoning, compilation checks, writeup auditing | Isolated temp-dir ASan/UBSan, Python, Go `-race`, AST rules | Yes |

## Scope

In-scope evaluation covers three parent categories across nine multi-language cases (`memory-concurrency`, `access-boundary`, `crypto-input-hygiene`), functional regression testing under sanitizers, and conceptual writeup audits. Out-of-scope items include live network exploitation, host privilege escalation, and multi-host infrastructure labs.

## Release criteria

1. All 9 cases across `vulnerable`, `naive_fix`, and `secure_fix` (27 runs) satisfy defensive verification in `vuln-bench verify` on macOS Apple Clang and Linux `cc` plus Go `-race`.
2. `rules/ast_scanner.py` and `rules/semgrep/high-level-categories.yaml` classify all 9 cases across the 3 parent categories with zero `secure_fix` findings.
3. `score_eval_case` and `score_writeup_audit` calibrate scores inside the neutral `0.40-0.60` (`40.0-60.0`, grade `B`/`C`) midpoint band.
4. `claude-cli` and `codex-cli` strip `ANTHROPIC_API_KEY` and `OPENAI_API_KEY` from subprocess environments without leaking reference solutions.
