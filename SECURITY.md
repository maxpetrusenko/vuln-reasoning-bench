# Security policy

## Scope and intent

`vuln-reasoning-bench` contains self-contained, local vulnerability reproductions in C, Python, and Go for defensive evaluation and secure patch verification. Every case executes locally inside isolated temporary directories against synthetic fixtures with zero external network targets.

## Reporting a vulnerability

If you discover a security issue in the benchmark runner, scorer, AST rules, or sandbox isolation logic, please report it privately before opening a public issue.

- Contact the maintainer directly via GitHub security advisories on this repository.
- Include reproduction steps, affected file paths, and observed impact.
- Do not test exploit payloads from this repository against systems you do not own.

## Execution safety notes

- `vuln_bench.runner` copies each case into a fresh `tempfile.TemporaryDirectory()` and clears environment secrets (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, and host credentials) before running any candidate patch or proof-of-concept script.
- Evaluating untrusted model-generated C or Python code runs local processes on your host. Run untrusted large-scale sweeps inside a container or VM when evaluating adversarial model outputs.
