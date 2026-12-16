# Security policy

## Scope and intent

`vuln-reasoning-bench` contains self-contained, local vulnerability reproductions in C, Python, and Go for defensive evaluation and secure patch verification. Every case executes locally inside an isolated temporary directory against synthetic fixtures with zero external network targets.

## Reporting a vulnerability

If you discover a security issue in the benchmark runner, scorer, AST rules, or isolated temporary directory logic, please report it privately before you open a public issue.

- Contact the maintainer directly via GitHub security advisories on this repository.
- Include reproduction steps, affected file paths, and observed impact.
- Do not test payloads from this repository against systems you do not own.

## Execution safety notes

- `vuln_bench.runner` copies each case into a fresh `tempfile.TemporaryDirectory()`, strips host environment credentials, sets isolated `HOME`, `TMPDIR`, `GOCACHE`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`, `PYTHONNOUSERSITE=1`, and `PYTHONDONTWRITEBYTECODE=1`, and enforces POSIX resource caps (`RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_CORE=0`) plus process-group termination on timeout.
- `vuln_bench.providers` invokes external CLI providers (`claude -p`, `codex exec`) inside an empty temporary working directory using opaque `Case: case-01`..`case-09` labels, strips `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_BASE_URL`, `OPENAI_API_KEY`, `OPENAI_BASE_URL`, and `CODEX_API_KEY` from subprocess environments, and records sanitized `argv` values in `raw/` metadata.
- Temporary directories and `setrlimit` do not provide kernel VM or container isolation. Run untrusted large-scale sweeps inside a container or VM when you evaluate adversarial model outputs.
