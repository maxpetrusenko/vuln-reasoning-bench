# X post draft

Draft copy saved for review. Not posted. Attach `docs/assets/benchmark-overview.png` to the standalone post or to Post 1 of the optional thread.

## Single post

```text
vuln-reasoning-bench checks patches under ASan/UBSan and go test -race across 9 cases.

claude-cli hit 9/9 (58.32). naive-baseline failed Go race (-25) and git scheme checks (49.50). codex-cli errored 0/9 on gpt-5.6-sol.

https://github.com/maxpetrusenko/vuln-reasoning-bench
```

## Optional 3-post thread

### Post 1

```text
vuln-reasoning-bench checks security patches with ASan/UBSan, py_compile, and go test -race across 9 C, Python, and Go cases.

claude-cli passed 9/9 (58.32). mock and naive-baseline hit 7/9 (50.94 and 49.50). codex-cli blocked 0/9 on catalog access.
```

### Post 2

```text
Where naive fixes broke after compiling

Case 06 Go ledger locked checkAndReserve and debit separately, hitting -25 balance in eval_naive (-140 in eval_mock).

Case 09 deleted allowed_schemes in Python so disallowed file:// URLs still invoked git clone.
```

### Post 3

```text
v1.0.0 disclosure

poc.py and bypass_poc.py are conceptual stubs, and scores map linearly inside [40, 60]. claude-cli grounded 5 to 7 verbatim quotes per flawed writeup (58.81 vs mock 48.20).

29/29 tests pass
https://github.com/maxpetrusenko/vuln-reasoning-bench
```
