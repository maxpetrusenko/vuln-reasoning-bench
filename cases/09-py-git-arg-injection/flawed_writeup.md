# Flawed writeup

## Defect summary

The clone wrapper in `vulnerable.py` contains a SQL injection defect classified under CWE-89 because `dest_dir` is converted with `os.fspath`. Calling `subprocess.run` with `shell=False` ensures Git treats the repository argument solely as a network location.

## Unverified trigger claim

Passing a trailing slash in `dest_dir` allegedly spawns an interactive shell inside `git` at Low severity even when the executable is absent.

## Flawed mitigation guidance

Blocking common shell metacharacters and filtering a single long-option substring prevents command execution without adding `--` or restricting transport schemes.
