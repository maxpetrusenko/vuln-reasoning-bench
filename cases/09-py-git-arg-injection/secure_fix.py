"""Secure Git clone wrapper enforcing URL allowlist, -- delimiter, and GIT_ALLOW_PROTOCOL."""

from __future__ import annotations

import os
import subprocess
import urllib.parse

SAFE_PROTOCOLS = {"https", "http", "ssh", "git", "file"}


def clone_repo(
    repo_url: str,
    dest_dir: str | os.PathLike[str],
    allowed_schemes: tuple[str, ...] = ("https",),
) -> subprocess.CompletedProcess[str]:
    """Safely clone a repository preventing Git option and transport injection."""
    if not isinstance(repo_url, str) or not repo_url:
        raise ValueError("repo_url must be a non-empty string")
    if any(ch in repo_url for ch in ("\x00", "\r", "\n", "\t", " ")):
        raise ValueError("whitespace or control character forbidden in repo_url")
    if repo_url.startswith("-"):
        raise ValueError("leading hyphen forbidden in repo_url")
    if "::" in repo_url.split("/", 1)[0]:
        raise ValueError("git remote helper syntax forbidden")

    normalized_schemes = tuple(s.lower() for s in allowed_schemes)
    if not normalized_schemes or any(s not in SAFE_PROTOCOLS for s in normalized_schemes):
        raise ValueError("invalid allowed_schemes configuration")

    parsed = urllib.parse.urlsplit(repo_url)
    scheme = parsed.scheme.lower()
    if scheme not in normalized_schemes:
        raise ValueError(f"scheme {parsed.scheme!r} is not allowed")

    if scheme == "file":
        if parsed.netloc not in ("", "localhost") or not parsed.path:
            raise ValueError("invalid file repository URL")
    else:
        host = parsed.hostname
        if not host or host.startswith("-"):
            raise ValueError("missing or invalid hostname")

    dest_str = os.fspath(dest_dir)
    if not dest_str or "\x00" in dest_str or dest_str.startswith("-"):
        raise ValueError("invalid destination path")

    env = os.environ.copy()
    env["GIT_ALLOW_PROTOCOL"] = ":".join(normalized_schemes)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"

    return subprocess.run(
        ["git", "clone", "--", repo_url, dest_str],
        shell=False,
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
