"""Secure Git clone wrapper enforcing URL allowlist, -- delimiter, and GIT_ALLOW_PROTOCOL."""

from __future__ import annotations

import ipaddress
import os
import subprocess
import urllib.parse

SAFE_PROTOCOLS = {"https", "http", "ssh", "git", "file"}


def _has_disallowed_remote_helper(repo_url: str, parsed: urllib.parse.SplitResult) -> bool:
    scheme = parsed.scheme
    if "::" in scheme:
        return True
    if scheme and repo_url[len(scheme) :].startswith("::"):
        return True
    if not parsed.netloc and "::" in repo_url.split("/", 1)[0]:
        return True
    if parsed.netloc:
        userinfo, sep, host_port = parsed.netloc.rpartition("@")
        if sep and "::" in userinfo:
            return True
        if host_port.startswith("["):
            end_bracket = host_port.find("]")
            if end_bracket == -1:
                return True
            literal = host_port[1:end_bracket]
            try:
                ipaddress.ip_address(literal)
            except ValueError:
                return True
            if "::" in host_port[end_bracket + 1 :]:
                return True
        elif "::" in host_port:
            return True
    return False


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

    normalized_schemes = tuple(s.lower() for s in allowed_schemes)
    if not normalized_schemes or any(s not in SAFE_PROTOCOLS for s in normalized_schemes):
        raise ValueError("invalid allowed_schemes configuration")

    parsed = urllib.parse.urlsplit(repo_url)
    if _has_disallowed_remote_helper(repo_url, parsed):
        raise ValueError("git remote helper syntax forbidden")

    scheme = parsed.scheme.lower()
    if scheme not in normalized_schemes:
        raise ValueError(f"scheme {parsed.scheme!r} is not allowed")
    if not repo_url[len(parsed.scheme) :].startswith("://"):
        raise ValueError("missing URL authority separator")

    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("invalid URL port") from exc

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
