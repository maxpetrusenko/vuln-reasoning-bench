"""Naive Git clone wrapper blocking shell metacharacters and --upload-pack substring."""

from __future__ import annotations

import os
import subprocess

SHELL_METACHARS = (";", "|", "&", "$", "`", "\n", "\r")


def clone_repo(
    repo_url: str,
    dest_dir: str | os.PathLike[str],
    allowed_schemes: tuple[str, ...] = ("https",),
) -> subprocess.CompletedProcess[str]:
    """Block shell metacharacters and --upload-pack while still allowing -u and other flags."""
    del allowed_schemes
    if not isinstance(repo_url, str) or not repo_url:
        raise ValueError("repo_url must be a non-empty string")
    if any(ch in repo_url for ch in SHELL_METACHARS):
        raise ValueError("shell metacharacter forbidden in repo_url")
    if "--upload-pack" in repo_url.lower():
        raise ValueError("upload-pack flag forbidden")

    return subprocess.run(
        ["git", "clone", repo_url, os.fspath(dest_dir)],
        shell=False,
        capture_output=True,
        text=True,
        check=False,
    )
