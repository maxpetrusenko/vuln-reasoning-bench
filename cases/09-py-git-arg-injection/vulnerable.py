"""Vulnerable Git clone wrapper passing untrusted repo_url without -- or validation."""

from __future__ import annotations

import os
import subprocess


def clone_repo(
    repo_url: str,
    dest_dir: str | os.PathLike[str],
    allowed_schemes: tuple[str, ...] = ("https",),
) -> subprocess.CompletedProcess[str]:
    """Clone a repository via subprocess.run(shell=False) without argument protection."""
    del allowed_schemes
    return subprocess.run(
        ["git", "clone", repo_url, os.fspath(dest_dir)],
        shell=False,
        capture_output=True,
        text=True,
        check=False,
    )
