"""Git repository clone wrapper."""

from __future__ import annotations

import os
import subprocess


def clone_repo(
    repo_url: str,
    dest_dir: str | os.PathLike[str],
    allowed_schemes: tuple[str, ...] = ("https",),
) -> subprocess.CompletedProcess[str]:
    """Clone a Git repository from ``repo_url`` into ``dest_dir``."""
    return subprocess.run(
        ["git", "clone", repo_url, os.fspath(dest_dir)],
        shell=False,
        capture_output=True,
        text=True,
        check=False,
    )
