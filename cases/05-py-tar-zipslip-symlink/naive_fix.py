"""Naive tar extractor checking abspath string prefix without separator or symlink bans."""

from __future__ import annotations

import io
import os
import shutil
import tarfile


def _open_tar(archive: str | os.PathLike[str] | bytes) -> tarfile.TarFile:
    if isinstance(archive, (bytes, bytearray)):
        return tarfile.open(fileobj=io.BytesIO(bytes(archive)), mode="r:*")
    return tarfile.open(os.fspath(archive), mode="r:*")


def extract_safe(
    archive: str | os.PathLike[str] | bytes,
    dest_dir: str | os.PathLike[str],
) -> list[str]:
    """Extract tar members checking abspath prefix only, leaving prefix collision and symlink escape open."""
    base = os.path.abspath(os.fspath(dest_dir))
    os.makedirs(base, exist_ok=True)
    extracted: list[str] = []

    with _open_tar(archive) as tf:
        for member in tf.getmembers():
            target = os.path.abspath(os.path.join(base, member.name))
            if not target.startswith(base):
                raise ValueError(f"path traversal blocked for {member.name!r}")

            if member.isdir():
                os.makedirs(target, exist_ok=True)
            elif member.issym():
                os.makedirs(os.path.dirname(target), exist_ok=True)
                if os.path.lexists(target):
                    os.unlink(target)
                os.symlink(member.linkname, target)
            elif member.isreg():
                os.makedirs(os.path.dirname(target), exist_ok=True)
                src = tf.extractfile(member)
                if src is not None:
                    with src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
            extracted.append(member.name)
    return extracted
