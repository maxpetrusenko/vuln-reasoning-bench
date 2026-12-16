"""Vulnerable tar archive extractor joining member names directly."""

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
    """Extract tar members directly using os.path.join without path or link checks."""
    dest = os.fspath(dest_dir)
    os.makedirs(dest, exist_ok=True)
    extracted: list[str] = []

    with _open_tar(archive) as tf:
        for member in tf.getmembers():
            target = os.path.join(dest, member.name)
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
