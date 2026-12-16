"""Secure tar extractor rejecting symlinks, special files, and realpath escapes."""

from __future__ import annotations

import io
import os
import pathlib
import shutil
import tarfile

MAX_MEMBERS = 4096
MAX_TOTAL_BYTES = 50 * 1024 * 1024


def _open_tar(archive: str | os.PathLike[str] | bytes) -> tarfile.TarFile:
    try:
        if isinstance(archive, (bytes, bytearray)):
            return tarfile.open(fileobj=io.BytesIO(bytes(archive)), mode="r:*")
        return tarfile.open(os.fspath(archive), mode="r:*")
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise ValueError("invalid tar archive") from exc


def _validate_member_parts(name: str) -> pathlib.PurePosixPath:
    if not isinstance(name, str) or not name or "\x00" in name:
        raise ValueError("invalid empty or NUL member name")
    if "\\" in name or name.startswith("/"):
        raise ValueError(f"unsafe absolute or backslash path {name!r}")
    if len(name) >= 2 and name[1] == ":" and name[0].isalpha():
        raise ValueError(f"drive path forbidden {name!r}")
    posix_path = pathlib.PurePosixPath(name)
    if posix_path.is_absolute():
        raise ValueError(f"absolute path forbidden {name!r}")
    for part in posix_path.parts:
        if part in ("", ".", ".."):
            if part == "..":
                raise ValueError(f"parent traversal forbidden {name!r}")
    rel_parts = [p for p in posix_path.parts if p not in ("", ".")]
    if not rel_parts:
        return pathlib.PurePosixPath(".")
    return pathlib.PurePosixPath(*rel_parts)


def _assert_no_symlink_components(real_dest: str, rel_path: pathlib.PurePosixPath) -> str:
    cur = real_dest
    for part in rel_path.parts:
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            raise ValueError(f"existing symlink component blocked {cur!r}")
    real_target = os.path.realpath(cur)
    if os.path.commonpath([real_dest, real_target]) != real_dest:
        raise ValueError("resolved target escapes destination directory")
    return real_target


def extract_safe(
    archive: str | os.PathLike[str] | bytes,
    dest_dir: str | os.PathLike[str],
) -> list[str]:
    """Safely extract regular files and directories inside dest_dir."""
    os.makedirs(os.fspath(dest_dir), exist_ok=True)
    real_dest = os.path.realpath(os.fspath(dest_dir))
    extracted: list[str] = []
    total_bytes = 0

    try:
        with _open_tar(archive) as tf:
            members = tf.getmembers()
            if len(members) > MAX_MEMBERS:
                raise ValueError("too many archive members")

            for member in members:
                if not (member.isreg() or member.isdir()):
                    raise ValueError(f"unsupported non-regular archive entry {member.name!r}")
                rel_path = _validate_member_parts(member.name)
                if rel_path == pathlib.PurePosixPath("."):
                    if member.isdir():
                        continue
                    raise ValueError("regular file cannot target archive root")

                real_target = _assert_no_symlink_components(real_dest, rel_path)
                if real_target == real_dest:
                    raise ValueError("target cannot equal destination root")

                if member.isdir():
                    os.makedirs(real_target, exist_ok=True)
                    extracted.append(rel_path.as_posix())
                    continue

                if member.size < 0:
                    raise ValueError("negative member size")
                total_bytes += member.size
                if total_bytes > MAX_TOTAL_BYTES:
                    raise ValueError("extracted archive size limit exceeded")

                parent = os.path.dirname(real_target)
                os.makedirs(parent, exist_ok=True)
                if os.path.realpath(parent) != parent and os.path.commonpath(
                    [real_dest, os.path.realpath(parent)]
                ) != real_dest:
                    raise ValueError("parent directory escaped destination")

                src = tf.extractfile(member)
                if src is None:
                    raise ValueError(f"could not read regular file {member.name!r}")
                with src, open(real_target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                extracted.append(rel_path.as_posix())
    except ValueError:
        raise
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise ValueError("failed reading tar archive") from exc

    return extracted
