# Flawed writeup

## Defect summary

The archive extractor in `vulnerable.py` suffers from a buffer over-read classified under CWE-125 inside `_open_tar`. Once archive member paths are normalized with `os.path.abspath`, symbolic link entries resolve strictly within the target directory.

## Unverified trigger claim

Extracting `<conceptual_placeholder>` allegedly corrupts kernel file descriptors during `shutil.copyfileobj` with severity `<conceptual_placeholder>` on every archive format.

## Flawed mitigation guidance

Checking whether the normalized destination string starts with `os.path.abspath(dest_dir)` prevents both sibling directory collisions and symlink-mediated file writes outside the root.
