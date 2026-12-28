"""Restrict file reads to bounded, regular local files."""

import os
import stat
from pathlib import Path


def inspect_path(path: Path) -> os.stat_result:
    """Reject links in the full path, including Windows directory junctions."""
    if path.drive.startswith("\\\\"):
        raise OSError
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        if stat.S_ISLNK(info.st_mode) or (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise OSError
    return info


def read_text(path: Path, limit: int) -> str:
    info = inspect_path(path)
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise OSError
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit or b"\0" in data:
        raise OSError
    return data.decode("utf-8-sig")
