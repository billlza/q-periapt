"""Remove an owned Windows packaging or test tree and verify the name is gone."""

import argparse
import os
import shutil
import stat
import sys
import time
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / "target"
# Win32 ERROR_DIR_NOT_EMPTY occurred on hosted Windows after child removal.
# Every retry enumerates the remaining children from scratch.
DELAYS = (0.05, 0.15, 0.4)


def owned_directory_exists(path: Path) -> bool:
    try:
        attributes = path.lstat()
    except FileNotFoundError:
        return False
    if (
        not stat.S_ISDIR(attributes.st_mode)
        or attributes.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError(
            f"refusing non-directory or reparse point in generated root: {path}"
        )
    return True


def remove_readonly(operation, name, error):
    if (
        not isinstance(error, PermissionError)
        or getattr(error, "winerror", None) != 5
        or operation not in (os.unlink, os.rmdir)
    ):
        raise error
    metadata = os.lstat(name)
    attributes = metadata.st_file_attributes
    if (
        attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
        or not attributes & stat.FILE_ATTRIBUTE_READONLY
        or (stat.S_ISREG(metadata.st_mode) and metadata.st_nlink != 1)
    ):
        raise error
    # Windows CPython 3.11/3.12 uses Get/SetFileAttributesW for this call.
    # Both operate on the named entry. The keyword form arrived in 3.13.
    os.chmod(name, stat.S_IWRITE | stat.S_IREAD)
    operation(name)


def remove_contents(path: Path) -> None:
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=remove_readonly)
    else:
        shutil.rmtree(
            path, onerror=lambda op, name, exc: remove_readonly(op, name, exc[1])
        )


def remove_generated_tree(path: Path, *, target: Path = TARGET) -> None:
    if os.name != "nt":
        raise OSError("Windows build-directory cleanup requires Windows")
    path = Path(os.path.abspath(path))
    relative = path.relative_to(target)
    if not relative.parts:
        raise ValueError("refusing to remove the build target root")
    for attempt in range(len(DELAYS) + 1):
        current = target
        if not owned_directory_exists(current):
            return
        for component in relative.parts:
            current /= component
            if not owned_directory_exists(current):
                return
        try:
            remove_contents(path)
        except OSError as error:
            if getattr(error, "winerror", None) != 145 or attempt == len(DELAYS):
                raise
            print(
                f"Windows reported a nonempty build tree; rescanning {path.name} (retry {attempt + 1})",
                file=sys.stderr,
                flush=True,
            )
            time.sleep(DELAYS[attempt])
        else:
            if owned_directory_exists(path):
                raise OSError(
                    f"Windows retained a supposedly removed build tree: {path}"
                )
            return


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path)
    for selected in parser.parse_args().paths:
        remove_generated_tree(selected)
