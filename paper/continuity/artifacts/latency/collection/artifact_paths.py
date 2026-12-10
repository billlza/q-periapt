"""Resolve evidence files within the directory selected for a measurement."""
import os
from pathlib import Path


def artifact_path(directory, *parts):
    root = os.path.realpath(directory)
    path = os.path.realpath(os.path.join(root, *parts))
    if not path.startswith(os.path.join(root, '')) or path == root:
        raise ValueError(f'path outside the selected directory: {path}')
    return Path(path)
