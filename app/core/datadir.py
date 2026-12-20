"""Data-folder safety checks.

The live database and project data must not sit inside a cloud-sync folder
(OneDrive, Google Drive, Dropbox, iCloud...): sync clients can corrupt SQLite WAL files.
Backup targets MAY be synced folders.
"""
from __future__ import annotations

import os
from pathlib import PurePath, PurePosixPath, PureWindowsPath
from typing import Mapping

_SYNC_NAME_PREFIXES = ("onedrive", "google drive", "googledrive", "dropbox", "icloud", "iclouddrive", "pcloud", "mega sync")
_SYNC_ENV_VARS = ("OneDrive", "OneDriveConsumer", "OneDriveCommercial")


def _as_pure(path: str | PurePath) -> PurePath:
    if isinstance(path, PurePath):
        return path
    return PureWindowsPath(path) if ("\\" in path or (len(path) > 1 and path[1] == ":")) else PurePosixPath(path)


def detect_synced_folder(path: str | PurePath, env: Mapping[str, str] | None = None) -> str | None:
    """Return a short description if ``path`` is inside a known sync folder, else None."""
    p = _as_pure(path)
    parts = [part.lower() for part in p.parts]
    for part in parts:
        if part.startswith(_SYNC_NAME_PREFIXES):
            return f"inside a folder named like a cloud-sync folder ({part})"
    env = os.environ if env is None else env
    is_win = isinstance(p, PureWindowsPath)
    for var in _SYNC_ENV_VARS:
        root = env.get(var)
        if not root:
            continue
        root_p = PureWindowsPath(root) if is_win else PurePosixPath(root)
        rp = [x.lower() for x in root_p.parts]
        if len(parts) >= len(rp) and parts[:len(rp)] == rp:
            return f"inside the {var} folder"
    return None


class UnsafeDataDirError(Exception):
    pass


def assert_data_dir_safe(path: str | PurePath, *, force: bool = False, env: Mapping[str, str] | None = None) -> None:
    reason = detect_synced_folder(path, env)
    if reason and not force:
        raise UnsafeDataDirError(
            f"Data folder {path} is {reason}. Sync clients can corrupt the database. "
            "Choose a local folder such as C:\\OMNIA\\data (or set the force option if you accept the risk)."
        )
