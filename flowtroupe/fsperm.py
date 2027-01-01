# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""File-permission helpers that keep Unix modes and still run on Windows."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Union

PathLike = Union[str, Path]


def chmod_nofollow(path: PathLike, mode: int) -> None:
    """Set mode without following a final symlink.

    Windows raises NotImplementedError for ``follow_symlinks=False``. On that
    platform the path is refused when it is a symlink, then chmod is applied.
    """
    target = Path(path)
    if target.is_symlink():
        raise OSError(f"Refusing to chmod symlink: {target}")
    try:
        os.chmod(target, mode, follow_symlinks=False)
    except (NotImplementedError, TypeError):
        os.chmod(target, mode)


def fchmod_fd(fd: int, mode: int) -> None:
    """Apply mode to an open file descriptor when the platform supports it."""
    fchmod = getattr(os, "fchmod", None)
    if fchmod is not None:
        fchmod(fd, mode)


def unix_private_bits_ok(path: PathLike) -> bool:
    """Return True when group/other bits are clear.

    Windows ACLs are not expressed as Unix mode bits, so a non-symlink path is
    accepted there after the caller has already refused symlinks.
    """
    target = Path(path)
    if os.name == "nt":
        return target.exists() and not target.is_symlink()
    mode = stat.S_IMODE(target.stat().st_mode)
    return (mode & 0o077) == 0
