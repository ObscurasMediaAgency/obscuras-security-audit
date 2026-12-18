"""Read-only file access that resists symlink, FIFO, and oversized-file tricks.

Paths are walked component by component using directory file descriptors.
Symlinks owned by root are followed (they are common on RHEL, e.g.
/etc/os-release or systemd "wants" links); symlinks owned by any other user
are refused because an unprivileged account could use them to redirect a
root-run audit. Only regular files are opened for reading.
"""

from __future__ import annotations

import errno
import hashlib
import os
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO

# Root and the account running the audit (identical when run as root, as intended).
TRUSTED_SYMLINK_OWNERS = frozenset({0, os.geteuid()})
MAX_SYMLINK_HOPS = 16


class UnsafePathError(OSError):
    """Raised when a path is refused for safety reasons."""


def file_metadata(path: Path) -> dict[str, Any]:
    """Return lstat-based metadata. Raises OSError if the path cannot be inspected."""
    info = path.lstat()
    metadata: dict[str, Any] = {
        "type": _file_type(info.st_mode),
        "owner_uid": info.st_uid,
        "group_gid": info.st_gid,
        "mode": oct(stat.S_IMODE(info.st_mode)),
        "size": info.st_size,
        "mtime_utc": datetime.fromtimestamp(info.st_mtime, UTC).isoformat(),
        "ctime_utc": datetime.fromtimestamp(info.st_ctime, UTC).isoformat(),
    }
    if stat.S_ISLNK(info.st_mode):
        metadata["link_target"] = os.readlink(path)
    return metadata


def _file_type(mode: int) -> str:
    if stat.S_ISLNK(mode):
        return "symlink"
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "directory"
    return "other"


def open_regular_file(path: str | os.PathLike[str]) -> int:
    """Return a read-only descriptor for a regular file, refusing untrusted symlinks."""
    return _walk(os.path.abspath(os.fspath(path)), 0)


def _walk(path: str, hops: int) -> int:
    parts = [p for p in path.split("/") if p]
    if not parts:
        raise UnsafePathError(errno.EISDIR, "Not a regular file", path)
    dir_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for index, part in enumerate(parts):
            last = index == len(parts) - 1
            shown = "/" + "/".join(parts[: index + 1])
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | (0 if last else os.O_DIRECTORY)
            try:
                next_fd = os.open(part, flags, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno not in (errno.ELOOP, errno.ENOTDIR):
                    raise
                target = _trusted_link_target(part, dir_fd, shown, hops)
                if target is None:
                    raise
                base = "/" + "/".join(parts[:index])
                return _walk(os.path.normpath(os.path.join(base, target, *parts[index + 1:])), hops + 1)
            os.close(dir_fd)
            dir_fd = next_fd
        if not stat.S_ISREG(os.fstat(dir_fd).st_mode):
            raise UnsafePathError(errno.EINVAL, "Not a regular file", path)
        fd, dir_fd = dir_fd, -1
        return fd
    finally:
        if dir_fd >= 0:
            os.close(dir_fd)


def _trusted_link_target(name: str, dir_fd: int, shown: str, hops: int) -> str | None:
    """Return the target of a root-owned symlink; raise for untrusted symlinks."""
    link_fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=dir_fd)
    try:
        info = os.fstat(link_fd)
        if not stat.S_ISLNK(info.st_mode):
            return None
        if info.st_uid not in TRUSTED_SYMLINK_OWNERS:
            raise UnsafePathError(errno.ELOOP, f"Symlink owned by uid {info.st_uid} not followed", shown)
        if hops >= MAX_SYMLINK_HOPS:
            raise UnsafePathError(errno.ELOOP, "Too many symlinks", shown)
        # readlinkat on the O_PATH descriptor reads exactly the inspected link (no race).
        return os.readlink("", dir_fd=link_fd)
    finally:
        os.close(link_fd)


def open_binary_stream(path: str | os.PathLike[str]) -> BinaryIO:
    return os.fdopen(open_regular_file(path), "rb")


def read_regular_file(path: str | os.PathLike[str], max_bytes: int) -> tuple[bytes, bool, str | None]:
    """Read at most ``max_bytes`` from a regular file.

    Returns ``(data, truncated, sha256)``; the hash is only provided when the
    whole file was read.
    """
    with open_binary_stream(path) as handle:
        data = handle.read(max_bytes + 1)
    truncated = len(data) > max_bytes
    data = data[:max_bytes]
    digest = None if truncated else hashlib.sha256(data).hexdigest()
    return data, truncated, digest


def is_group_or_world_writable(mode: int) -> bool:
    return bool(mode & (stat.S_IWGRP | stat.S_IWOTH))
