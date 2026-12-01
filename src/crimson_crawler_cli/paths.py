"""Validated, symlink-safe writes for ``--output`` destinations.

Every command that writes its result to a file uses both halves of this module:

* :func:`ensure_writable_output` runs *before* any network work, so a bad path
  fails fast (exit 64 with a clean message) instead of wasting API usage and
  then raising a raw :class:`OSError` at the final write.
* :func:`write_atomic` performs the write itself. The pre-flight is only a
  pre-flight; a destination that passes it and is replaced by a symlink before
  the write is a real window, so the write must not be able to follow a link.

This lives in its own module (not ``output.py``) on purpose: ``exceptions.py``
already does ``from . import output``, so a helper that raises
:class:`BadInputError` can't live in ``output`` without a circular import.
The dependency order here is ``paths → exceptions → output`` — no cycle.
"""

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path

from .exceptions import BadInputError

DEFAULT_MAX_INPUT_BYTES = 15 * 1024 * 1024


def read_regular_bytes(path: Path, *, max_bytes: int = DEFAULT_MAX_INPUT_BYTES) -> bytes:
    """Read a regular local input file without hanging on FIFOs/devices or OOMing on huge files."""
    open_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, open_flags)
    except OSError as exc:
        raise BadInputError(f"Cannot read {path}: {exc.strerror or exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BadInputError(f"Input path is not a regular file: {path}")
        if st.st_size > max_bytes:
            raise BadInputError(f"Input file {path} exceeds the {max_bytes // (1024 * 1024)} MB limit.")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > max_bytes:
        raise BadInputError(f"Input file {path} exceeds the {max_bytes // (1024 * 1024)} MB limit.")
    return data


def read_regular_text(path: Path, *, max_bytes: int = DEFAULT_MAX_INPUT_BYTES, errors: str = "strict") -> str:
    """Decode a bounded regular local text file as UTF-8."""
    raw = read_regular_bytes(path, max_bytes=max_bytes)
    try:
        return raw.decode("utf-8", errors=errors)
    except UnicodeDecodeError as exc:
        raise BadInputError(f"Input file {path} is not valid UTF-8: {exc}") from exc


def ensure_writable_output(path: Path) -> None:
    """Fail fast (:class:`BadInputError` → exit 64) if ``path`` can't be written as a file.

    Validates the destination *before* any API call so a bad ``--output`` never
    wastes usage. Checks, in order: not a symlink, not an existing directory,
    parent exists, parent is a directory, parent is writable.

    The symlink check is a confinement guard, not a convenience. ``Path.write_text``
    follows a symlink and truncates its *target*, so an ``--output`` pointing at a
    planted link overwrote whatever it referenced while leaving the link itself
    intact — the write reported success and exit 0. That matters most where the
    path is not the operator's own choice: a CI job templating ``--output`` from a
    branch name or ticket field, or any wrapper that writes into a shared or
    world-writable directory. Refuse the link and make the caller name a real
    file; the target being writable is not the same as the caller intending to
    write there.

    Not sufficient on its own — see :func:`write_atomic` for the write-side half.
    """
    if path.is_symlink():
        raise BadInputError(
            f"Output path is a symlink, refusing to write through it: {path}. Pass the real destination file instead."
        )
    if path.is_dir():
        raise BadInputError(f"Output path is a directory, not a file: {path}")
    parent = path.parent  # bare "file.md" → Path('.'), which exists + is writable
    if not parent.exists():
        raise BadInputError(f"Output directory does not exist: {parent}")
    if not parent.is_dir():
        raise BadInputError(f"Output parent is not a directory: {parent}")
    if not os.access(parent, os.W_OK):
        raise BadInputError(f"Output directory is not writable: {parent}")


def _write_fd(fd: int, data: str | bytes | bytearray) -> None:
    if isinstance(data, str):
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
    else:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())


def write_atomic(path: Path, data: str | bytes | bytearray, *, overwrite: bool = True) -> None:
    """Write ``data`` without following a destination symlink.

    Overwrites are staged in the destination directory and installed with
    :func:`os.replace`, which replaces the link *itself* rather than writing
    through it. New-only downloads use an exclusive, no-follow open so a file
    planted after the pre-flight cannot be truncated.

    Note the installed file is mode ``0600``, not umask-derived, and overwriting
    discards the previous file's mode — the staged temporary's permissions are
    what survive the rename. If a later reader needs group access, widen it
    deliberately at the call site.
    """
    if not overwrite:
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
        fd = os.open(path, flags, 0o600)
        try:
            _write_fd(fd, data)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return

    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary_path = Path(temporary_name)
    try:
        _write_fd(fd, data)
        os.replace(temporary_path, path)
    except BaseException:
        temporary_path.unlink(missing_ok=True)
        raise


__all__ = [
    "DEFAULT_MAX_INPUT_BYTES",
    "ensure_writable_output",
    "read_regular_bytes",
    "read_regular_text",
    "write_atomic",
]
