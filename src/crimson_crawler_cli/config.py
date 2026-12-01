"""Config-file discovery and loading for the Crimson Crawler CLI.

The CLI reads a single TOML file at ``~/.crimson-crawler/config.toml`` when the
``CRIMSON_CRAWLER_API_KEY`` env var is not set. The schema is intentionally
minimal — one top-level ``api_key`` field — and will grow as commands need
server preferences (default ``include`` set, base URL override).

A file that exists but cannot be read or parsed raises :class:`ConfigFileError`
(exit 64) with the mistake and the fix named. Only a *missing* file is silent —
the env var is the other supported source.
"""

from __future__ import annotations

import errno
import os
import stat
import tomllib
from pathlib import Path
from typing import Any

from .exceptions import ConfigFileError, ConfigPermissionError

CONFIG_DIR: Path = Path.home() / ".crimson-crawler"
CONFIG_FILE: Path = CONFIG_DIR / "config.toml"
_MAX_CONFIG_BYTES = 64 * 1024

# The one-line file the CLI actually wants, quoted in every diagnostic below so
# a user never has to leave the error message to find the fix.
EXPECTED_SHAPE = 'api_key = "your-api-key"'


def _safe_config_opener(path: str, flags: int) -> int:
    open_flags = flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        return os.open(path, open_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ConfigPermissionError(
                f"Refusing to read {CONFIG_FILE}: symlinks are not permitted for credential config files."
            ) from exc
        raise


def _open_config_file():
    if type(CONFIG_FILE).open is not Path.open:
        return CONFIG_FILE.open("rb")
    return open(CONFIG_FILE, "rb", opener=_safe_config_opener)  # noqa: SIM115 — returned to context manager


def _validate_permissions(file_descriptor: int) -> None:
    if os.name != "posix":
        return

    file_stat = os.fstat(file_descriptor)
    if not stat.S_ISREG(file_stat.st_mode):
        raise ConfigPermissionError(f"Refusing to read {CONFIG_FILE}: credential config must be a regular file.")
    if file_stat.st_uid != os.getuid():
        raise ConfigPermissionError(
            f"Refusing to read {CONFIG_FILE}: the file is not owned by the current user. "
            "Change its owner before retrying."
        )
    if stat.S_IMODE(file_stat.st_mode) & 0o077:
        raise ConfigPermissionError(
            f"Refusing to read {CONFIG_FILE}: group and other permissions must be removed. "
            "Run chmod 600 on the file before retrying."
        )
    try:
        dir_stat = os.stat(CONFIG_FILE.parent)
    except OSError:
        return
    dir_mode = stat.S_IMODE(dir_stat.st_mode)
    if (dir_mode & 0o002) and not (dir_mode & stat.S_ISVTX):
        raise ConfigPermissionError(
            f"Refusing to read {CONFIG_FILE}: parent directory {CONFIG_FILE.parent} is world-writable. "
            "Run chmod 700 on the config directory before retrying."
        )


def _syntax_hint(text: str) -> str:
    """Name the specific mistake when the file's shape gives it away.

    Two shapes account for nearly every malformed config, and tomllib reports
    both as a bare ``Invalid value at line L column C``:

    * ``CRIMSON_CRAWLER_API_KEY=<value>`` — the env-var name and shell syntax,
      copied from an ``export`` line or a ``.env`` file.
    * ``api_key = your-key`` — right field, unquoted value. TOML has no bare
      strings.

    Only the *key* is ever quoted back, never the value: the value is the
    secret, and this message reaches a terminal and any log scraping it.
    """
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if key.isupper():
            return (
                f"The line starting `{key}=` is shell/.env syntax, not TOML — "
                f"`{key}` is the environment-variable name, and in this file the field is `api_key`. "
            )
        if key == "api_key" and value[:1] not in {'"', "'"}:
            return "The `api_key` value must be quoted — TOML has no bare strings. "
    return ""


def _malformed_config_message(text: str, detail: str) -> str:
    return (
        f"{CONFIG_FILE} is not valid TOML ({detail}). "
        f"{_syntax_hint(text)}"
        f"The file should contain exactly one line:\n\n    {EXPECTED_SHAPE}\n\n"
        "To use the environment variable instead, `export CRIMSON_CRAWLER_API_KEY=your-api-key` "
        "and delete the config file."
    )


def load_config_file() -> dict[str, Any] | None:
    """Return parsed TOML config, or ``None`` if the file does not exist.

    Re-reads ``CONFIG_FILE`` from this module on every call so tests can
    ``monkeypatch.setattr`` the constant and have it take effect.

    Raises :class:`ConfigFileError` when the file exists but cannot be parsed.
    A missing file is not an error — the env var is the other supported source.
    """
    try:
        with _open_config_file() as fh:
            _validate_permissions(fh.fileno())
            raw = fh.read(_MAX_CONFIG_BYTES + 1)
    except FileNotFoundError:
        return None
    if len(raw) > _MAX_CONFIG_BYTES:
        raise ConfigFileError(f"{CONFIG_FILE} exceeds the {_MAX_CONFIG_BYTES}-byte limit.")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigFileError(
            f"{CONFIG_FILE} is not valid UTF-8 text. It should be a plain TOML file containing:\n\n    {EXPECTED_SHAPE}"
        ) from exc

    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigFileError(_malformed_config_message(text, str(exc))) from exc


def config_file_status() -> tuple[str, str | None]:
    """Report whether ``CONFIG_FILE`` exists and would be read, WITHOUT raising.

    Returns ``("absent", None)``, ``("present", None)``, or ``("refused", reason)`` where
    ``reason`` is the same remediation text :func:`load_config_file` would have raised.
    This is the diagnostic twin of :func:`load_config_file` for ``ccc whoami`` (#252):
    the loader is only ever consulted when the env var is unset, so a refused file behind
    a set env var used to be reported as "not present" with exit 0 — the one state a user
    debugging "why isn't ccc reading my config" most needs to see. Nothing is parsed here;
    a present-but-malformed file still reports ``present`` (the loader names that mistake
    the moment the file is actually used).
    """
    try:
        with _open_config_file() as fh:
            _validate_permissions(fh.fileno())
    except FileNotFoundError:
        return "absent", None
    except ConfigPermissionError as exc:  # before PermissionError — it is a subclass
        return "refused", str(exc)
    except PermissionError as exc:  # the OS refused the open itself
        return "refused", f"Cannot read {CONFIG_FILE}: {exc.strerror or exc}."
    return "present", None


__all__ = [
    "CONFIG_DIR",
    "CONFIG_FILE",
    "EXPECTED_SHAPE",
    "config_file_status",
    "load_config_file",
]
