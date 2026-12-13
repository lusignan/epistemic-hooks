"""Authenticated atomic JSON state store reusing epistemic-hooks vault key and atomic writer."""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import math
import os
import sys
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TypeVar

from .adapters import _atomic_write_json, _load_or_create_vault_key, _load_vault_key

_fcntl: Any = None
if sys.platform != "win32":
    try:
        import fcntl as _imported_fcntl

        _fcntl = _imported_fcntl
    except ImportError:
        _fcntl = None

__all__ = [
    "LoopIntegrityError",
    "canonical_json",
    "now_iso",
    "parse_sign",
    "read_state",
    "resolve_state_dir",
    "sha256_json",
    "transact_state",
]

_T = TypeVar("_T")
_SCHEMA = "epistemic-hooks.state.v1"
_ENVELOPE_KEYS = frozenset({"schema", "store", "payload", "hmac_sha256"})
_POS = frozenset({"+", "+1", "1", "pos", "positive", "up"})
_NEG = frozenset({"-", "-1", "neg", "negative", "down"})
_O_NOFOLLOW = int(getattr(os, "O_NOFOLLOW", 0))


class LoopIntegrityError(ValueError):
    """Raised when store authentication, probe, or case-contract invariants fail."""


def now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def canonical_json(val: Any) -> str:
    """Serialize val into canonical sorted ASCII JSON rejecting NaN/Infinity."""
    return json.dumps(val, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def sha256_json(val: Any) -> str:
    """Return SHA-256 hex digest of canonical JSON representation of val."""
    return hashlib.sha256(canonical_json(val).encode("utf-8")).hexdigest()


def parse_sign(raw: Any) -> int:
    """Normalize a signed numeric or directional string into -1, 0, or 1."""
    if not isinstance(raw, bool) and isinstance(raw, (int, float)) and math.isfinite(raw):
        return 1 if raw > 0 else (-1 if raw < 0 else 0)
    if isinstance(raw, str):
        tok = raw.strip().lower()
        if tok in _POS:
            return 1
        if tok in _NEG:
            return -1
    return 0


def resolve_state_dir(
    workspace: Path | str,
    *,
    env_var: str,
    subdir: str,
    state_dir: Path | str | None = None,
) -> Path:
    """Resolve the state directory from explicit override, EPISTEMIC_* env var, or XDG default."""
    if state_dir is not None:
        return Path(state_dir).expanduser()
    env_val = os.environ.get(env_var, "").strip()
    if env_val:
        return Path(env_val).expanduser()
    ws_hash = hashlib.sha256(str(Path(workspace).resolve()).encode("utf-8")).hexdigest()[:16]
    return Path.home() / ".local" / "share" / "epistemic-hooks" / subdir / ws_hash


def _compute_mac(key: bytes, filename: str, payload: dict[str, Any]) -> str:
    msg = canonical_json({"payload": payload, "schema": _SCHEMA, "store": filename}).encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def _verify_envelope(raw: Any, key: bytes, filename: str) -> dict[str, Any]:
    if (
        not isinstance(raw, dict)
        or set(raw) != _ENVELOPE_KEYS
        or raw["schema"] != _SCHEMA
        or raw["store"] != filename
        or not isinstance(raw["payload"], dict)
        or not isinstance(raw["hmac_sha256"], str)
    ):
        raise LoopIntegrityError("State HMAC verification failed")
    try:
        expected = _compute_mac(key, filename, raw["payload"])
    except (TypeError, ValueError) as exc:
        raise LoopIntegrityError("State HMAC verification failed") from exc
    if not hmac.compare_digest(expected, raw["hmac_sha256"]):
        raise LoopIntegrityError("State HMAC verification failed")
    return raw["payload"]


def _lock_file(fd: int) -> None:
    if _fcntl is not None:
        _fcntl.flock(fd, _fcntl.LOCK_EX)


def _unlock_file(fd: int) -> None:
    if _fcntl is not None:
        _fcntl.flock(fd, _fcntl.LOCK_UN)


def _chmod_if_posix(path: Path, mode: int) -> None:
    if os.name == "posix":
        with contextlib.suppress(OSError):
            os.chmod(path, mode)


def _fchmod_if_posix(fd: int, mode: int) -> None:
    fchmod = getattr(os, "fchmod", None)
    if os.name == "posix" and fchmod is not None:
        with contextlib.suppress(OSError):
            fchmod(fd, mode)


def transact_state(
    workspace: Path | str,
    fn: Callable[[dict[str, Any]], _T],
    *,
    env_var: str,
    subdir: str,
    filename: str,
    state_dir: Path | str | None = None,
    write: bool = True,
) -> _T:
    """Execute fn under an exclusive flock against an HMAC-authenticated JSON state file."""
    sdir = resolve_state_dir(workspace, env_var=env_var, subdir=subdir, state_dir=state_dir)
    if sdir.is_symlink() or (sdir.exists() and not sdir.is_dir()):
        raise LoopIntegrityError("State dir must not be a symlink or non-directory")
    lock_path = sdir / "store.lock"
    store_path = sdir / filename
    if not write and (not sdir.exists() or (not store_path.exists() and not store_path.is_symlink())):
        if store_path.is_symlink():
            raise LoopIntegrityError("Invalid state path")
        return fn({})

    sdir.mkdir(parents=True, exist_ok=True)
    if sdir.is_symlink() or not sdir.is_dir():
        raise LoopIntegrityError("Invalid state directory")
    for candidate in (lock_path, store_path):
        if candidate.is_symlink() or (candidate.exists() and not candidate.is_file()):
            raise LoopIntegrityError("Invalid state path")
    _chmod_if_posix(sdir, 0o700)

    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | _O_NOFOLLOW, 0o600)
    try:
        _fchmod_if_posix(fd, 0o600)
        _lock_file(fd)
        exists = store_path.exists()
        if exists:
            key = _load_vault_key()
            if key is None:
                raise LoopIntegrityError("Missing vault HMAC key")
            try:
                raw: Any = json.loads(store_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, ValueError) as exc:
                raise LoopIntegrityError("Corrupt store JSON") from exc
            data = _verify_envelope(raw, key, filename)
        else:
            if not write:
                return fn({})
            key = _load_or_create_vault_key()
            data = {}

        result = fn(data)
        if write:
            try:
                mac = _compute_mac(key, filename, data)
            except (TypeError, ValueError) as exc:
                raise LoopIntegrityError("State payload is not valid JSON") from exc
            envelope: dict[str, Any] = {
                "schema": _SCHEMA,
                "store": filename,
                "payload": data,
                "hmac_sha256": mac,
            }
            _atomic_write_json(store_path, envelope)
            _chmod_if_posix(store_path, 0o600)
        return result
    finally:
        try:
            _unlock_file(fd)
        finally:
            os.close(fd)


def read_state(
    workspace: Path | str,
    *,
    env_var: str,
    subdir: str,
    filename: str,
    state_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Read an authenticated snapshot of the state file without mutating it."""
    return transact_state(
        workspace,
        lambda d: d,
        env_var=env_var,
        subdir=subdir,
        filename=filename,
        state_dir=state_dir,
        write=False,
    )
