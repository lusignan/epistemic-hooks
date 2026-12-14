"""Multi-harness wire protocol adapter for Claude Code, Google Antigravity, and Gemini CLI."""
from __future__ import annotations

import ast
import contextlib
import datetime as dt
import fnmatch
import glob
import hashlib
import hmac
import json
import os
import posixpath
import re
import secrets
import shlex
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .claims import evaluate_stop_claims
from .clock import (
    check_doc_citations,
    check_future_timestamps,
    check_placeholder_timestamps,
    parse_iso_timestamp,
)
from .config import (
    EpistemicConfig,
    canonicalize_posix_path,
    collect_existing_vault_entries,
    directory_contains_vault_target,
    glob_to_regex,
    load_config,
    matches_governed_doc,
    matches_path_globs,
    resolve_shared_state_root,
)
from .provenance import (
    EDIT_WRITE_TOOLS,
    SHELL_COMMAND_TOOLS,
    _first_str,
    check_numeric_provenance,
    extract_write_intents,
)
from .transcript import (
    TranscriptSnapshot,
    read_transcript,
    strip_code_spans,
    strip_fenced_code_blocks,
    strip_thinking_blocks,
)

_STOP_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "node_modules",
        "build",
        "dist",
    }
)
_MAX_GOVERNED_DOC_BYTES = 2 * 1024 * 1024

ANTIGRAVITY_KEYS: frozenset[str] = frozenset(
    {
        "toolCall",
        "hookEventName",
        "continuationActive",
        "transcriptPath",
        "workspacePaths",
        "lastAssistantMessage",
        "conversationId",
        "lastUserInput",
        "terminationReason",
        "executionNum",
    }
)

CLAUDE_CODE_KEYS: frozenset[str] = frozenset(
    {
        "tool_name",
        "hook_event_name",
        "tool_input",
        "stop_hook_active",
        "agent_transcript_path",
    }
)

GEMINI_CLI_EVENTS: frozenset[str] = frozenset(
    {
        "BeforeTool",
        "AfterTool",
        "BeforeToolSelection",
    }
)

VAULT_OVERRIDE_FLAGS: frozenset[str] = frozenset({"allow-vault-read"})
VAULT_KEY_ENV_VAR: str = "EPISTEMIC_VAULT_KEY_PATH"
DEFAULT_VAULT_UNLOCK_TTL_SECONDS: int = 3600
_PROTECTED_VAULT_RECEIPT_GLOBS: tuple[str, ...] = (
    ".agents/state/vault_unlock*",
    "**/.agents/state/vault_unlock*",
)
_SHELL_GLOB_META_CHARS: frozenset[str] = frozenset("*?[")
_SHELL_BARE_GLOB_FILE_CMDS: frozenset[str] = frozenset(
    {
        "cat",
        "head",
        "tail",
        "less",
        "more",
        "ls",
        "wc",
        "cp",
        "mv",
        "rm",
        "tar",
        "zip",
        "grep",
        "rg",
        "awk",
        "sed",
        "gsed",
        "cut",
        "sort",
        "uniq",
        "strings",
        "xxd",
        "od",
        "hexdump",
        "base64",
        "find",
        "stat",
        "file",
        "du",
        "nl",
        "tac",
        "rev",
        "paste",
        "diff",
        "sha256sum",
        "md5",
        "shasum",
        "python",
        "python3",
    }
)
_SHELL_INTERPRETERS: frozenset[str] = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_SHELL_WRAPPER_CMDS: frozenset[str] = frozenset(
    {"env", "command", "exec", "nohup", "time", "nice", "sudo"}
)
_SHELL_HEREDOC_RE = re.compile(
    r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?[^\n]*\n(.*?)\n[ \t]*\1\b",
    re.DOTALL,
)
_SHELL_BRACE_EXP_RE = re.compile(r"([^{}\s]*)\{([^{}\s,]+(?:,[^{}\s,]+)+)\}([^{}\s]*)")
_SHELL_MUTATION_REDIR_RE = re.compile(
    r"(?:^|[ \t;&|])(?:\d*>>|\d*>\|?|\d*>|&>>?)[ \t]*['\"]?([^\s'\"|;&>]+)['\"]?"
)
_SHELL_TEE_TARGET_RE = re.compile(
    r"(?:^|[ \t;&|])tee(?:\s+(?:-[a-zA-Z]+|--append))*\s+([^\n|;&>]+)"
)
_MAX_INSPECT_SCRIPT_BYTES: int = 256 * 1024
_MAX_GLOB_EXPANSIONS: int = 2000

READ_SEARCH_TOOLS: frozenset[str] = frozenset(
    {
        "Read",
        "Grep",
        "Glob",
        "LS",
        "NotebookRead",
        "NotebookEdit",
        "read_file",
        "read_many_files",
        "view_file",
        "view_file_outline",
        "view_code_item",
        "grep_search",
        "search_file_content",
        "find_by_name",
        "find_files",
        "glob",
        "list_dir",
        "list_directory",
    }
)

_GLOB_SEARCH_TOOLS: frozenset[str] = frozenset({"Glob", "glob", "find_by_name", "find_files"})
_RECURSIVE_SEARCH_TOOLS: frozenset[str] = frozenset(
    {
        "Grep",
        "grep_search",
        "search_file_content",
        "Glob",
        "glob",
        "find_by_name",
        "find_files",
    }
)
_SEARCH_LIST_DIR_KEYS: tuple[str, ...] = ("paths", "targets")
_GIT_VAULT_READ_SUBCOMMANDS: frozenset[str] = frozenset(
    {
        "show",
        "cat-file",
        "diff",
        "log",
        "grep",
        "archive",
        "checkout",
        "restore",
        "ls-tree",
    }
)
_GIT_GLOBAL_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-c",
        "--git-dir",
        "--namespace",
        "--config-env",
        "--super-prefix",
        "--exec-path",
        "--list-cmds",
    }
)
_URL_SCHEME_PREFIXES: tuple[str, ...] = (
    "http://",
    "https://",
    "ssh://",
    "git://",
    "file://",
    "ftp://",
    "mailto:",
)
_DIRECT_PATH_ARG_KEYS: tuple[str, ...] = (
    "file_path",
    "Path",
    "TargetFile",
    "path",
    "AbsolutePath",
    "SearchPath",
    "SearchDirectory",
    "DirectoryPath",
    "directory",
    "dir_path",
    "dir",
    "file",
    "target",
    "notebook_path",
)
_LIST_PATH_ARG_KEYS: tuple[str, ...] = ("paths", "files", "include", "targets", "Includes")
_SHELL_REDIR_PREFIX_RE = re.compile(r"^(?:\d*>>|\d*>\|?|\d*<|&>>?)")
_INLINE_QUOTED_LIT_RE = re.compile(r"(['\"])((?:\\.|(?!\1)[^\\\n])+)\1")
_INLINE_PATH_SPLIT_RE = re.compile(r"[\s()'\",;\[\]{}|<>]+")

_TURN_FLAG_RE = re.compile(
    r"\[(bypass-epistemic|allow-derived-figures|allow-unqueried|allow-vault-read)\]",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class HookDecision:
    """Structured explanation and wire-ready response for a hook invocation."""

    harness: str
    event: str
    action: str  # "allow" | "advise" | "deny" | "block"
    rule_ids: tuple[str, ...]
    reason: str
    response: dict[str, Any]
    config_sources: tuple[str, ...] = ()
    config_warnings: tuple[str, ...] = ()
    turn_flags: tuple[str, ...] = ()


def detect_harness(payload: Mapping[str, Any], override: str = "auto") -> str:
    """Classify a hook payload as 'claude-code', 'antigravity', or 'gemini-cli' in O(1)."""
    if override in ("antigravity", "claude-code", "gemini-cli"):
        return override
    raw_event = payload.get("hook_event_name") or payload.get("event")
    if isinstance(raw_event, str) and raw_event.strip() in GEMINI_CLI_EVENTS:
        return "gemini-cli"
    keys = payload.keys()
    if any(k in keys for k in ANTIGRAVITY_KEYS):
        return "antigravity"
    if any(k in keys for k in CLAUDE_CODE_KEYS):
        return "claude-code"
    if "transcript_path" in keys or "session_id" in keys or "last_assistant_message" in keys:
        return "claude-code"
    return "antigravity"


def extract_turn_flags(text: str) -> frozenset[str]:
    """Parse turn-level escape-hatch flags outside Markdown code spans."""
    if "[" not in text:
        return frozenset()
    cleaned = strip_code_spans(text)
    return frozenset(m.group(1).lower() for m in _TURN_FLAG_RE.finditer(cleaned))


def fail_open_response(harness: str, event: str = "PreToolUse") -> dict[str, Any]:
    """Return the safe fail-open wire response for the given harness and event."""
    if harness in ("claude-code", "gemini-cli") or event in (
        "PostToolUse",
        "AfterTool",
        "BeforeToolSelection",
    ):
        return {}
    return {"decision": "allow"}


def format_reason_banner(rule_ids: tuple[str, ...], details: list[str]) -> str:
    """Format a deterministic Epistemic Hooks [<rule_ids>] reason string."""
    tag = ", ".join(dict.fromkeys(r for r in rule_ids if r)) or "guard"
    body = " | ".join(d for d in details if d)
    return f"Epistemic Hooks [{tag}]: {body}"


def build_wire_response(
    harness: str,
    event: str,
    action: str,
    reason: str = "",
) -> dict[str, Any]:
    """Serialize an abstract guard action into the target harness wire contract."""
    if event in ("PostToolUse", "AfterTool", "BeforeToolSelection"):
        return {}

    if harness == "gemini-cli":
        if action in ("deny", "block"):
            return {"decision": "deny", "reason": reason}
        if action == "advise" and reason:
            return {"decision": "allow", "reason": reason}
        return {}

    if event in ("Stop", "SubagentStop"):
        if action in ("block", "deny"):
            if harness == "claude-code":
                return {"decision": "block", "reason": reason}
            return {"decision": "continue", "reason": reason}
        return {} if harness == "claude-code" else {"decision": "allow"}

    # PreToolUse / BeforeTool
    if action == "deny":
        if harness == "claude-code":
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            }
        return {"decision": "deny", "reason": reason}

    if action == "advise":
        if harness == "claude-code":
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "additionalContext": reason,
                }
            }
        return {"decision": "allow", "reason": reason}

    return {} if harness == "claude-code" else {"decision": "allow"}


def _extract_event_name(payload: Mapping[str, Any], event_override: str = "") -> str:
    if event_override:
        return event_override
    raw = payload.get("hookEventName") or payload.get("hook_event_name") or payload.get("event")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    if "toolCall" in payload or "tool_name" in payload:
        return "PreToolUse"
    if (
        "lastAssistantMessage" in payload
        or "last_assistant_message" in payload
        or "continuationActive" in payload
        or "stop_hook_active" in payload
    ):
        return "Stop"
    return "PreToolUse"


def _extract_tool_call(payload: Mapping[str, Any], harness: str) -> tuple[str, dict[str, Any]]:
    if harness in ("claude-code", "gemini-cli") or "tool_name" in payload:
        name = str(payload.get("tool_name") or "").strip()
        raw_input = payload.get("tool_input")
        if raw_input is None:
            raw_input = payload.get("args", payload.get("arguments"))
        if isinstance(raw_input, str):
            try:
                parsed = json.loads(raw_input)
                raw_input = parsed if isinstance(parsed, dict) else {}
            except ValueError:
                raw_input = {}
        return name, dict(raw_input) if isinstance(raw_input, Mapping) else {}

    tc = payload.get("toolCall")
    if not isinstance(tc, Mapping):
        return "", {}
    name = str(tc.get("name") or "").strip()
    raw_args = tc.get("args")
    if raw_args is None:
        raw_args = tc.get("arguments")
    if isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args)
            raw_args = parsed if isinstance(parsed, dict) else {}
        except ValueError:
            raw_args = {}
    return name, dict(raw_args) if isinstance(raw_args, Mapping) else {}


def _extract_workspace_context(payload: Mapping[str, Any]) -> tuple[str, tuple[str, ...]]:
    raw_ws = payload.get("workspacePaths")
    workspaces = (
        tuple(str(p) for p in raw_ws if isinstance(p, str) and p.strip())
        if isinstance(raw_ws, list)
        else ()
    )
    cwd = str(payload.get("cwd") or "").strip()
    if not cwd and workspaces:
        cwd = workspaces[0]
    return cwd, workspaces


def _resolve_transcript_path(payload: Mapping[str, Any], harness: str, event: str) -> str:
    if event == "SubagentStop":
        if harness == "claude-code":
            # Strictly read ONLY agent_transcript_path; never fall back to parent transcript_path.
            val = payload.get("agent_transcript_path")
            return str(val).strip() if isinstance(val, str) else ""
        val = payload.get("agentTranscriptPath") or payload.get("agent_transcript_path")
        if isinstance(val, str) and val.strip():
            return val.strip()
        fallback = payload.get("transcriptPath")
        return str(fallback).strip() if isinstance(fallback, str) else ""

    if harness in ("claude-code", "gemini-cli"):
        val = payload.get("transcript_path") or payload.get("transcriptPath")
    else:
        val = payload.get("transcriptPath") or payload.get("transcript_path")
    return str(val).strip() if isinstance(val, str) else ""


def _atomic_write_json(path: Path, data: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload_text = json.dumps(data, indent=2, sort_keys=False) + "\n"
    tmp_name = ""
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_name = fh.name
            fh.write(payload_text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except OSError:
        if tmp_name:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
        raise


def resolve_vault_key_path(key_path: Path | str | None = None) -> Path:
    """Resolve the out-of-band HMAC key path (defaults to ~/.config/epistemic-hooks/vault.key)."""
    if key_path is not None and str(key_path).strip():
        return Path(str(key_path).strip()).expanduser()
    env_val = os.environ.get(VAULT_KEY_ENV_VAR, "").strip()
    if env_val:
        return Path(env_val).expanduser()
    return Path.home() / ".config" / "epistemic-hooks" / "vault.key"


def _load_vault_key(key_path: Path | str | None = None) -> bytes | None:
    kp = resolve_vault_key_path(key_path)
    try:
        if not kp.is_file():
            return None
        raw = kp.read_bytes().strip()
        return raw if raw else None
    except OSError:
        return None


def _load_or_create_vault_key(key_path: Path | str | None = None) -> bytes:
    kp = resolve_vault_key_path(key_path)
    existing = _load_vault_key(kp)
    if existing is not None:
        return existing

    kp.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(kp.parent, 0o700)

    key_bytes = secrets.token_hex(32).encode("ascii")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(str(kp), flags, 0o600)
    except FileExistsError:
        recheck = _load_vault_key(kp)
        if recheck is not None:
            return recheck
        fd = os.open(str(kp), os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(key_bytes + b"\n")
            fh.flush()
            os.fsync(fh.fileno())
    finally:
        with contextlib.suppress(OSError):
            os.chmod(kp, 0o600)
    return key_bytes


def _infer_receipt_workspace_root(
    receipt_path: Path,
    workspace_root: Path | str | None = None,
) -> str:
    if workspace_root is not None and str(workspace_root).strip():
        raw_root = Path(str(workspace_root).strip()).expanduser()
        shared = resolve_shared_state_root(str(raw_root))
        return os.path.realpath(str(shared if shared is not None else raw_root))

    parent = receipt_path.parent
    if parent.name == "state" and parent.parent.name == ".agents":
        candidate_root = parent.parent.parent
    elif parent.name == ".agents":
        candidate_root = parent.parent
    else:
        candidate_root = parent
    shared = resolve_shared_state_root(str(candidate_root))
    return os.path.realpath(str(shared if shared is not None else candidate_root))


def _compute_vault_receipt_hmac(
    key: bytes,
    *,
    workspace_root: str,
    reason: str,
    expires_at: str,
    single_use: bool,
    nonce: str,
) -> str:
    signing_payload = {
        "expires_at": expires_at,
        "nonce": nonce,
        "reason": reason,
        "single_use": bool(single_use),
        "workspace_root": workspace_root,
    }
    canonical = json.dumps(
        signing_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def write_vault_unlock_receipt(
    receipt_path: Path,
    *,
    reason: str,
    single_use: bool = False,
    workspace_root: Path | str | None = None,
    expires_at: str | dt.datetime | None = None,
    ttl_seconds: int = DEFAULT_VAULT_UNLOCK_TTL_SECONDS,
    now: dt.datetime | None = None,
    key_path: Path | str | None = None,
) -> dict[str, Any]:
    """Atomically write an HMAC-SHA256 authenticated holdout-vault unlock receipt JSON file."""
    ts_dt = (now if now is not None else dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    if isinstance(expires_at, dt.datetime):
        exp_dt = expires_at.astimezone(dt.timezone.utc)
    elif isinstance(expires_at, str) and expires_at.strip():
        parsed_exp = parse_iso_timestamp(expires_at.strip(), default_tz=dt.timezone.utc)
        if parsed_exp is None:
            raise ValueError(f"Invalid expires_at ISO-8601 timestamp: {expires_at!r}")
        exp_dt = parsed_exp.astimezone(dt.timezone.utc)
    else:
        if ttl_seconds <= 0:
            raise ValueError(f"ttl_seconds must be positive, got {ttl_seconds!r}")
        exp_dt = ts_dt + dt.timedelta(seconds=int(ttl_seconds))

    expires_at_str = exp_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    cleaned_reason = reason.strip()
    ws_root = _infer_receipt_workspace_root(receipt_path, workspace_root=workspace_root)
    nonce = secrets.token_hex(16)
    key = _load_or_create_vault_key(key_path)
    mac = _compute_vault_receipt_hmac(
        key,
        workspace_root=ws_root,
        reason=cleaned_reason,
        expires_at=expires_at_str,
        single_use=bool(single_use),
        nonce=nonce,
    )
    receipt: dict[str, Any] = {
        "unlocked": True,
        "workspace_root": ws_root,
        "reason": cleaned_reason,
        "created_utc": ts_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": expires_at_str,
        "single_use": bool(single_use),
        "nonce": nonce,
        "consumed": False,
        "hmac_sha256": mac,
    }
    _atomic_write_json(receipt_path, receipt)
    return receipt


def _resolve_vault_receipt_path(conf: EpistemicConfig, cwd: str) -> Path | None:
    raw = conf.vault_unlock_receipt.strip()
    if not raw:
        return None
    p = Path(raw)
    if p.is_absolute():
        return p
    if not cwd:
        return None
    local_p = Path(cwd) / p
    if local_p.is_file():
        return local_p
    shared_root = resolve_shared_state_root(cwd)
    if shared_root is not None:
        return shared_root / p
    return local_p


def _check_and_consume_vault_receipt(
    conf: EpistemicConfig,
    cwd: str,
    *,
    now: dt.datetime | None = None,
) -> bool:
    if not cwd.strip():
        return False
    receipt_path = _resolve_vault_receipt_path(conf, cwd)
    if receipt_path is None or not receipt_path.is_file():
        return False
    try:
        loaded = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(loaded, dict) or not loaded:
        return False
    if loaded.get("consumed") is True:
        return False
    if loaded.get("unlocked") is not True:
        return False

    ws_root = loaded.get("workspace_root")
    reason = loaded.get("reason")
    expires_at = loaded.get("expires_at")
    single_use = loaded.get("single_use")
    nonce = loaded.get("nonce")
    actual_mac = loaded.get("hmac_sha256")
    if (
        not isinstance(ws_root, str)
        or not ws_root.strip()
        or not isinstance(reason, str)
        or not reason.strip()
        or not isinstance(expires_at, str)
        or not expires_at.strip()
        or not isinstance(single_use, bool)
        or not isinstance(nonce, str)
        or not nonce.strip()
        or not isinstance(actual_mac, str)
        or not actual_mac.strip()
    ):
        return False

    key = _load_vault_key()
    if key is None:
        return False

    expected_mac = _compute_vault_receipt_hmac(
        key,
        workspace_root=ws_root,
        reason=reason,
        expires_at=expires_at,
        single_use=single_use,
        nonce=nonce,
    )
    if not hmac.compare_digest(actual_mac.strip().lower(), expected_mac.lower()):
        return False

    # Verify receipt is bound strictly to the active workspace or its shared Git main repo root.
    allowed_roots: set[str] = {os.path.realpath(cwd)}
    shared_root = resolve_shared_state_root(cwd)
    if shared_root is not None:
        allowed_roots.add(os.path.realpath(str(shared_root)))
    if ws_root not in allowed_roots:
        return False

    now_utc = (now if now is not None else dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    exp_dt = parse_iso_timestamp(expires_at.strip(), default_tz=dt.timezone.utc)
    if exp_dt is None or now_utc > exp_dt.astimezone(dt.timezone.utc):
        return False

    raw_legacy_exp = loaded.get("expires_utc")
    if isinstance(raw_legacy_exp, str) and raw_legacy_exp.strip():
        legacy_exp_dt = parse_iso_timestamp(raw_legacy_exp.strip(), default_tz=dt.timezone.utc)
        if legacy_exp_dt is None or now_utc > legacy_exp_dt.astimezone(dt.timezone.utc):
            return False

    if single_use:
        updated = dict(loaded)
        updated["consumed"] = True
        updated["consumed_utc"] = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            _atomic_write_json(receipt_path, updated)
        except OSError:
            return False
    return True


def _split_shell_clauses(command: str) -> list[str]:
    """Split a compound shell command on top-level unquoted &&, ||, ;, or newlines."""
    clauses: list[str] = []
    cur: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    paren_depth = 0
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if escaped:
            cur.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            cur.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            cur.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            cur.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if ch == "(":
                paren_depth += 1
                cur.append(ch)
                i += 1
                continue
            if ch == ")" and paren_depth > 0:
                paren_depth -= 1
                cur.append(ch)
                i += 1
                continue
            if paren_depth == 0:
                if ch in (";", "\n"):
                    piece = "".join(cur).strip()
                    if piece:
                        clauses.append(piece)
                    cur = []
                    i += 1
                    continue
                if ch in ("&", "|") and i + 1 < n and command[i + 1] == ch:
                    piece = "".join(cur).strip()
                    if piece:
                        clauses.append(piece)
                    cur = []
                    i += 2
                    continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        clauses.append(tail)
    return clauses


def _split_shell_pipes(clause: str) -> list[str]:
    """Split a single shell clause on unquoted single pipe operators (not || or >|)."""
    parts: list[str] = []
    cur: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    paren_depth = 0
    i = 0
    n = len(clause)
    while i < n:
        ch = clause[i]
        if escaped:
            cur.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            cur.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            cur.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            cur.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if ch == "(":
                paren_depth += 1
            elif ch == ")" and paren_depth > 0:
                paren_depth -= 1
            elif (
                paren_depth == 0
                and ch == "|"
                and (i == 0 or clause[i - 1] != ">")
                and (i + 1 >= n or clause[i + 1] != "|")
            ):
                piece = "".join(cur).strip()
                if piece:
                    parts.append(piece)
                cur = []
                i += 1
                continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _is_python_wrapper_target(tokens: list[str]) -> list[str] | None:
    """If tokens invoke python ... heavy_reservation.py run ... -- <cmd> or -m execution_governor reserve run ... -- <cmd>, return <cmd>."""
    if len(tokens) < 4:
        return None
    base = Path(tokens[0]).name.lower()
    if base.endswith(".exe"):
        base = base[:-4]
    if not (base in ("python", "python2", "pypy", "pypy3") or base.startswith("python3")):
        return None
    idx = 1
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok in ("-W", "-X", "--check-hash-based-pycs"):
            idx += 2
            continue
        if tok.startswith(("-W", "-X", "--check-hash-based-pycs=")):
            idx += 1
            continue
        if tok == "-m" and idx + 1 < n:
            mod = tokens[idx + 1].lower().replace("-", "_")
            if (
                mod in ("execution_governor", "execution_governor.cli")
                and idx + 3 < n
                and tokens[idx + 2] == "reserve"
                and tokens[idx + 3] == "run"
                and "--" in tokens[idx + 4 :]
            ):
                sep = tokens.index("--", idx + 4)
                if sep + 1 < n:
                    return tokens[sep + 1 :]
            return None
        if tok.startswith("-"):
            idx += 1
            continue
        script_base = Path(tok).name.lower()
        if (
            script_base == "heavy_reservation.py"
            and idx + 1 < n
            and tokens[idx + 1] == "run"
            and "--" in tokens[idx + 2 :]
        ):
            sep = tokens.index("--", idx + 2)
            if sep + 1 < n:
                return tokens[sep + 1 :]
        return None
    return None


def _strip_shell_wrappers(tokens: list[str]) -> tuple[list[str], str]:
    """Strip leading env assignments and transparent wrapper commands; return (remaining_tokens, chdir_override)."""
    out = list(tokens)
    chdir_override = ""
    while out:
        tok = out[0]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tok):
            out = out[1:]
            continue
        base = Path(tok).name
        low_base = base.lower()
        if low_base.endswith(".exe"):
            low_base = low_base[:-4]

        if low_base == "command":
            # `command -v` / `command -V` is a read-only lookup, not execution.
            j = 1
            is_lookup = False
            while j < len(out) and out[j].startswith("-") and out[j] != "--":
                if "v" in out[j][1:] or "V" in out[j][1:]:
                    is_lookup = True
                    break
                j += 1
            if is_lookup:
                break
            out = out[1:]
            while out and out[0].startswith("-"):
                flag = out[0]
                out = out[1:]
                if flag == "--":
                    break
            continue

        if low_base in _SHELL_WRAPPER_CMDS:
            out = out[1:]
            if low_base == "env":
                while out and out[0].startswith("-"):
                    flag = out[0]
                    if flag == "--":
                        out = out[1:]
                        break
                    if flag in ("-C", "--chdir") and len(out) >= 2:
                        chdir_override = out[1]
                        out = out[2:]
                    elif flag.startswith("--chdir="):
                        chdir_override = flag.split("=", 1)[1]
                        out = out[1:]
                    elif flag == "-u" and len(out) >= 2:
                        out = out[2:]
                    else:
                        out = out[1:]
            elif low_base == "sudo":
                while out and out[0].startswith("-"):
                    flag = out[0]
                    if flag == "--":
                        out = out[1:]
                        break
                    out = out[2:] if flag in ("-u", "-g", "-C") and len(out) >= 2 else out[1:]
            elif low_base == "nice":
                while out and out[0].startswith("-"):
                    flag = out[0]
                    if flag == "--":
                        out = out[1:]
                        break
                    out = out[2:] if flag in ("-n", "--adjustment") and len(out) >= 2 else out[1:]
            elif low_base == "time":
                while out and out[0].startswith("-"):
                    flag = out[0]
                    if flag == "--":
                        out = out[1:]
                        break
                    out = out[2:] if flag in ("-f", "-o", "--format", "--output") and len(out) >= 2 else out[1:]
            continue

        if low_base == "timeout" and len(out) >= 3:
            out = out[1:]
            while out and out[0].startswith("-"):
                flag = out[0]
                if flag == "--":
                    out = out[1:]
                    break
                if flag in ("-k", "-s", "--kill-after", "--signal") and len(out) >= 2:
                    out = out[2:]
                else:
                    out = out[1:]
            if out:
                out = out[1:]  # duration argument
            continue

        if low_base in ("uv", "poetry", "pipenv") and len(out) >= 3 and out[1] == "run":
            out = out[2:]
            while out and out[0].startswith("-"):
                flag = out[0]
                if flag == "--":
                    out = out[1:]
                    break
                if flag in (
                    "--directory",
                    "-C",
                    "--with",
                    "--with-editable",
                    "--python",
                    "-p",
                    "--project",
                    "--env-file",
                    "--group",
                    "--extra",
                    "--from",
                    "--resolution",
                    "--prerelease",
                    "--index-url",
                    "--extra-index-url",
                ) and len(out) >= 2:
                    if flag in ("--directory", "-C"):
                        chdir_override = out[1]
                    out = out[2:]
                elif flag.startswith("--directory="):
                    chdir_override = flag.split("=", 1)[1]
                    out = out[1:]
                else:
                    out = out[1:]
            continue

        if low_base in ("conda", "mamba", "micromamba") and len(out) >= 3 and out[1] == "run":
            out = out[2:]
            while out and out[0].startswith("-"):
                flag = out[0]
                if flag == "--":
                    out = out[1:]
                    break
                if flag in ("-n", "--name", "-p", "--prefix", "--cwd") and len(out) >= 2:
                    if flag == "--cwd":
                        chdir_override = out[1]
                    out = out[2:]
                elif flag.startswith("--cwd="):
                    chdir_override = flag.split("=", 1)[1]
                    out = out[1:]
                else:
                    out = out[1:]
            continue

        if (
            low_base == "execution-governor"
            and len(out) >= 4
            and out[1] == "reserve"
            and out[2] == "run"
            and "--" in out[3:]
        ):
            sep = out.index("--", 3)
            if sep + 1 < len(out):
                out = out[sep + 1 :]
                continue

        if low_base == "heavy_reservation.py" and len(out) >= 3 and out[1] == "run" and "--" in out[2:]:
            sep = out.index("--", 2)
            if sep + 1 < len(out):
                out = out[sep + 1 :]
                continue

        py_unwrapped = _is_python_wrapper_target(out)
        if py_unwrapped is not None:
            out = py_unwrapped
            continue

        break
    return out, chdir_override


def _expand_simple_braces(token: str) -> list[str]:
    """Expand single-level shell brace expressions such as data/{train,holdout}.csv."""
    match = _SHELL_BRACE_EXP_RE.search(token)
    if match is None:
        return [token]
    prefix = token[: match.start()] + match.group(1)
    suffix = match.group(3) + token[match.end() :]
    options = match.group(2).split(",")
    if len(options) > 32:
        return [token]
    return [f"{prefix}{opt}{suffix}" for opt in options]


def _has_glob_meta(token: str) -> bool:
    return any(ch in _SHELL_GLOB_META_CHARS for ch in token)


def _is_bare_wildcard_only(token: str) -> bool:
    cleaned = token.replace("/", "").replace("\\", "").replace(".", "")
    return bool(cleaned) and all(ch in _SHELL_GLOB_META_CHARS for ch in cleaned)


def _expand_glob_pattern(pattern: str, base_cwd: str) -> list[str]:
    """Expand a shell/tool glob pattern against disk with recursive=True (bounded)."""
    if not pattern or any(ch.isspace() for ch in pattern):
        return []
    expanded_user = os.path.expanduser(pattern)
    if os.path.isabs(expanded_user):
        pat_abs = expanded_user
    elif base_cwd:
        pat_abs = os.path.join(base_cwd, expanded_user)
    else:
        pat_abs = expanded_user

    matches: list[str] = []
    try:
        for idx, hit in enumerate(glob.iglob(pat_abs, recursive=True)):
            if idx >= _MAX_GLOB_EXPANSIONS:
                break
            matches.append(hit)
    except OSError:
        return []
    return matches


_WIN_DRIVE_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")


def _is_abs_path_str(val: str) -> bool:
    return (
        val.startswith(("/", "\\\\"))
        or bool(_WIN_DRIVE_ABS_RE.match(val))
        or os.path.isabs(val)
    )


def _join_cross_platform_path(*parts: str) -> str:
    norm_parts = [p.replace("\\", "/") for p in parts if p]
    if not norm_parts:
        return ""
    acc = norm_parts[0]
    for seg in norm_parts[1:]:
        acc = seg if _is_abs_path_str(seg) else posixpath.join(acc, seg)
    return acc


def _looks_like_windows_backslash_path(token: str) -> bool:
    if "\\" not in token:
        return False
    if len(token) >= 3 and token[0].isalpha() and token[1] == ":" and token[2] == "\\":
        return True
    if token.startswith("\\\\") and len(token) >= 3 and token[2] not in " \t\r\n'\"();&|<>":
        return True
    return token.startswith((".\\", "..\\")) and len(token) >= 3


def _split_shell_tokens(seg: str) -> list[str]:
    """Tokenize a shell segment with POSIX quoting while preserving unquoted Windows paths."""
    if "\\" not in seg:
        prepared = seg
    else:
        out: list[str] = []
        n, i, in_single, in_double = len(seg), 0, False, False
        while i < n:
            ch = seg[i]
            if in_single:
                out.append(ch)
                in_single = ch != "'"
                i += 1
            elif in_double:
                out.append(ch)
                if ch == "\\" and i + 1 < n:
                    out.append(seg[i + 1])
                    i += 2
                else:
                    in_double = ch != '"'
                    i += 1
            elif ch in ("'", '"') or ch.isspace():
                in_single = ch == "'"
                in_double = ch == '"'
                out.append(ch)
                i += 1
            else:
                j = i
                while j < n and not seg[j].isspace() and seg[j] not in ("'", '"'):
                    j += 1
                tok = seg[i:j]
                prefix, body = "", tok
                if "=" in tok and not _looks_like_windows_backslash_path(tok):
                    eq_i = tok.find("=")
                    if _looks_like_windows_backslash_path(tok[eq_i + 1 :]):
                        prefix, body = tok[: eq_i + 1], tok[eq_i + 1 :]
                out.append(
                    prefix + body.replace("\\", "\\\\")
                    if _looks_like_windows_backslash_path(body)
                    else tok
                )
                i = j
        prepared = "".join(out)
    try:
        return shlex.split(prepared)
    except ValueError:
        return seg.split()


def _resolve_dir_step(cur_cwd: str, dest: str) -> str:
    if not dest:
        return cur_cwd
    expanded = os.path.expanduser(dest)
    if _is_abs_path_str(expanded):
        return os.path.normpath(expanded)
    if cur_cwd:
        return os.path.normpath(os.path.join(cur_cwd, expanded))
    return os.path.normpath(expanded)


def _is_docstring_stmt(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _eval_py_path_expr_with_abs(
    node: ast.AST,
    env: Mapping[str, tuple[str, bool]],
) -> tuple[str | None, bool]:
    """Evaluate a static Python path expression, returning (path_or_none, is_abs_runtime)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value, _is_abs_path_str(node.value)
    if isinstance(node, ast.Name):
        bound = env.get(node.id)
        if bound is None:
            return None, False
        return bound[0], bound[1] or _is_abs_path_str(bound[0])
    if isinstance(node, ast.BinOp):
        left, left_abs = _eval_py_path_expr_with_abs(node.left, env)
        right, right_abs = _eval_py_path_expr_with_abs(node.right, env)
        if left is not None and right is not None:
            if isinstance(node.op, ast.Add):
                combined = left + right
                return combined, left_abs or _is_abs_path_str(combined)
            if isinstance(node.op, ast.Div):
                joined = _join_cross_platform_path(left, right)
                return joined, left_abs or right_abs or _is_abs_path_str(joined)
        return None, left_abs or right_abs
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        any_abs = False
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            elif isinstance(value, ast.FormattedValue):
                ev, ev_abs = _eval_py_path_expr_with_abs(value.value, env)
                if ev is None:
                    return None, any_abs or ev_abs
                any_abs = any_abs or ev_abs
                parts.append(ev)
            else:
                return None, any_abs
        joined = "".join(parts)
        return joined, any_abs or _is_abs_path_str(joined)
    if isinstance(node, ast.Call):
        fn = node.func
        fn_name = ""
        if isinstance(fn, ast.Name):
            fn_name = fn.id
        elif isinstance(fn, ast.Attribute):
            fn_name = fn.attr

        if fn_name == "chr" and len(node.args) == 1:
            arg0 = node.args[0]
            if isinstance(arg0, ast.Constant) and isinstance(arg0.value, int):
                try:
                    return chr(arg0.value), False
                except ValueError:
                    return None, False
            return None, False

        if fn_name in ("Path", "PurePath", "PosixPath", "PurePosixPath", "WindowsPath"):
            if not node.args and not node.keywords:
                return ".", False
            evaluated = [_eval_py_path_expr_with_abs(a, env) for a in node.args]
            any_abs = any(is_abs for _, is_abs in evaluated)
            if evaluated and all(val is not None for val, _ in evaluated):
                joined = _join_cross_platform_path(*[val for val, _ in evaluated if val is not None])
                return joined, any_abs or _is_abs_path_str(joined)
            return None, any_abs

        if fn_name == "cwd" and isinstance(fn, ast.Attribute) and not node.args and not node.keywords:
            return ".", True

        if fn_name in ("getcwd", "getcwdb") and not node.args and not node.keywords:
            return ".", True

        if fn_name in ("resolve", "absolute") and isinstance(fn, ast.Attribute):
            base, _ = _eval_py_path_expr_with_abs(fn.value, env)
            return base, True

        if fn_name in ("abspath", "realpath") and len(node.args) == 1 and not node.keywords:
            base, _ = _eval_py_path_expr_with_abs(node.args[0], env)
            return base, True

        if fn_name in ("normpath", "fspath", "str") and len(node.args) == 1 and not node.keywords:
            return _eval_py_path_expr_with_abs(node.args[0], env)

        if fn_name == "as_posix" and isinstance(fn, ast.Attribute) and not node.args and not node.keywords:
            return _eval_py_path_expr_with_abs(fn.value, env)

        if fn_name == "join" and isinstance(fn, ast.Attribute):
            # os.path.join(...) / posixpath.join(...) vs "".join([...])
            if isinstance(fn.value, ast.Constant) and isinstance(fn.value.value, str):
                sep = fn.value.value
                if len(node.args) == 1 and isinstance(node.args[0], (ast.List, ast.Tuple)):
                    elts = [_eval_py_path_expr_with_abs(e, env) for e in node.args[0].elts]
                    any_abs = any(is_abs for _, is_abs in elts)
                    if elts and all(val is not None for val, _ in elts):
                        joined = sep.join(val for val, _ in elts if val is not None)
                        return joined, any_abs or _is_abs_path_str(joined)
                return None, False
            evaluated = [_eval_py_path_expr_with_abs(a, env) for a in node.args]
            any_abs = any(is_abs for _, is_abs in evaluated)
            if evaluated and all(val is not None for val, _ in evaluated):
                joined = _join_cross_platform_path(*[val for val, _ in evaluated if val is not None])
                return joined, any_abs or _is_abs_path_str(joined)
            return None, any_abs

        if fn_name == "joinpath" and isinstance(fn, ast.Attribute):
            base, base_abs = _eval_py_path_expr_with_abs(fn.value, env)
            evaluated = [_eval_py_path_expr_with_abs(a, env) for a in node.args]
            any_abs = base_abs or any(is_abs for _, is_abs in evaluated)
            if base is not None and evaluated and all(val is not None for val, _ in evaluated):
                joined = _join_cross_platform_path(
                    base, *[val for val, _ in evaluated if val is not None]
                )
                return joined, any_abs or _is_abs_path_str(joined)
            return None, any_abs

        if fn_name in ("glob", "rglob") and isinstance(fn, ast.Attribute) and node.args:
            pat, _ = _eval_py_path_expr_with_abs(node.args[0], env)
            if pat is None:
                return None, False
            base, base_abs = _eval_py_path_expr_with_abs(fn.value, env)
            if base is not None:
                if fn_name == "rglob":
                    joined = _join_cross_platform_path(base, "**", pat)
                    return joined, base_abs or _is_abs_path_str(joined)
                joined = _join_cross_platform_path(base, pat)
                return joined, base_abs or _is_abs_path_str(joined)
            return pat, _is_abs_path_str(pat)
    return None, False


def _eval_py_path_expr(node: ast.AST, env: Mapping[str, str]) -> str | None:
    wrapped = {k: (v, _is_abs_path_str(v)) for k, v in env.items()}
    val, _ = _eval_py_path_expr_with_abs(node, wrapped)
    return val


@dataclass(frozen=True)
class _PythonPathExclusion:
    """Path-exclusion predicate extracted from a Python comprehension or loop guard."""

    kind: str  # "substr", "startswith", "fnmatch", "part", "eq"
    pattern: str
    case_insensitive: bool = False
    os_walk_dot_prefix: bool = False
    is_abs_runtime: bool = False
    is_os_walk: bool = False


_PY_SAFE_PREDICATE_CALLS: frozenset[str] = frozenset(
    {
        "str",
        "fspath",
        "as_posix",
        "resolve",
        "absolute",
        "lower",
        "upper",
        "casefold",
        "strip",
        "lstrip",
        "rstrip",
        "replace",
        "startswith",
        "endswith",
        "fnmatch",
        "fnmatchcase",
        "is_file",
        "is_dir",
        "is_symlink",
        "exists",
        "len",
        "isinstance",
        "normpath",
        "abspath",
        "realpath",
        "relpath",
    }
)

_PY_DIR_TRAVERSAL_CALLS: frozenset[str] = frozenset(
    {
        "rglob",
        "glob",
        "iglob",
        "iterdir",
        "listdir",
        "scandir",
        "walk",
    }
)

_PY_PATH_CONSTRUCTORS: frozenset[str] = frozenset(
    {
        "Path",
        "PurePath",
        "PosixPath",
        "WindowsPath",
        "PurePosixPath",
        "PureWindowsPath",
    }
)

_PY_PATH_DERIVATION_METHODS: frozenset[str] = frozenset(
    {
        "joinpath",
        "with_name",
        "with_stem",
        "with_suffix",
        "with_segments",
        "format",
        "format_map",
        "__truediv__",
        "__rtruediv__",
        "truediv",
        "__add__",
        "__radd__",
        "__mod__",
    }
)


def _py_call_name(call: ast.Call) -> str:
    fn = call.func
    if isinstance(fn, ast.Name):
        return fn.id
    if isinstance(fn, ast.Attribute):
        return fn.attr
    return ""


def _py_expr_is_pure_predicate(node: ast.AST) -> bool:
    """Return True if node uses only pure, side-effect-free path/string predicates."""
    for sub in ast.walk(node):
        if isinstance(sub, (ast.NamedExpr, ast.Lambda, ast.Yield, ast.YieldFrom, ast.Await)):
            return False
        if isinstance(sub, ast.Call):
            fn = sub.func
            if not isinstance(fn, (ast.Name, ast.Attribute)):
                return False
            fn_name = fn.id if isinstance(fn, ast.Name) else fn.attr
            if fn_name not in _PY_SAFE_PREDICATE_CALLS:
                return False
    return True


def _py_expr_has_value_name(node: ast.AST) -> bool:
    """Return True if node references at least one Name outside a Call.func position."""
    if isinstance(node, ast.Name):
        return True
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and _py_expr_has_value_name(node.func.value):
            return True
        if any(_py_expr_has_value_name(a) for a in node.args):
            return True
        return any(_py_expr_has_value_name(kw.value) for kw in node.keywords)
    return any(_py_expr_has_value_name(child) for child in ast.iter_child_nodes(node))


def _py_subject_var_projection(
    expr: ast.AST,
    target_var: str | None,
    *,
    tuple_index_zero: bool = False,
) -> tuple[bool, bool, bool, bool]:
    """Check whether expr projects target_var to a path string or path parts.

    Returns (matches, is_parts, case_insensitive, produces_abs_path).
    When target_var is None, verifies only that expr is a pure non-constant expression.
    """
    if target_var is None:
        ok = _py_expr_is_pure_predicate(expr) and _py_expr_has_value_name(expr)
        return ok, False, False, False

    if not tuple_index_zero and isinstance(expr, ast.Name) and expr.id == target_var:
        return True, False, False, False

    if (
        tuple_index_zero
        and isinstance(expr, ast.Subscript)
        and isinstance(expr.value, ast.Name)
        and expr.value.id == target_var
        and isinstance(expr.slice, ast.Constant)
        and type(expr.slice.value) is int
        and expr.slice.value == 0
    ):
        return True, False, False, False

    if (
        not tuple_index_zero
        and isinstance(expr, ast.Attribute)
        and expr.attr == "parts"
    ):
        m, is_parts, _, proj_abs = _py_subject_var_projection(
            expr.value, target_var, tuple_index_zero=False
        )
        if m and not is_parts:
            return True, True, False, proj_abs
        return False, False, False, False

    if isinstance(expr, ast.Call):
        fn = expr.func
        fn_name = _py_call_name(expr)
        if (
            fn_name in ("str", "fspath", "normpath")
            and len(expr.args) == 1
            and not expr.keywords
        ):
            m, is_parts, ci, proj_abs = _py_subject_var_projection(
                expr.args[0], target_var, tuple_index_zero=tuple_index_zero
            )
            if m and not is_parts:
                return True, False, ci, proj_abs
            return False, False, False, False

        if (
            fn_name in ("abspath", "realpath")
            and len(expr.args) == 1
            and not expr.keywords
        ):
            m, is_parts, ci, _ = _py_subject_var_projection(
                expr.args[0], target_var, tuple_index_zero=tuple_index_zero
            )
            if m and not is_parts:
                return True, False, ci, True
            return False, False, False, False

        if isinstance(fn, ast.Attribute):
            if fn_name == "as_posix" and not expr.args and not expr.keywords:
                m, is_parts, ci, proj_abs = _py_subject_var_projection(
                    fn.value, target_var, tuple_index_zero=tuple_index_zero
                )
                if m and not is_parts:
                    return True, False, ci, proj_abs
                return False, False, False, False
            if fn_name in ("resolve", "absolute") and not expr.args and not expr.keywords:
                m, is_parts, ci, _ = _py_subject_var_projection(
                    fn.value, target_var, tuple_index_zero=tuple_index_zero
                )
                if m and not is_parts:
                    return True, False, ci, True
                return False, False, False, False
            if fn_name in ("lower", "casefold") and not expr.args and not expr.keywords:
                m, is_parts, _, proj_abs = _py_subject_var_projection(
                    fn.value, target_var, tuple_index_zero=tuple_index_zero
                )
                if m and not is_parts:
                    return True, False, True, proj_abs
                return False, False, False, False
            if (
                fn_name == "replace"
                and len(expr.args) == 2
                and not expr.keywords
                and isinstance(expr.args[0], ast.Constant)
                and expr.args[0].value == "\\"
                and isinstance(expr.args[1], ast.Constant)
                and expr.args[1].value == "/"
            ):
                m, is_parts, ci, proj_abs = _py_subject_var_projection(
                    fn.value, target_var, tuple_index_zero=tuple_index_zero
                )
                if m and not is_parts:
                    return True, False, ci, proj_abs
                return False, False, False, False

    return False, False, False, False


def _extract_py_positive_predicate(
    node: ast.AST,
    *,
    target_var: str | None,
    tuple_index_zero: bool = False,
    os_walk_dot_prefix: bool = False,
    base_is_abs_runtime: bool = False,
    is_os_walk: bool = False,
) -> tuple[list[int], list[_PythonPathExclusion]]:
    """Extract (exempt_const_ids, exclusions) from a positive match predicate."""
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
        op = node.ops[0]
        left = node.left
        right = node.comparators[0]
        if (
            isinstance(op, ast.In)
            and isinstance(left, ast.Constant)
            and isinstance(left.value, str)
            and left.value
        ):
            gen_ok, _, _, _ = _py_subject_var_projection(right, None)
            if not gen_ok:
                return [], []
            exempt = [id(left)]
            if target_var is None:
                return exempt, []
            m, is_parts, ci, proj_abs = _py_subject_var_projection(
                right, target_var, tuple_index_zero=tuple_index_zero
            )
            if not m:
                return exempt, []
            eff_abs = base_is_abs_runtime or proj_abs
            kind = "part" if is_parts else "substr"
            return exempt, [
                _PythonPathExclusion(
                    kind,
                    left.value,
                    ci,
                    os_walk_dot_prefix and not eff_abs,
                    is_abs_runtime=eff_abs,
                    is_os_walk=is_os_walk,
                )
            ]

        if isinstance(op, ast.Eq):
            const_node: ast.Constant | None = None
            subj_node: ast.AST | None = None
            if (
                isinstance(left, ast.Constant)
                and isinstance(left.value, str)
                and not isinstance(right, ast.Constant)
            ):
                const_node, subj_node = left, right
            elif (
                isinstance(right, ast.Constant)
                and isinstance(right.value, str)
                and not isinstance(left, ast.Constant)
            ):
                const_node, subj_node = right, left
            if const_node is not None and isinstance(const_node.value, str) and const_node.value and subj_node is not None:
                gen_ok, _, _, _ = _py_subject_var_projection(subj_node, None)
                if not gen_ok:
                    return [], []
                exempt = [id(const_node)]
                if target_var is None:
                    return exempt, []
                m, is_parts, ci, proj_abs = _py_subject_var_projection(
                    subj_node, target_var, tuple_index_zero=tuple_index_zero
                )
                if not m or is_parts:
                    return exempt, []
                eff_abs = base_is_abs_runtime or proj_abs
                return exempt, [
                    _PythonPathExclusion(
                        "eq",
                        const_node.value,
                        ci,
                        os_walk_dot_prefix and not eff_abs,
                        is_abs_runtime=eff_abs,
                        is_os_walk=is_os_walk,
                    )
                ]

    if isinstance(node, ast.Call) and not node.keywords:
        fn = node.func
        fn_name = _py_call_name(node)
        if fn_name == "startswith" and isinstance(fn, ast.Attribute) and len(node.args) == 1:
            gen_ok, _, _, _ = _py_subject_var_projection(fn.value, None)
            if not gen_ok:
                return [], []
            arg0 = node.args[0]
            str_nodes: list[ast.Constant] = []
            if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str) and arg0.value:
                str_nodes.append(arg0)
            elif (
                isinstance(arg0, ast.Tuple)
                and arg0.elts
                and all(
                    isinstance(e, ast.Constant) and isinstance(e.value, str) and e.value
                    for e in arg0.elts
                )
            ):
                str_nodes.extend(e for e in arg0.elts if isinstance(e, ast.Constant))
            if str_nodes:
                exempt = [id(c) for c in str_nodes]
                if target_var is None:
                    return exempt, []
                m, is_parts, ci, proj_abs = _py_subject_var_projection(
                    fn.value, target_var, tuple_index_zero=tuple_index_zero
                )
                if not m or is_parts:
                    return exempt, []
                eff_abs = base_is_abs_runtime or proj_abs
                return exempt, [
                    _PythonPathExclusion(
                        "startswith",
                        str(c.value),
                        ci,
                        os_walk_dot_prefix and not eff_abs,
                        is_abs_runtime=eff_abs,
                        is_os_walk=is_os_walk,
                    )
                    for c in str_nodes
                ]

        if fn_name in ("fnmatch", "fnmatchcase") and len(node.args) == 2:
            subj = node.args[0]
            pat_node = node.args[1]
            if isinstance(pat_node, ast.Constant) and isinstance(pat_node.value, str) and pat_node.value:
                gen_ok, _, _, _ = _py_subject_var_projection(subj, None)
                if not gen_ok:
                    return [], []
                exempt = [id(pat_node)]
                if target_var is None:
                    return exempt, []
                m, is_parts, ci, proj_abs = _py_subject_var_projection(
                    subj, target_var, tuple_index_zero=tuple_index_zero
                )
                if not m or is_parts:
                    return exempt, []
                eff_abs = base_is_abs_runtime or proj_abs
                return exempt, [
                    _PythonPathExclusion(
                        "fnmatch",
                        pat_node.value,
                        ci,
                        os_walk_dot_prefix and not eff_abs,
                        is_abs_runtime=eff_abs,
                        is_os_walk=is_os_walk,
                    )
                ]

    return [], []


def _extract_py_negative_predicate(
    node: ast.AST,
    *,
    target_var: str | None,
    tuple_index_zero: bool = False,
    os_walk_dot_prefix: bool = False,
    base_is_abs_runtime: bool = False,
    is_os_walk: bool = False,
) -> tuple[list[int], list[_PythonPathExclusion]]:
    """Extract (exempt_const_ids, exclusions) from a negative exclusion predicate."""
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
        op = node.ops[0]
        left = node.left
        right = node.comparators[0]
        if (
            isinstance(op, ast.NotIn)
            and isinstance(left, ast.Constant)
            and isinstance(left.value, str)
            and left.value
        ):
            gen_ok, _, _, _ = _py_subject_var_projection(right, None)
            if not gen_ok:
                return [], []
            exempt = [id(left)]
            if target_var is None:
                return exempt, []
            m, is_parts, ci, proj_abs = _py_subject_var_projection(
                right, target_var, tuple_index_zero=tuple_index_zero
            )
            if not m:
                return exempt, []
            eff_abs = base_is_abs_runtime or proj_abs
            kind = "part" if is_parts else "substr"
            return exempt, [
                _PythonPathExclusion(
                    kind,
                    left.value,
                    ci,
                    os_walk_dot_prefix and not eff_abs,
                    is_abs_runtime=eff_abs,
                    is_os_walk=is_os_walk,
                )
            ]

        if isinstance(op, ast.NotEq):
            const_node: ast.Constant | None = None
            subj_node: ast.AST | None = None
            if (
                isinstance(left, ast.Constant)
                and isinstance(left.value, str)
                and not isinstance(right, ast.Constant)
            ):
                const_node, subj_node = left, right
            elif (
                isinstance(right, ast.Constant)
                and isinstance(right.value, str)
                and not isinstance(left, ast.Constant)
            ):
                const_node, subj_node = right, left
            if const_node is not None and isinstance(const_node.value, str) and const_node.value and subj_node is not None:
                gen_ok, _, _, _ = _py_subject_var_projection(subj_node, None)
                if not gen_ok:
                    return [], []
                exempt = [id(const_node)]
                if target_var is None:
                    return exempt, []
                m, is_parts, ci, proj_abs = _py_subject_var_projection(
                    subj_node, target_var, tuple_index_zero=tuple_index_zero
                )
                if not m or is_parts:
                    return exempt, []
                eff_abs = base_is_abs_runtime or proj_abs
                return exempt, [
                    _PythonPathExclusion(
                        "eq",
                        const_node.value,
                        ci,
                        os_walk_dot_prefix and not eff_abs,
                        is_abs_runtime=eff_abs,
                        is_os_walk=is_os_walk,
                    )
                ]

    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return _extract_py_positive_predicate(
            node.operand,
            target_var=target_var,
            tuple_index_zero=tuple_index_zero,
            os_walk_dot_prefix=os_walk_dot_prefix,
            base_is_abs_runtime=base_is_abs_runtime,
            is_os_walk=is_os_walk,
        )

    return [], []


def _extract_py_negative_guard(
    test: ast.AST,
    *,
    target_var: str | None,
    tuple_index_zero: bool = False,
    os_walk_dot_prefix: bool = False,
    base_is_abs_runtime: bool = False,
    is_os_walk: bool = False,
) -> tuple[list[int], list[_PythonPathExclusion]]:
    """Extract negative exclusions from a conjunction (and) guard without weakening via or."""
    if isinstance(test, ast.BoolOp):
        if isinstance(test.op, ast.And):
            exempt_ids: list[int] = []
            exclusions: list[_PythonPathExclusion] = []
            for val in test.values:
                if not _py_expr_is_pure_predicate(val):
                    break
                sub_ex, sub_preds = _extract_py_negative_guard(
                    val,
                    target_var=target_var,
                    tuple_index_zero=tuple_index_zero,
                    os_walk_dot_prefix=os_walk_dot_prefix,
                    base_is_abs_runtime=base_is_abs_runtime,
                    is_os_walk=is_os_walk,
                )
                exempt_ids.extend(sub_ex)
                exclusions.extend(sub_preds)
            return exempt_ids, exclusions
        return [], []
    return _extract_py_negative_predicate(
        test,
        target_var=target_var,
        tuple_index_zero=tuple_index_zero,
        os_walk_dot_prefix=os_walk_dot_prefix,
        base_is_abs_runtime=base_is_abs_runtime,
        is_os_walk=is_os_walk,
    )


def _extract_py_continue_guard(
    test: ast.AST,
    *,
    target_var: str | None,
    tuple_index_zero: bool = False,
    os_walk_dot_prefix: bool = False,
    base_is_abs_runtime: bool = False,
    is_os_walk: bool = False,
) -> tuple[list[int], list[_PythonPathExclusion]]:
    """Extract vault-skipping matches from an `if <match>: continue` disjunction (or) guard."""
    if isinstance(test, ast.BoolOp):
        if isinstance(test.op, ast.Or):
            exempt_ids: list[int] = []
            exclusions: list[_PythonPathExclusion] = []
            for val in test.values:
                if not _py_expr_is_pure_predicate(val):
                    break
                sub_ex, sub_preds = _extract_py_continue_guard(
                    val,
                    target_var=target_var,
                    tuple_index_zero=tuple_index_zero,
                    os_walk_dot_prefix=os_walk_dot_prefix,
                    base_is_abs_runtime=base_is_abs_runtime,
                    is_os_walk=is_os_walk,
                )
                exempt_ids.extend(sub_ex)
                exclusions.extend(sub_preds)
            return exempt_ids, exclusions
        return [], []
    return _extract_py_positive_predicate(
        test,
        target_var=target_var,
        tuple_index_zero=tuple_index_zero,
        os_walk_dot_prefix=os_walk_dot_prefix,
        base_is_abs_runtime=base_is_abs_runtime,
        is_os_walk=is_os_walk,
    )


@dataclass(frozen=True)
class _PyRecursiveSearchInfo:
    """Detected Python recursive or unresolved directory traversal call."""

    base_dir: str
    call_node: ast.Call
    is_os_walk: bool
    is_abs_runtime: bool
    is_unresolved_base: bool
    dot_prefix: bool = False


def _glob_static_dir_prefix(pat: str) -> str:
    norm = pat.replace("\\", "/").strip()
    is_abs = norm.startswith("/")
    parts = [seg for seg in norm.split("/") if seg]
    static: list[str] = []
    for seg in parts:
        if _has_glob_meta(seg):
            break
        static.append(seg)
    if not static:
        return "/" if is_abs else "."
    joined = "/".join(static)
    if len(joined) == 2 and joined[0].isalpha() and joined[1] == ":":
        return joined + "/"
    return ("/" + joined) if is_abs else joined


def _detect_py_recursive_search_call(
    node: ast.AST,
    env: Mapping[str, tuple[str, bool]],
    *,
    allow_sorted_wrapper: bool = False,
) -> _PyRecursiveSearchInfo | None:
    """Detect recursive traversal calls and fail closed on unresolved directory roots."""
    target_node = node
    if (
        allow_sorted_wrapper
        and isinstance(target_node, ast.Call)
        and _py_call_name(target_node) in ("sorted", "reversed", "list", "tuple")
        and len(target_node.args) == 1
    ):
        target_node = target_node.args[0]

    if not isinstance(target_node, ast.Call):
        return None
    fn = target_node.func
    fn_name = _py_call_name(target_node)

    if fn_name == "rglob" and isinstance(fn, ast.Attribute):
        base, base_abs = _eval_py_path_expr_with_abs(fn.value, env)
        if base is None:
            return _PyRecursiveSearchInfo(".", target_node, False, True, True)
        return _PyRecursiveSearchInfo(base, target_node, False, base_abs, False)

    if fn_name in ("glob", "iglob"):
        is_module_glob = isinstance(fn, ast.Name) or (
            isinstance(fn, ast.Attribute)
            and isinstance(fn.value, ast.Name)
            and fn.value.id == "glob"
        )
        if is_module_glob:
            has_recursive_kw = any(
                kw.arg == "recursive"
                and not (isinstance(kw.value, ast.Constant) and kw.value.value is False)
                for kw in target_node.keywords
            )
            root_dir_kw = next(
                (kw.value for kw in target_node.keywords if kw.arg == "root_dir"), None
            )
            pat, pat_abs = (
                _eval_py_path_expr_with_abs(target_node.args[0], env)
                if target_node.args
                else (None, False)
            )
            if has_recursive_kw:
                if root_dir_kw is not None:
                    rd, rd_abs = _eval_py_path_expr_with_abs(root_dir_kw, env)
                    if rd is None:
                        return _PyRecursiveSearchInfo(".", target_node, False, True, True)
                    dot_p = not rd_abs and rd.replace("\\", "/").startswith("./")
                    return _PyRecursiveSearchInfo(rd, target_node, False, rd_abs, False, dot_prefix=dot_p)
                if pat is None:
                    return _PyRecursiveSearchInfo(".", target_node, False, True, True)
                if "**" in pat or "*" in pat:
                    base = _glob_static_dir_prefix(pat)
                    dot_p = not pat_abs and pat.replace("\\", "/").startswith("./")
                    return _PyRecursiveSearchInfo(base, target_node, False, pat_abs, False, dot_prefix=dot_p)
            elif pat is None:
                return _PyRecursiveSearchInfo(".", target_node, False, True, True)
        elif isinstance(fn, ast.Attribute):
            base, base_abs = _eval_py_path_expr_with_abs(fn.value, env)
            pat = (
                _eval_py_path_expr_with_abs(target_node.args[0], env)[0]
                if target_node.args
                else None
            )
            if base is None:
                if pat is None or "**" in pat or "*" in pat or _has_glob_meta(pat):
                    return _PyRecursiveSearchInfo(".", target_node, False, True, True)
            elif pat is None or "**" in pat:
                return _PyRecursiveSearchInfo(base, target_node, False, base_abs, False)

    if fn_name == "walk":
        top_expr: ast.AST | None = target_node.args[0] if target_node.args else next(
            (kw.value for kw in target_node.keywords if kw.arg == "top"), None
        )
        if top_expr is None:
            return _PyRecursiveSearchInfo(".", target_node, True, True, True)
        base, base_abs = _eval_py_path_expr_with_abs(top_expr, env)
        if base is None:
            return _PyRecursiveSearchInfo(".", target_node, True, True, True)
        return _PyRecursiveSearchInfo(base, target_node, True, base_abs, False)

    if fn_name in ("listdir", "scandir"):
        path_expr: ast.AST | None = target_node.args[0] if target_node.args else next(
            (kw.value for kw in target_node.keywords if kw.arg == "path"), None
        )
        if path_expr is not None:
            base, _ = _eval_py_path_expr_with_abs(path_expr, env)
            if base is None:
                return _PyRecursiveSearchInfo(".", target_node, False, True, True)

    if fn_name == "iterdir" and isinstance(fn, ast.Attribute):
        base, _ = _eval_py_path_expr_with_abs(fn.value, env)
        if base is None:
            return _PyRecursiveSearchInfo(".", target_node, False, True, True)

    return None


def _py_nodes_contain_dir_traversal(nodes: Sequence[ast.AST]) -> bool:
    """Return True if any AST subtree invokes a directory-enumeration or traversal call."""
    for root in nodes:
        for sub in ast.walk(root):
            if isinstance(sub, ast.Call) and _py_call_name(sub) in _PY_DIR_TRAVERSAL_CALLS:
                return True
    return False


def _py_node_loads_any_var(node: ast.AST, var_names: frozenset[str] | set[str]) -> bool:
    if not var_names:
        return False
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load) and sub.id in var_names:
            return True
    return False


def _py_safe_os_walk_filename_vars(
    nodes: Sequence[ast.AST],
    walk_target: ast.AST | None,
) -> frozenset[str]:
    """Return loop variable names bound directly to unmodified os.walk filenames entries."""
    if not isinstance(walk_target, (ast.Tuple, ast.List)) or len(walk_target.elts) < 3:
        return frozenset()
    if any(isinstance(elt, ast.Starred) for elt in walk_target.elts[:3]):
        return frozenset()
    fn_list_node = walk_target.elts[2]
    if not isinstance(fn_list_node, ast.Name):
        return frozenset()
    fs_var = fn_list_node.id

    for root in nodes:
        for sub in ast.walk(root):
            if (
                isinstance(sub, ast.Name)
                and sub.id == fs_var
                and isinstance(sub.ctx, (ast.Store, ast.Del))
            ):
                return frozenset()
            if (
                isinstance(sub, ast.Subscript)
                and isinstance(sub.value, ast.Name)
                and sub.value.id == fs_var
                and isinstance(sub.ctx, (ast.Store, ast.Del))
            ):
                return frozenset()
            if (
                isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Attribute)
                and isinstance(sub.func.value, ast.Name)
                and sub.func.value.id == fs_var
            ):
                return frozenset()

    candidates: set[str] = set()
    other_stores: set[str] = set()
    for root in nodes:
        for sub in ast.walk(root):
            if isinstance(sub, (ast.For, ast.AsyncFor, ast.comprehension)):
                if (
                    isinstance(sub.target, ast.Name)
                    and isinstance(sub.iter, ast.Name)
                    and sub.iter.id == fs_var
                ):
                    candidates.add(sub.target.id)
                else:
                    other_stores.update(_py_target_var_names(sub.target))
            elif isinstance(sub, ast.Assign):
                for tgt in sub.targets:
                    other_stores.update(_py_target_var_names(tgt))
            elif isinstance(sub, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
                other_stores.update(_py_target_var_names(sub.target))
            elif isinstance(sub, (ast.With, ast.AsyncWith)):
                for item in sub.items:
                    if item.optional_vars is not None:
                        other_stores.update(_py_target_var_names(item.optional_vars))
            elif isinstance(sub, ast.Delete):
                for tgt in sub.targets:
                    other_stores.update(_py_target_var_names(tgt))

    return frozenset(candidates - other_stores)


def _py_nodes_derive_path_from_vars(
    nodes: Sequence[ast.AST],
    guarded_vars: frozenset[str],
    *,
    os_walk_target: ast.AST | None = None,
) -> bool:
    """Return True if any AST subtree derives a child, sibling, or parent path from guarded_vars."""
    if not guarded_vars:
        return False

    tainted: set[str] = set(guarded_vars)
    changed = True
    while changed:
        changed = False
        for root in nodes:
            for sub in ast.walk(root):
                if isinstance(sub, ast.Assign):
                    if _py_node_loads_any_var(sub.value, tainted):
                        for tgt in sub.targets:
                            for name in _py_target_var_names(tgt):
                                if name not in tainted:
                                    tainted.add(name)
                                    changed = True
                elif isinstance(sub, ast.AnnAssign) and sub.value is not None:
                    if _py_node_loads_any_var(sub.value, tainted):
                        for name in _py_target_var_names(sub.target):
                            if name not in tainted:
                                tainted.add(name)
                                changed = True
                elif isinstance(sub, ast.AugAssign):
                    if _py_node_loads_any_var(sub.value, tainted) or _py_node_loads_any_var(
                        sub.target, tainted
                    ):
                        for name in _py_target_var_names(sub.target):
                            if name not in tainted:
                                tainted.add(name)
                                changed = True
                elif isinstance(sub, ast.NamedExpr):
                    if _py_node_loads_any_var(sub.value, tainted):
                        for name in _py_target_var_names(sub.target):
                            if name not in tainted:
                                tainted.add(name)
                                changed = True
                elif isinstance(sub, (ast.comprehension, ast.For, ast.AsyncFor)):
                    if _py_node_loads_any_var(sub.iter, tainted):
                        for name in _py_target_var_names(sub.target):
                            if name not in tainted:
                                tainted.add(name)
                                changed = True
                elif isinstance(sub, (ast.With, ast.AsyncWith)):
                    for item in sub.items:
                        if item.optional_vars is not None and _py_node_loads_any_var(
                            item.context_expr, tainted
                        ):
                            for name in _py_target_var_names(item.optional_vars):
                                if name not in tainted:
                                    tainted.add(name)
                                    changed = True
                elif (
                    isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Lambda)
                    and (
                        any(_py_node_loads_any_var(a, tainted) for a in sub.args)
                        or any(_py_node_loads_any_var(kw.value, tainted) for kw in sub.keywords)
                    )
                ):
                    l_args = sub.func.args
                    param_names = [
                        a.arg for a in (*l_args.posonlyargs, *l_args.args, *l_args.kwonlyargs)
                    ]
                    if l_args.vararg is not None:
                        param_names.append(l_args.vararg.arg)
                    if l_args.kwarg is not None:
                        param_names.append(l_args.kwarg.arg)
                    for name in param_names:
                        if name not in tainted:
                            tainted.add(name)
                            changed = True

    safe_walk_fn_vars = _py_safe_os_walk_filename_vars(nodes, os_walk_target)

    for root in nodes:
        for sub in ast.walk(root):
            if (
                isinstance(sub, ast.BinOp)
                and isinstance(sub.op, (ast.Div, ast.Add, ast.Mod))
                and (
                    _py_node_loads_any_var(sub.left, tainted)
                    or _py_node_loads_any_var(sub.right, tainted)
                )
            ):
                return True

            if (
                isinstance(sub, ast.AugAssign)
                and isinstance(sub.op, (ast.Div, ast.Add, ast.Mod))
                and (
                    _py_node_loads_any_var(sub.value, tainted)
                    or bool(_py_target_var_names(sub.target) & tainted)
                )
            ):
                return True

            if isinstance(sub, ast.JoinedStr) and _py_node_loads_any_var(sub, tainted):
                return True

            if (
                isinstance(sub, ast.Attribute)
                and sub.attr in ("parent", "parents")
                and _py_node_loads_any_var(sub.value, tainted)
            ):
                return True

            if isinstance(sub, ast.Call):
                fn = sub.func
                fn_name = _py_call_name(sub)
                call_uses_tainted = (
                    (isinstance(fn, ast.Attribute) and _py_node_loads_any_var(fn.value, tainted))
                    or any(_py_node_loads_any_var(a, tainted) for a in sub.args)
                    or any(_py_node_loads_any_var(kw.value, tainted) for kw in sub.keywords)
                )
                if not call_uses_tainted:
                    continue

                if fn_name in _PY_PATH_DERIVATION_METHODS:
                    return True

                if (
                    fn_name in ("add", "concat")
                    and isinstance(fn, ast.Attribute)
                    and isinstance(fn.value, ast.Name)
                    and fn.value.id == "operator"
                ):
                    return True

                if fn_name == "join":
                    is_safe_walk_file_join = (
                        bool(safe_walk_fn_vars)
                        and not sub.keywords
                        and len(sub.args) == 2
                        and not (
                            isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Constant)
                        )
                        and isinstance(sub.args[0], ast.Name)
                        and sub.args[0].id in guarded_vars
                        and isinstance(sub.args[1], ast.Name)
                        and sub.args[1].id in safe_walk_fn_vars
                    )
                    if not is_safe_walk_file_join:
                        return True

                if fn_name == "dirname":
                    return True

                if fn_name in _PY_PATH_CONSTRUCTORS:
                    has_starred = any(isinstance(a, ast.Starred) for a in sub.args)
                    if len(sub.args) >= 2 or has_starred or bool(sub.keywords):
                        return True

                if fn_name == "replace" and isinstance(fn, ast.Attribute):
                    is_sep_norm = (
                        len(sub.args) == 2
                        and not sub.keywords
                        and isinstance(sub.args[0], ast.Constant)
                        and sub.args[0].value == "\\"
                        and isinstance(sub.args[1], ast.Constant)
                        and sub.args[1].value == "/"
                    )
                    if not is_sep_norm:
                        return True

                if fn_name == "getattr":
                    return True

    return False


def _py_os_walk_loads_dirnames(target: ast.AST, body_nodes: Sequence[ast.AST]) -> bool:
    """Return True if an os.walk loop/comprehension loads the dirnames entry or tuple index [1]."""
    if isinstance(target, (ast.Tuple, ast.List)):
        if len(target.elts) < 2 or isinstance(target.elts[0], ast.Starred):
            return True
        dirnames_vars = _py_target_var_names(target.elts[1])
        if not dirnames_vars:
            return True
        for root in body_nodes:
            for sub in ast.walk(root):
                if (
                    isinstance(sub, ast.Name)
                    and isinstance(sub.ctx, ast.Load)
                    and sub.id in dirnames_vars
                ):
                    return True
        return False

    if isinstance(target, ast.Name):
        var = target.id

        def _has_unsafe_tuple_load(node: ast.AST) -> bool:
            if (
                isinstance(node, ast.Subscript)
                and isinstance(node.value, ast.Name)
                and node.value.id == var
            ):
                return not (
                    isinstance(node.slice, ast.Constant)
                    and type(node.slice.value) is int
                    and node.slice.value in (0, 2)
                )
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id == var:
                return True
            return any(_has_unsafe_tuple_load(child) for child in ast.iter_child_nodes(node))

        return any(_has_unsafe_tuple_load(root) for root in body_nodes)

    return True


def _py_target_var_names(target: ast.AST) -> frozenset[str]:
    names: set[str] = set()
    for sub in ast.walk(target):
        if isinstance(sub, ast.Name):
            names.add(sub.id)
    return frozenset(names)


def _py_stmts_load_any_var(stmts: Sequence[ast.stmt], var_names: frozenset[str]) -> bool:
    if not var_names:
        return False
    for stmt in stmts:
        for sub in ast.walk(stmt):
            if (
                isinstance(sub, ast.Name)
                and isinstance(sub.ctx, ast.Load)
                and sub.id in var_names
            ):
                return True
    return False


def _py_is_generic_recursive_glob_arg(pat: str) -> bool:
    """Return True if pat is a rootless wildcard pattern (e.g. '*', '*.py', '**/*', '**/*.py')."""
    norm = pat.replace("\\", "/").strip()
    if norm in ("*", "**", "**/*"):
        return True
    if "/" not in norm and _has_glob_meta(norm):
        return True
    if norm.startswith("**/"):
        tail = norm[3:]
        return bool(tail) and "/" not in tail and _has_glob_meta(tail)
    return False


def _extract_python_vault_targets(
    code: str,
    base_cwd: str,
    *,
    writes_only: bool = False,
) -> tuple[list[tuple[str, str]], list[_RecursiveDirTarget]]:
    """Use stdlib ast to extract (path_candidates, recursive_dir_targets) from Python code."""
    results: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    dir_targets: list[_RecursiveDirTarget] = []
    seen_dirs: set[_RecursiveDirTarget] = set()
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return results, dir_targets

    def _record(val: str | None, cur_dir: str) -> None:
        if val is None:
            return
        cleaned = val.strip()
        if not cleaned or "\n" in cleaned or len(cleaned) > 512:
            return
        key = (cleaned, cur_dir)
        if key not in seen:
            seen.add(key)
            results.append(key)

    def _record_dir(
        raw_dir: str,
        cur_dir: str,
        search_filter: _VaultSearchFilter | None = None,
    ) -> None:
        cleaned = raw_dir.strip()
        if not cleaned:
            return
        item = _RecursiveDirTarget(cleaned, cur_dir, True, search_filter)
        if item not in seen_dirs:
            seen_dirs.add(item)
            dir_targets.append(item)

    def _record_inline_fragments(raw_str: str, cur_dir: str) -> None:
        """Extract inline quoted literals and path-like tokens from shell/code string constants."""
        for line in raw_str.splitlines():
            for qm in _INLINE_QUOTED_LIT_RE.finditer(line):
                _record(qm.group(2), cur_dir)
            if "/" in line or "\\" in line:
                for piece in _INLINE_PATH_SPLIT_RE.split(line):
                    if piece:
                        _record(_SHELL_REDIR_PREFIX_RE.sub("", piece), cur_dir)

    _PY_WRITE_FUNCS: frozenset[str] = frozenset(
        {
            "write_text",
            "write_bytes",
            "rename",
            "replace",
            "symlink_to",
            "hardlink_to",
            "symlink",
            "link",
            "unlink",
            "remove",
            "copy",
            "copy2",
            "copyfile",
            "move",
            "touch",
        }
    )

    def _is_open_write_call(call: ast.Call) -> bool:
        if len(call.args) >= 2:
            mode_val, _ = _eval_py_path_expr_with_abs(call.args[1], env)
            if mode_val is not None and any(ch in mode_val for ch in ("w", "a", "x", "+")):
                return True
        for kw in call.keywords:
            if kw.arg == "mode":
                mode_val, _ = _eval_py_path_expr_with_abs(kw.value, env)
                if mode_val is not None and any(ch in mode_val for ch in ("w", "a", "x", "+")):
                    return True
        return False

    env: dict[str, tuple[str, bool]] = {}
    cur_cwd = base_cwd
    exempt_node_ids: set[int] = set()
    handled_recursive_calls: set[int] = set()
    skip_glob_arg_ids: set[int] = set()

    def _extract_loop_target_info(
        target: ast.AST,
        is_os_walk: bool,
    ) -> tuple[str | None, bool]:
        if is_os_walk:
            if (
                isinstance(target, (ast.Tuple, ast.List))
                and target.elts
                and isinstance(target.elts[0], ast.Name)
            ):
                return target.elts[0].id, False
            if isinstance(target, ast.Name):
                return target.id, True
            return None, False
        if isinstance(target, ast.Name):
            return target.id, False
        return None, False

    def _register_recursive_call(
        base_dir: str,
        rec_call: ast.Call,
        search_filter: _VaultSearchFilter | None,
    ) -> None:
        handled_recursive_calls.add(id(rec_call))
        if search_filter is not None and rec_call.args:
            pat, _ = _eval_py_path_expr_with_abs(rec_call.args[0], env)
            if pat is not None and _py_is_generic_recursive_glob_arg(pat):
                skip_glob_arg_ids.add(id(rec_call.args[0]))
        _record_dir(base_dir, cur_cwd, search_filter)

    def _walk_expr(node: ast.AST) -> None:
        if not writes_only:
            if id(node) in exempt_node_ids or id(node) in skip_glob_arg_ids:
                return

            if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                for gen_idx, gen in enumerate(node.generators):
                    rec_info = _detect_py_recursive_search_call(
                        gen.iter, env, allow_sorted_wrapper=True
                    )
                    if rec_info is not None:
                        base_dir = rec_info.base_dir
                        rec_call = rec_info.call_node
                        is_os_walk = rec_info.is_os_walk
                        base_is_abs = rec_info.is_abs_runtime
                        target_var, tuple_idx0 = _extract_loop_target_info(gen.target, is_os_walk)
                        os_walk_dot = (
                            not base_is_abs
                            and (
                                rec_info.dot_prefix
                                or (
                                    is_os_walk
                                    and (
                                        canonicalize_posix_path(base_dir) == "."
                                        or base_dir.replace("\\", "/").startswith("./")
                                    )
                                )
                            )
                        )
                        comp_body_nodes: list[ast.AST] = (
                            [node.key, node.value]
                            if isinstance(node, ast.DictComp)
                            else [node.elt]
                        )
                        comp_body_nodes.extend(gen.ifs)
                        comp_body_nodes.extend(node.generators[gen_idx + 1 :])
                        has_nested_traversal = _py_nodes_contain_dir_traversal(comp_body_nodes)
                        loads_walk_dirnames = is_os_walk and _py_os_walk_loads_dirnames(
                            gen.target, comp_body_nodes
                        )
                        comp_guarded_vars = (
                            frozenset({target_var})
                            if target_var is not None
                            else _py_target_var_names(gen.target)
                        )
                        derives_path_from_var = _py_nodes_derive_path_from_vars(
                            comp_body_nodes,
                            comp_guarded_vars,
                            os_walk_target=gen.target if is_os_walk else None,
                        )
                        comp_is_leak_free = (
                            not rec_info.is_unresolved_base
                            and not has_nested_traversal
                            and not loads_walk_dirnames
                            and not derives_path_from_var
                        )
                        gen_exclusions: list[_PythonPathExclusion] = []
                        if comp_is_leak_free:
                            for if_expr in gen.ifs:
                                if not _py_expr_is_pure_predicate(if_expr):
                                    break
                                sub_exempt, sub_excl = _extract_py_negative_guard(
                                    if_expr,
                                    target_var=target_var,
                                    tuple_index_zero=tuple_idx0,
                                    os_walk_dot_prefix=os_walk_dot,
                                    base_is_abs_runtime=base_is_abs,
                                    is_os_walk=is_os_walk,
                                )
                                exempt_node_ids.update(sub_exempt)
                                gen_exclusions.extend(sub_excl)
                        sf = (
                            _VaultSearchFilter(
                                python_path_exclusions=tuple(gen_exclusions),
                                has_unbounded_branch=True,
                            )
                            if gen_exclusions
                            else None
                        )
                        _register_recursive_call(base_dir, rec_call, sf)
                    else:
                        for if_expr in gen.ifs:
                            if not _py_expr_is_pure_predicate(if_expr):
                                break
                            sub_exempt, _ = _extract_py_negative_guard(if_expr, target_var=None)
                            exempt_node_ids.update(sub_exempt)

            if isinstance(node, ast.Call):
                if id(node) in handled_recursive_calls:
                    for child in ast.iter_child_nodes(node):
                        _walk_expr(child)
                    return
                rec_info = _detect_py_recursive_search_call(node, env, allow_sorted_wrapper=False)
                if rec_info is not None:
                    _register_recursive_call(rec_info.base_dir, rec_info.call_node, None)
                    for child in ast.iter_child_nodes(node):
                        _walk_expr(child)
                    return

            ev, _ = _eval_py_path_expr_with_abs(node, env)
            if ev is not None:
                _record(ev, cur_cwd)
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                _record_inline_fragments(node.value, cur_cwd)

        if isinstance(node, ast.Call):
            fn = node.func
            fn_name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
            if writes_only:
                if fn_name == "open" and node.args and _is_open_write_call(node):
                    _record(_eval_py_path_expr_with_abs(node.args[0], env)[0], cur_cwd)
                elif fn_name in _PY_WRITE_FUNCS:
                    if isinstance(fn, ast.Attribute):
                        _record(_eval_py_path_expr_with_abs(fn.value, env)[0], cur_cwd)
                    for arg in node.args:
                        _record(_eval_py_path_expr_with_abs(arg, env)[0], cur_cwd)
            else:
                if fn_name in ("glob", "iglob", "rglob") and node.args:
                    _record(_eval_py_path_expr_with_abs(node, env)[0], cur_cwd)
                elif fn_name in ("open", "read_parquet", "read_csv", "read_json", "scan_parquet", "listdir", "scandir", "walk"):
                    for arg in node.args:
                        _record(_eval_py_path_expr_with_abs(arg, env)[0], cur_cwd)
        for child in ast.iter_child_nodes(node):
            _walk_expr(child)

    def _walk_stmts(
        stmts: list[ast.stmt],
        *,
        skip_leading_docstring: bool = False,
        enclosing_after_stmts: Sequence[ast.stmt] = (),
    ) -> None:
        nonlocal cur_cwd
        start_idx = 1 if (skip_leading_docstring and stmts and _is_docstring_stmt(stmts[0])) else 0
        for rel_idx, stmt in enumerate(stmts[start_idx:]):
            abs_idx = start_idx + rel_idx
            trailing_stmts: tuple[ast.stmt, ...] = (*stmts[abs_idx + 1 :], *enclosing_after_stmts)
            if isinstance(stmt, ast.Assign):
                val_eval, val_abs = _eval_py_path_expr_with_abs(stmt.value, env)
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        if val_eval is not None:
                            env[target.id] = (val_eval, val_abs)
                        else:
                            env.pop(target.id, None)
                _walk_expr(stmt.value)
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                val_eval, val_abs = _eval_py_path_expr_with_abs(stmt.value, env)
                if isinstance(stmt.target, ast.Name):
                    if val_eval is not None:
                        env[stmt.target.id] = (val_eval, val_abs)
                    else:
                        env.pop(stmt.target.id, None)
                _walk_expr(stmt.value)
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                call = stmt.value
                fn = call.func
                fn_name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
                if fn_name == "chdir" and call.args:
                    dest, _ = _eval_py_path_expr_with_abs(call.args[0], env)
                    if dest is not None:
                        if not writes_only:
                            _record(dest, cur_cwd)
                        cur_cwd = _resolve_dir_step(cur_cwd, dest)
                _walk_expr(call)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                _walk_stmts(stmt.body, skip_leading_docstring=True)
            elif isinstance(stmt, ast.If):
                if not writes_only and not stmt.orelse:
                    if len(stmt.body) == 1 and isinstance(stmt.body[0], ast.Continue):
                        sub_exempt, _ = _extract_py_continue_guard(stmt.test, target_var=None)
                    else:
                        sub_exempt, _ = _extract_py_negative_guard(stmt.test, target_var=None)
                    exempt_node_ids.update(sub_exempt)
                _walk_expr(stmt.test)
                _walk_stmts(
                    stmt.body,
                    skip_leading_docstring=False,
                    enclosing_after_stmts=trailing_stmts,
                )
                _walk_stmts(
                    stmt.orelse,
                    skip_leading_docstring=False,
                    enclosing_after_stmts=trailing_stmts,
                )
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                if not writes_only:
                    rec_info = _detect_py_recursive_search_call(
                        stmt.iter, env, allow_sorted_wrapper=True
                    )
                    if rec_info is not None:
                        base_dir = rec_info.base_dir
                        rec_call = rec_info.call_node
                        is_os_walk = rec_info.is_os_walk
                        base_is_abs = rec_info.is_abs_runtime
                        target_var, tuple_idx0 = _extract_loop_target_info(stmt.target, is_os_walk)
                        loop_vars = _py_target_var_names(stmt.target)
                        os_walk_dot = (
                            not base_is_abs
                            and (
                                rec_info.dot_prefix
                                or (
                                    is_os_walk
                                    and (
                                        canonicalize_posix_path(base_dir) == "."
                                        or base_dir.replace("\\", "/").startswith("./")
                                    )
                                )
                            )
                        )
                        loop_exclusions: list[_PythonPathExclusion] = []
                        has_nested_traversal = _py_nodes_contain_dir_traversal(stmt.body)
                        loads_walk_dirnames = is_os_walk and _py_os_walk_loads_dirnames(
                            stmt.target, stmt.body
                        )
                        loop_guarded_vars = (
                            frozenset({target_var})
                            if target_var is not None
                            else loop_vars
                        )
                        derives_path_from_var = _py_nodes_derive_path_from_vars(
                            stmt.body,
                            loop_guarded_vars,
                            os_walk_target=stmt.target if is_os_walk else None,
                        )
                        loop_is_leak_free = (
                            not rec_info.is_unresolved_base
                            and not stmt.orelse
                            and not has_nested_traversal
                            and not loads_walk_dirnames
                            and not derives_path_from_var
                            and target_var is not None
                            and not _py_stmts_load_any_var(trailing_stmts, loop_vars)
                        )
                        if loop_is_leak_free:
                            # Pattern 1: leading `if <vault_match>: continue` guards (no else branch)
                            for body_stmt in stmt.body:
                                if (
                                    isinstance(body_stmt, ast.If)
                                    and not body_stmt.orelse
                                    and len(body_stmt.body) == 1
                                    and isinstance(body_stmt.body[0], ast.Continue)
                                    and _py_expr_is_pure_predicate(body_stmt.test)
                                ):
                                    sub_exempt, sub_excl = _extract_py_continue_guard(
                                        body_stmt.test,
                                        target_var=target_var,
                                        tuple_index_zero=tuple_idx0,
                                        os_walk_dot_prefix=os_walk_dot,
                                        base_is_abs_runtime=base_is_abs,
                                        is_os_walk=is_os_walk,
                                    )
                                    exempt_node_ids.update(sub_exempt)
                                    loop_exclusions.extend(sub_excl)
                                else:
                                    break
                            # Pattern 2: single `if <neg_excl>: <body>` with no else and no sibling stmts
                            if (
                                not loop_exclusions
                                and len(stmt.body) == 1
                                and isinstance(stmt.body[0], ast.If)
                                and not stmt.body[0].orelse
                                and _py_expr_is_pure_predicate(stmt.body[0].test)
                            ):
                                sub_exempt, sub_excl = _extract_py_negative_guard(
                                    stmt.body[0].test,
                                    target_var=target_var,
                                    tuple_index_zero=tuple_idx0,
                                    os_walk_dot_prefix=os_walk_dot,
                                    base_is_abs_runtime=base_is_abs,
                                    is_os_walk=is_os_walk,
                                )
                                exempt_node_ids.update(sub_exempt)
                                loop_exclusions.extend(sub_excl)
                        sf = (
                            _VaultSearchFilter(
                                python_path_exclusions=tuple(loop_exclusions),
                                has_unbounded_branch=True,
                            )
                            if loop_exclusions
                            else None
                        )
                        _register_recursive_call(base_dir, rec_call, sf)
                _walk_expr(stmt.iter)
                _walk_stmts(
                    stmt.body,
                    skip_leading_docstring=False,
                    enclosing_after_stmts=trailing_stmts,
                )
                _walk_stmts(
                    stmt.orelse,
                    skip_leading_docstring=False,
                    enclosing_after_stmts=trailing_stmts,
                )
            else:
                for field_name in ("body", "orelse", "finalbody"):
                    sub = getattr(stmt, field_name, None)
                    if isinstance(sub, list) and sub and all(isinstance(x, ast.stmt) for x in sub):
                        _walk_stmts(
                            sub,
                            skip_leading_docstring=False,
                            enclosing_after_stmts=trailing_stmts,
                        )
                if isinstance(stmt, ast.Try):
                    for handler in stmt.handlers:
                        _walk_stmts(
                            handler.body,
                            skip_leading_docstring=False,
                            enclosing_after_stmts=trailing_stmts,
                        )
                for child in ast.iter_child_nodes(stmt):
                    if not isinstance(child, ast.stmt):
                        _walk_expr(child)

    _walk_stmts(tree.body, skip_leading_docstring=True)
    return results, dir_targets


def _extract_python_code_candidates(
    code: str,
    base_cwd: str,
    *,
    writes_only: bool = False,
) -> list[tuple[str, str]]:
    """Use stdlib ast to extract (candidate_path_or_glob, effective_cwd) from Python code."""
    results, _ = _extract_python_vault_targets(code, base_cwd, writes_only=writes_only)
    return results


def _read_local_script_text(script_arg: str, base_cwd: str) -> tuple[Path | None, str]:
    cleaned = script_arg.strip()
    if not cleaned or cleaned.startswith("-") or _has_glob_meta(cleaned):
        return None, ""
    p = Path(os.path.expanduser(cleaned))
    if not p.is_absolute() and base_cwd:
        p = Path(base_cwd) / p
    try:
        if not p.is_file():
            return None, ""
        if p.stat().st_size > _MAX_INSPECT_SCRIPT_BYTES:
            return None, ""
        return p, p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None, ""


def _resolve_python_module_file(module_name: str, base_cwd: str) -> tuple[Path | None, str]:
    cleaned = module_name.strip()
    if not cleaned or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", cleaned):
        return None, ""
    rel_parts = cleaned.split(".")
    base = Path(base_cwd) if base_cwd else Path(".")
    candidates = [
        base.joinpath(*rel_parts).with_suffix(".py"),
        base.joinpath(*rel_parts, "__main__.py"),
    ]
    for cand in candidates:
        try:
            if cand.is_file() and cand.stat().st_size <= _MAX_INSPECT_SCRIPT_BYTES:
                return cand, cand.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return None, ""


def _extract_git_object_spec_path(token: str) -> str | None:
    """Extract the path portion from a git <rev>:<path> or :<stage>:<path> object spec."""
    cleaned = token.strip().strip("'\"")
    if not cleaned or cleaned.startswith("-"):
        return None
    lower = cleaned.lower()
    if any(lower.startswith(scheme) for scheme in _URL_SCHEME_PREFIXES):
        return None
    if cleaned.startswith((":(", ":/")):
        return None
    # Skip Windows drive paths like C:/foo when no second colon is present.
    if len(cleaned) >= 2 and cleaned[0].isalpha() and cleaned[1] == ":" and ":" not in cleaned[2:]:
        return None
    if len(cleaned) >= 3 and cleaned[0] == ":" and cleaned[1] in "0123" and cleaned[2] == ":":
        return cleaned[3:].strip() or None
    if cleaned.startswith(":"):
        return cleaned[1:].strip() or None

    brace_depth = 0
    for idx, ch in enumerate(cleaned):
        if ch == "{":
            brace_depth += 1
        elif ch == "}" and brace_depth > 0:
            brace_depth -= 1
        elif ch == ":" and brace_depth == 0:
            tail = cleaned[idx + 1 :].strip()
            return tail if tail else None
    return None


def _strip_git_pathspec_magic(token: str) -> tuple[str, bool]:
    """Strip git pathspec magic prefixes (e.g. :(top), :(glob), :/) and report top-relative."""
    cleaned = token.strip().strip("'\"")
    if cleaned.startswith(":("):
        end_paren = cleaned.find(")")
        if end_paren != -1:
            magic = cleaned[2:end_paren]
            remainder = cleaned[end_paren + 1 :]
            is_top = "top" in {part.strip() for part in magic.split(",")}
            return remainder, is_top
    if cleaned.startswith(":/:"):
        return cleaned[3:], True
    if cleaned.startswith(":/"):
        return cleaned[2:], True
    return cleaned, False


def _extract_git_read_targets(
    tokens: list[str],
    base_cwd: str,
    workspace_cwd: str,
    *,
    prev_pipe_segments: Sequence[str] = (),
    heredoc_bodies: Sequence[str] = (),
) -> tuple[list[tuple[str, str]], list[tuple[str, str, bool]]]:
    """Extract (path_candidates, dir_targets) for git read/export subcommands."""
    if len(tokens) < 2:
        return [], []

    git_cwd = base_cwd
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "-C" and idx + 1 < len(tokens):
            git_cwd = _resolve_dir_step(git_cwd, tokens[idx + 1])
            idx += 2
            continue
        if tok.startswith("-C") and len(tok) > 2:
            git_cwd = _resolve_dir_step(git_cwd, tok[2:])
            idx += 1
            continue
        if tok == "--work-tree" and idx + 1 < len(tokens):
            git_cwd = _resolve_dir_step(git_cwd, tokens[idx + 1])
            idx += 2
            continue
        if tok.startswith("--work-tree="):
            git_cwd = _resolve_dir_step(git_cwd, tok.split("=", 1)[1])
            idx += 1
            continue
        if tok in _GIT_GLOBAL_VALUE_FLAGS and idx + 1 < len(tokens):
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        break

    if idx >= len(tokens):
        return [], []

    subcmd = tokens[idx]
    if subcmd not in _GIT_VAULT_READ_SUBCOMMANDS:
        return [], []

    args = tokens[idx + 1 :]
    if "--" in args:
        dd_idx = args.index("--")
        pre_args = args[:dd_idx]
        post_args = args[dd_idx + 1 :]
    else:
        pre_args = args
        post_args = []

    path_candidates: list[tuple[str, str]] = []
    dir_targets: list[tuple[str, str, bool]] = []
    repo_base = workspace_cwd or git_cwd

    def _record_spec_path(spec_path: str, *, include_ws_root: bool = False) -> None:
        cleaned_spec = spec_path.strip()
        if not cleaned_spec:
            return
        if cleaned_spec.startswith(("./", "../")):
            path_candidates.append((cleaned_spec, git_cwd))
            dir_targets.append((cleaned_spec, git_cwd, include_ws_root))
        else:
            path_candidates.append((cleaned_spec, repo_base))
            dir_targets.append((cleaned_spec, repo_base, include_ws_root))
            if git_cwd and git_cwd != repo_base:
                path_candidates.append((cleaned_spec, git_cwd))
                dir_targets.append((cleaned_spec, git_cwd, include_ws_root))

    def _record_pathspec(raw_spec: str, *, include_ws_root: bool = False) -> None:
        clean_p, is_top = _strip_git_pathspec_magic(raw_spec)
        if not clean_p:
            return
        eff = repo_base if is_top else git_cwd
        path_candidates.append((clean_p, eff))
        dir_targets.append((clean_p, eff, include_ws_root))

    for post_tok in post_args:
        _record_pathspec(post_tok, include_ws_root=(subcmd == "archive"))

    _subcmd_value_flags: dict[str, frozenset[str]] = {
        "show": frozenset(
            {
                "-U",
                "--unified",
                "--format",
                "--pretty",
                "--date",
                "--abbrev",
                "--output",
                "--diff-filter",
                "-S",
                "-G",
                "-l",
                "-O",
                "--color",
                "--word-diff",
                "--word-diff-regex",
            }
        ),
        "cat-file": frozenset({"--batch", "--batch-check", "--batch-command", "--filters", "--textconv"}),
        "diff": frozenset(
            {
                "-U",
                "--unified",
                "--output",
                "--diff-filter",
                "-S",
                "-G",
                "-O",
                "-l",
                "--src-prefix",
                "--dst-prefix",
                "--line-prefix",
                "--word-diff",
                "--word-diff-regex",
                "--color",
                "--color-moved",
                "--submodule",
                "--inter-hunk-context",
                "--abbrev",
            }
        ),
        "log": frozenset(
            {
                "-n",
                "--max-count",
                "--skip",
                "--since",
                "--after",
                "--until",
                "--before",
                "--author",
                "--committer",
                "--grep",
                "--format",
                "--pretty",
                "--date",
                "-S",
                "-G",
                "-U",
                "--diff-filter",
                "--decorate",
                "--color",
                "--output",
            }
        ),
        "grep": frozenset(
            {
                "-e",
                "-f",
                "-m",
                "--max-count",
                "-A",
                "-B",
                "-C",
                "-O",
                "--open-files-in-pager",
                "--threads",
                "--parent-basename",
                "--max-depth",
            }
        ),
        "archive": frozenset(
            {
                "--format",
                "-o",
                "--output",
                "--prefix",
                "--remote",
                "--exec",
                "--add-file",
                "--add-virtual-file",
            }
        ),
        "checkout": frozenset({"-b", "-B", "--orphan", "--conflict", "--track", "--pathspec-from-file"}),
        "restore": frozenset({"-s", "--source", "--conflict", "--pathspec-from-file"}),
        "ls-tree": frozenset({"--abbrev", "--format"}),
    }

    val_flags = _subcmd_value_flags.get(subcmd, frozenset())
    pos: list[str] = []
    has_explicit_grep_pattern = False
    is_cat_file_batch = False

    i = 0
    while i < len(pre_args):
        tok = pre_args[i]
        if subcmd == "grep" and (
            tok in ("-e", "-f", "--regexp", "--file")
            or tok.startswith(("--regexp=", "--file=", "-e", "-f"))
        ):
            has_explicit_grep_pattern = True
        if subcmd == "cat-file" and (
            tok in ("--batch", "--batch-check", "--batch-command")
            or tok.startswith(("--batch=", "--batch-check=", "--batch-command="))
        ):
            is_cat_file_batch = True
        if subcmd == "log" and tok == "-L" and i + 1 < len(pre_args):
            spec_l = _extract_git_object_spec_path(pre_args[i + 1])
            if spec_l:
                _record_spec_path(spec_l)
            i += 2
            continue
        if subcmd == "log" and tok.startswith("-L") and len(tok) > 2:
            spec_l = _extract_git_object_spec_path(tok[2:])
            if spec_l:
                _record_spec_path(spec_l)
            i += 1
            continue
        if tok.startswith("--relative="):
            rel_val = tok.split("=", 1)[1]
            if rel_val:
                _record_pathspec(rel_val)
            i += 1
            continue
        if tok in ("-e", "-f", "--regexp", "--file") and subcmd == "grep" and i + 1 < len(pre_args):
            i += 2
            continue
        if subcmd == "cat-file" and tok in ("--batch", "--batch-check", "--batch-command"):
            i += 1
            continue
        if tok in val_flags and i + 1 < len(pre_args):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        pos.append(tok)
        i += 1

    if subcmd == "show":
        for tok in pos:
            spec = _extract_git_object_spec_path(tok)
            if spec:
                _record_spec_path(spec)
            else:
                path_candidates.append((tok, git_cwd))
    elif subcmd == "cat-file":
        for tok in pos:
            if tok in ("blob", "tree", "commit", "tag"):
                continue
            spec = _extract_git_object_spec_path(tok)
            if spec:
                _record_spec_path(spec)
            else:
                path_candidates.append((tok, git_cwd))
        if is_cat_file_batch:
            stdin_sources = [*prev_pipe_segments, *heredoc_bodies]
            for src_text in stdin_sources:
                for line in src_text.splitlines():
                    line_toks = _split_shell_tokens(line)
                    for raw_t in line_toks:
                        cleaned_t = raw_t.replace("\\n", "\n")
                        for sub_t in cleaned_t.splitlines():
                            spec = _extract_git_object_spec_path(sub_t)
                            if spec:
                                _record_spec_path(spec)
    elif subcmd in ("diff", "log"):
        for tok in pos:
            spec = _extract_git_object_spec_path(tok)
            if spec:
                _record_spec_path(spec)
            else:
                _record_pathspec(tok)
    elif subcmd == "grep":
        scan_args = pos if has_explicit_grep_pattern else pos[1:]
        for tok in scan_args:
            spec = _extract_git_object_spec_path(tok)
            if spec:
                _record_spec_path(spec)
            elif not post_args:
                _record_pathspec(tok)
    elif subcmd == "archive":
        tree_spec: str | None = None
        if pos:
            tree_spec = _extract_git_object_spec_path(pos[0])
            if tree_spec:
                _record_spec_path(tree_spec, include_ws_root=True)
        for tok in pos[1:]:
            _record_pathspec(tok, include_ws_root=True)
        if not post_args and len(pos) <= 1 and tree_spec is None:
            dir_targets.append((".", repo_base, True))
    elif subcmd == "checkout":
        for tok in pos:
            spec = _extract_git_object_spec_path(tok)
            if spec:
                _record_spec_path(spec)
            elif not post_args:
                _record_pathspec(tok)
    elif subcmd == "restore":
        for tok in pos:
            spec = _extract_git_object_spec_path(tok)
            if spec:
                _record_spec_path(spec)
            else:
                _record_pathspec(tok)
    elif subcmd == "ls-tree":
        if pos:
            tree_spec = _extract_git_object_spec_path(pos[0])
            if tree_spec:
                _record_spec_path(tree_spec)
        for tok in pos[1:]:
            _record_pathspec(tok)

    return path_candidates, dir_targets


_RIPGREP_TYPE_GLOBS: Mapping[str, tuple[str, ...]] = {
    "adoc": ("*.adoc", "*.asc", "*.asciidoc"),
    "asciidoc": ("*.adoc", "*.asc", "*.asciidoc"),
    "arrow": ("*.arrow",),
    "astro": ("*.astro",),
    "avro": ("*.avro",),
    "awk": ("*.awk",),
    "bash": ("*.bash", "*.sh"),
    "bat": ("*.bat", "*.cmd"),
    "bazel": ("*.bazel", "*.bzl", "BUILD", "WORKSPACE"),
    "c": ("*.c", "*.h"),
    "cc": ("*.cc", "*.cpp", "*.cxx", "*.h", "*.hh", "*.hpp", "*.hxx"),
    "cfg": ("*.cfg",),
    "clj": ("*.clj", "*.cljc", "*.cljs", "*.edn"),
    "clojure": ("*.clj", "*.cljc", "*.cljs", "*.edn"),
    "cmake": ("*.cmake", "CMakeLists.txt"),
    "conf": ("*.conf",),
    "config": ("*.cfg", "*.conf", "*.ini"),
    "cpp": ("*.cc", "*.cpp", "*.cxx", "*.h", "*.hh", "*.hpp", "*.hxx"),
    "cs": ("*.cs",),
    "csharp": ("*.cs",),
    "css": ("*.css",),
    "csv": ("*.csv",),
    "cxx": ("*.cc", "*.cpp", "*.cxx", "*.h", "*.hh", "*.hpp", "*.hxx"),
    "dart": ("*.dart",),
    "diff": ("*.diff", "*.patch"),
    "docker": ("Dockerfile", "Dockerfile.*", "*.dockerfile"),
    "elisp": ("*.el",),
    "elixir": ("*.ex", "*.exs"),
    "erlang": ("*.erl", "*.hrl"),
    "ex": ("*.ex", "*.exs"),
    "feather": ("*.feather",),
    "go": ("*.go",),
    "gradle": ("*.gradle", "*.gradle.kts"),
    "graphql": ("*.gql", "*.graphql"),
    "groovy": ("*.groovy",),
    "h": ("*.h", "*.hh", "*.hpp", "*.hxx"),
    "haskell": ("*.hs", "*.lhs"),
    "hs": ("*.hs", "*.lhs"),
    "htm": ("*.htm", "*.html"),
    "html": ("*.htm", "*.html"),
    "ini": ("*.ini",),
    "java": ("*.java",),
    "javascript": ("*.cjs", "*.js", "*.jsx", "*.mjs"),
    "jl": ("*.jl",),
    "js": ("*.cjs", "*.js", "*.jsx", "*.mjs"),
    "json": ("*.json", "*.jsonc"),
    "jsonl": ("*.jsonl", "*.ndjson"),
    "jsx": ("*.jsx",),
    "julia": ("*.jl",),
    "kotlin": ("*.kt", "*.kts"),
    "kt": ("*.kt", "*.kts"),
    "latex": ("*.bib", "*.cls", "*.sty", "*.tex"),
    "less": ("*.less",),
    "lisp": ("*.cl", "*.el", "*.lisp", "*.lsp"),
    "log": ("*.log",),
    "lua": ("*.lua",),
    "make": ("GNUmakefile", "Makefile", "makefile", "*.mk"),
    "markdown": ("*.markdown", "*.md", "*.mdx"),
    "md": ("*.markdown", "*.md", "*.mdx"),
    "ml": ("*.ml", "*.mli"),
    "ndjson": ("*.jsonl", "*.ndjson"),
    "nix": ("*.nix",),
    "ocaml": ("*.ml", "*.mli"),
    "org": ("*.org",),
    "parquet": ("*.parquet",),
    "patch": ("*.diff", "*.patch"),
    "perl": ("*.pl", "*.pm", "*.t"),
    "php": ("*.php",),
    "pl": ("*.pl", "*.pm"),
    "powershell": ("*.ps1", "*.psd1", "*.psm1"),
    "proto": ("*.proto",),
    "protobuf": ("*.proto",),
    "ps1": ("*.ps1", "*.psd1", "*.psm1"),
    "py": ("*.py", "*.pyi"),
    "python": ("*.py", "*.pyi"),
    "r": ("*.r", "*.R", "*.Rmd"),
    "rb": ("*.rb", "*.rake", "Gemfile", "Rakefile"),
    "rs": ("*.rs",),
    "rst": ("*.rst",),
    "ruby": ("*.rb", "*.rake", "Gemfile", "Rakefile"),
    "rust": ("*.rs",),
    "sass": ("*.sass", "*.scss"),
    "scala": ("*.sbt", "*.sc", "*.scala"),
    "scss": ("*.scss",),
    "sed": ("*.sed",),
    "sh": ("*.bash", "*.ksh", "*.sh", "*.zsh"),
    "shell": ("*.bash", "*.ksh", "*.sh", "*.zsh"),
    "sql": ("*.sql",),
    "starlark": ("*.bzl", "*.star"),
    "svelte": ("*.svelte",),
    "swift": ("*.swift",),
    "terraform": ("*.tf", "*.tfvars"),
    "tex": ("*.bib", "*.cls", "*.sty", "*.tex"),
    "text": ("*.txt",),
    "tf": ("*.tf", "*.tfvars"),
    "toml": ("*.toml",),
    "ts": ("*.cts", "*.mts", "*.ts", "*.tsx"),
    "tsv": ("*.tsv",),
    "tsx": ("*.tsx",),
    "txt": ("*.txt",),
    "typescript": ("*.cts", "*.mts", "*.ts", "*.tsx"),
    "vim": ("*.vim",),
    "vue": ("*.vue",),
    "xml": ("*.xml", "*.xsd", "*.xsl"),
    "yaml": ("*.yaml", "*.yml"),
    "yml": ("*.yaml", "*.yml"),
    "zig": ("*.zig",),
    "zsh": ("*.zsh",),
}

_FIND_ACTION_FLAGS: frozenset[str] = frozenset(
    {
        "-exec",
        "-execdir",
        "-ok",
        "-okdir",
        "-print",
        "-print0",
        "-printf",
        "-ls",
        "-fls",
        "-fprint",
        "-fprint0",
        "-fprintf",
        "-delete",
    }
)

_FIND_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-name",
        "-iname",
        "-path",
        "-ipath",
        "-wholename",
        "-iwholename",
        "-lname",
        "-ilname",
        "-regex",
        "-iregex",
        "-regextype",
        "-type",
        "-xtype",
        "-size",
        "-perm",
        "-user",
        "-uid",
        "-group",
        "-gid",
        "-maxdepth",
        "-mindepth",
        "-mtime",
        "-mmin",
        "-atime",
        "-amin",
        "-ctime",
        "-cmin",
        "-newer",
        "-anewer",
        "-cnewer",
        "-inum",
        "-links",
        "-samefile",
        "-fstype",
        "-printf",
        "-fprintf",
        "-fprint",
        "-fprint0",
        "-fls",
        "-context",
        "-used",
    }
)


@dataclass(frozen=True)
class _VaultSearchFilter:
    """File-inclusion and path-exclusion constraints extracted from a recursive root search."""

    include_globs: tuple[str, ...] = ()
    exclude_globs: tuple[str, ...] = ()
    exclude_dir_names: tuple[str, ...] = ()
    exclude_path_globs: tuple[str, ...] = ()
    find_prune_path_globs: tuple[str, ...] = ()
    find_negated_path_globs: tuple[tuple[str, bool], ...] = ()
    find_include_path_globs: tuple[str, ...] = ()
    python_path_exclusions: tuple[_PythonPathExclusion, ...] = ()
    ordered_rg_globs: tuple[tuple[bool, str], ...] = ()
    has_unbounded_branch: bool = False


@dataclass(frozen=True)
class _RecursiveDirTarget:
    """Recursive directory traversal target with optional vault-disjointness filter metadata."""

    dir_target: str
    effective_cwd: str
    include_workspace_root: bool
    search_filter: _VaultSearchFilter | None = None
    raw_dir_target: str = ""


def _strip_filter_glob(raw: str) -> str:
    norm = raw.strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _glob_matches_file_path(
    raw_pattern: str,
    rel_file: str,
    *,
    find_path_mode: bool = False,
) -> bool:
    rel_l = rel_file.lower()
    base_l = posixpath.basename(rel_l)
    for expanded in _expand_simple_braces(raw_pattern.strip()):
        raw_l = expanded.replace("\\", "/").strip().lower()
        norm_l = _strip_filter_glob(expanded).lower()
        if not norm_l:
            continue
        if find_path_mode:
            if (
                fnmatch.fnmatchcase(rel_l, raw_l)
                or fnmatch.fnmatchcase("./" + rel_l, raw_l)
                or fnmatch.fnmatchcase(rel_l, norm_l)
                or fnmatch.fnmatchcase("./" + rel_l, norm_l)
            ):
                return True
        elif "/" not in norm_l:
            if fnmatch.fnmatchcase(base_l, norm_l):
                return True
        else:
            if glob_to_regex(norm_l).match(rel_l) is not None:
                return True
    return False


def _find_emitted_paths(raw_dir_target: str, rel_target: str) -> tuple[str, ...]:
    """Compute exact path string(s) POSIX find emits for workspace-relative rel_target."""
    raw = raw_dir_target.strip().replace("\\", "/")
    rel = rel_target.lstrip("/")
    if not raw or raw in (".", "./"):
        return (f"./{rel}" if rel else ".",)
    if raw.startswith("/") or _is_abs_path_str(raw):
        norm_joined = (
            posixpath.normpath(posixpath.join(raw, rel)) if rel else posixpath.normpath(raw)
        )
        if len(norm_joined) == 2 and norm_joined[0].isalpha() and norm_joined[1] == ":":
            norm_joined += "/"
        raw_base = raw.rstrip("/") or "/"
        if len(raw_base) == 2 and raw_base[0].isalpha() and raw_base[1] == ":":
            lit_joined = f"{raw_base}/{rel}" if rel else f"{raw_base}/"
        else:
            lit_joined = (
                (f"{raw_base}/{rel}" if raw_base != "/" else f"/{rel}") if rel else raw_base
            )
        if lit_joined != norm_joined:
            return (norm_joined, lit_joined)
        return (norm_joined,)
    raw_stripped = raw.rstrip("/")
    if raw_stripped == ".":
        return (f"./{rel}" if rel else ".",)
    if raw.startswith("./"):
        norm_sub = raw_stripped[2:]
        if norm_sub and (rel == norm_sub or rel.startswith(norm_sub + "/")):
            return (f"./{rel}",)
        return (f"{raw_stripped}/{rel}" if rel else raw_stripped,)
    if rel == raw_stripped or rel.startswith(raw_stripped + "/"):
        return (rel,)
    return (f"{raw_stripped}/{rel}" if rel else raw_stripped,)


def _path_glob_excludes_entry(
    raw_pattern: str,
    rel_path: str,
    *,
    is_dir: bool,
    find_path_mode: bool = False,
    raw_dir_target: str = ".",
) -> bool:
    parts = [p for p in rel_path.split("/") if p]
    dir_parts = parts if is_dir else parts[:-1]
    dir_prefixes = ["/".join(dir_parts[:k]) for k in range(1, len(dir_parts) + 1)]
    basename = parts[-1] if parts else rel_path

    for expanded in _expand_simple_braces(raw_pattern.strip()):
        raw_norm = expanded.replace("\\", "/").strip()
        norm = _strip_filter_glob(raw_norm)
        norm_clean = norm.rstrip("/")
        if not norm_clean:
            continue
        if find_path_mode:
            raw_clean = raw_norm.rstrip("/")
            if not raw_clean:
                continue
            for cand in (rel_path, *dir_prefixes):
                emitted = _find_emitted_paths(raw_dir_target, cand)
                if all(fnmatch.fnmatchcase(e, raw_clean) for e in emitted):
                    return True
            continue

        if "/" not in norm_clean:
            rx = glob_to_regex(norm_clean)
            if not is_dir and rx.match(basename) is not None:
                return True
            if any(rx.match(seg) is not None for seg in dir_parts):
                return True
            continue

        rx = glob_to_regex(norm_clean)
        if rx.match(rel_path) is not None:
            return True
        if glob_to_regex(norm_clean + "/**").match(rel_path) is not None:
            return True
        if any(rx.match(pref) is not None for pref in dir_prefixes):
            return True
        if norm_clean.endswith("/**"):
            stem = norm_clean[:-3].rstrip("/")
            if stem:
                stem_rx = glob_to_regex(stem)
                if stem_rx.match(rel_path) is not None or any(
                    stem_rx.match(pref) is not None for pref in dir_prefixes
                ):
                    return True
    return False


def _dir_name_excludes_entry(raw_pattern: str, rel_path: str, *, is_dir: bool) -> bool:
    parts = [p for p in rel_path.split("/") if p]
    dir_parts = parts if is_dir else parts[:-1]
    dir_prefixes = ["/".join(dir_parts[:k]) for k in range(1, len(dir_parts) + 1)]
    norm = _strip_filter_glob(raw_pattern).rstrip("/")
    if not norm:
        return False
    if "/" not in norm:
        rx = glob_to_regex(norm)
        return any(rx.match(seg) is not None for seg in dir_parts)
    rx = glob_to_regex(norm)
    return any(rx.match(pref) is not None for pref in dir_prefixes) or (
        glob_to_regex(norm + "/**").match(rel_path) is not None
    )


def _find_negated_path_matches_single(
    raw_pattern: str,
    target: str,
    *,
    case_insensitive: bool,
    raw_dir_target: str = ".",
) -> bool:
    """Return True if a find -not -path / ! -path pattern directly matches target."""
    t_cands = _find_emitted_paths(raw_dir_target, target)
    for expanded in _expand_simple_braces(raw_pattern.strip()):
        raw_norm = expanded.replace("\\", "/").strip()
        if not raw_norm:
            continue
        if case_insensitive:
            pat_l = raw_norm.lower()
            if all(fnmatch.fnmatchcase(c.lower(), pat_l) for c in t_cands):
                return True
        else:
            if all(fnmatch.fnmatchcase(c, raw_norm) for c in t_cands):
                return True
    return False


def _python_exclusion_matches_path(
    exc: _PythonPathExclusion,
    rel_path: str,
    *,
    is_dir: bool,
    cwd: str = "",
) -> bool:
    """Return True if a Python negative exclusion predicate excludes rel_path."""
    p = exc.pattern.lower() if exc.case_insensitive else exc.pattern
    if os.name == "nt":
        p = p.replace("\\", "/")
    if not p:
        return False

    base_rel = (rel_path if is_dir else posixpath.dirname(rel_path)) if exc.is_os_walk else rel_path

    if exc.is_abs_runtime:
        if exc.kind in ("startswith", "eq"):
            return False
        if exc.kind == "fnmatch" and not p.startswith("*"):
            return False
        abs_cands: list[str] = []
        if cwd:
            raw_joined = os.path.normpath(os.path.join(cwd, base_rel)).replace("\\", "/")
            abs_cands.append(raw_joined)
            try:
                real_joined = os.path.realpath(os.path.join(cwd, base_rel)).replace("\\", "/")
                if real_joined not in abs_cands:
                    abs_cands.append(real_joined)
            except OSError:
                pass
        else:
            abs_cands.append(f"/__workspace__/{base_rel}" if base_rel else "/__workspace__")

        cands = [c.lower() if exc.case_insensitive else c for c in abs_cands]
        if exc.kind == "substr":
            return all(p in c for c in cands)
        if exc.kind == "fnmatch":
            return all(fnmatch.fnmatchcase(c, p) for c in cands)
        if exc.kind == "part":
            if "/" in p:
                return False
            return all(p in [seg for seg in c.split("/") if seg and seg != "."] for c in cands)
        return False

    cand = ("./" + base_rel if base_rel else ".") if exc.os_walk_dot_prefix else base_rel
    c = cand.lower() if exc.case_insensitive else cand
    if exc.kind == "substr":
        return p in c
    if exc.kind == "startswith":
        return c.startswith(p)
    if exc.kind == "fnmatch":
        return fnmatch.fnmatchcase(c, p)
    if exc.kind == "part":
        if "/" in p:
            return False
        parts = [seg for seg in c.split("/") if seg and seg != "."]
        return p in parts
    if exc.kind == "eq":
        return c == p
    return False


def _vault_glob_probe_paths(vault_globs: Sequence[str], cwd: str = "") -> tuple[str, ...]:
    """Synthesize representative file probe paths for every anchored configured vault glob."""
    probes: list[str] = []
    seen: set[str] = set()

    def _add_probe(p: str) -> None:
        canon = canonicalize_posix_path(p)
        if canon and canon not in (".", "/") and canon not in seen:
            seen.add(canon)
            probes.append(canon)

    for raw_glob in vault_globs:
        g_norm = raw_glob.replace("\\", "/").strip()
        while g_norm.startswith("./"):
            g_norm = g_norm[2:]
        if not g_norm:
            continue
        # Skip unanchored globs such as **/holdout/** (covered via existing disk entries + descendants).
        if g_norm.startswith(("*", "?", "[")):
            continue
        if g_norm.endswith("/**"):
            prefix = g_norm[:-3].rstrip("/")
            if prefix:
                _add_probe(f"{prefix}/__probe__.dat")
                _add_probe(f"{prefix}/__probe__/nested.dat")
            continue
        if _has_glob_meta(g_norm):
            synth = re.sub(r"\[[^\]]*\]", "x", g_norm)
            synth = synth.replace("**", "__probe__/sub").replace("*", "__probe__").replace("?", "x")
            _add_probe(synth)
            continue
        _add_probe(g_norm)
        if cwd:
            try:
                cand_abs = os.path.join(os.path.realpath(cwd), g_norm)
                if os.path.isdir(cand_abs):
                    _add_probe(f"{g_norm}/__probe__.dat")
                    _add_probe(f"{g_norm}/__probe__/nested.dat")
            except OSError:
                pass
    return tuple(probes)


def _search_filter_excludes_all_vault_paths(
    search_filter: _VaultSearchFilter | None,
    vault_globs: tuple[str, ...],
    cwd: str,
    *,
    raw_dir_target: str = ".",
) -> bool:
    """Return True if search_filter provably matches zero existing vault targets under cwd."""
    if search_filter is None or not vault_globs or not cwd:
        return False
    has_any_constraint = bool(
        search_filter.include_globs
        or search_filter.exclude_globs
        or search_filter.exclude_dir_names
        or search_filter.exclude_path_globs
        or search_filter.find_prune_path_globs
        or search_filter.find_negated_path_globs
        or search_filter.find_include_path_globs
        or search_filter.python_path_exclusions
        or search_filter.ordered_rg_globs
    )
    if not has_any_constraint:
        return False
    try:
        if not os.path.isdir(os.path.realpath(cwd)):
            return False
    except OSError:
        return False

    vault_files, vault_dirs, truncated = collect_existing_vault_entries(vault_globs, cwd)

    def _negated_find_excludes(rel_path: str, is_dir: bool) -> bool:
        if not search_filter.find_negated_path_globs:
            return False

        def _matches_any(target: str) -> bool:
            return any(
                _find_negated_path_matches_single(
                    pat,
                    target,
                    case_insensitive=ci,
                    raw_dir_target=raw_dir_target,
                )
                for pat, ci in search_filter.find_negated_path_globs
            )

        if not _matches_any(rel_path):
            return False
        if is_dir:
            return _matches_any(f"{rel_path}/__probe__") and _matches_any(
                f"{rel_path}/__probe__/nested.dat"
            )
        return True

    def _python_excl_excludes(rel_path: str, is_dir: bool) -> bool:
        if not search_filter.python_path_exclusions:
            return False
        if not any(
            _python_exclusion_matches_path(exc, rel_path, is_dir=is_dir, cwd=cwd)
            for exc in search_filter.python_path_exclusions
        ):
            return False
        if is_dir:
            return any(
                _python_exclusion_matches_path(
                    exc, f"{rel_path}/__probe__.dat", is_dir=False, cwd=cwd
                )
                for exc in search_filter.python_path_exclusions
            ) and any(
                _python_exclusion_matches_path(
                    exc, f"{rel_path}/__probe__/nested.dat", is_dir=False, cwd=cwd
                )
                for exc in search_filter.python_path_exclusions
            )
        return True

    def _excluded_by_dir_or_path(rel_path: str, is_dir: bool) -> bool:
        if any(
            _dir_name_excludes_entry(pat, rel_path, is_dir=is_dir)
            for pat in search_filter.exclude_dir_names
        ):
            return True
        if any(
            _path_glob_excludes_entry(pat, rel_path, is_dir=is_dir, find_path_mode=False)
            for pat in search_filter.exclude_path_globs
        ):
            return True
        if any(
            _path_glob_excludes_entry(
                pat,
                rel_path,
                is_dir=is_dir,
                find_path_mode=True,
                raw_dir_target=raw_dir_target,
            )
            for pat in search_filter.find_prune_path_globs
        ):
            return True
        if _negated_find_excludes(rel_path, is_dir):
            return True
        return _python_excl_excludes(rel_path, is_dir)

    def _eval_rg_ordered(rel_path: str, is_dir: bool) -> tuple[bool, bool]:
        has_pos = any(not is_exc for is_exc, _ in search_filter.ordered_rg_globs)
        excluded = False
        included = not has_pos
        for is_exc, pat in search_filter.ordered_rg_globs:
            if is_exc:
                if _path_glob_excludes_entry(pat, rel_path, is_dir=is_dir, find_path_mode=False):
                    excluded = True
                    included = False
            else:
                if not is_dir and _glob_matches_file_path(pat, rel_path, find_path_mode=False):
                    included = True
                    excluded = False
        return excluded, included

    def _dir_is_excluded(d: str) -> bool:
        if _excluded_by_dir_or_path(d, True):
            return True
        if search_filter.ordered_rg_globs:
            exc, _ = _eval_rg_ordered(d, True)
            if exc:
                return True
        return False

    def _file_is_excluded(f: str) -> bool:
        if _excluded_by_dir_or_path(f, False):
            return True
        if any(_glob_matches_file_path(pat, f) for pat in search_filter.exclude_globs):
            return True
        if search_filter.ordered_rg_globs:
            exc, _ = _eval_rg_ordered(f, False)
            if exc:
                return True
        return False

    uses_path_predicate_exclusion = bool(
        search_filter.find_prune_path_globs
        or search_filter.find_negated_path_globs
        or search_filter.python_path_exclusions
    )

    def _predicate_exclusions_cover_all_globs() -> bool:
        if not uses_path_predicate_exclusion:
            return True
        for probe in _vault_glob_probe_paths(vault_globs, cwd=cwd):
            if not _file_is_excluded(probe):
                return False
        for d in vault_dirs:
            if not _file_is_excluded(f"{d}/__probe__.dat") or not _file_is_excluded(
                f"{d}/__probe__/nested.dat"
            ):
                return False
        return True

    if truncated:
        # Fail closed on file-extension filters when disk walk was truncated;
        # only allow if all top-level vault directories are explicitly excluded and no unanchored glob exists.
        has_unanchored = any(
            g.replace("\\", "/").strip().lstrip("./").startswith(("**", "*", "?", "["))
            for g in vault_globs
        )
        if has_unanchored or not vault_dirs:
            return False
        return all(_dir_is_excluded(d) for d in vault_dirs) and _predicate_exclusions_cover_all_globs()

    rem_files = [f for f in vault_files if not _file_is_excluded(f)]
    rem_dirs = [d for d in vault_dirs if not _dir_is_excluded(d)]

    has_explicit_exclusion = bool(
        search_filter.exclude_dir_names
        or search_filter.exclude_path_globs
        or search_filter.find_prune_path_globs
        or search_filter.find_negated_path_globs
        or search_filter.python_path_exclusions
        or search_filter.exclude_globs
        or any(is_exc for is_exc, _ in search_filter.ordered_rg_globs)
    )
    if has_explicit_exclusion:
        if vault_files and not rem_files and _predicate_exclusions_cover_all_globs():
            return True
        if not vault_files and vault_dirs and not rem_dirs and _predicate_exclusions_cover_all_globs():
            return True

    if search_filter.has_unbounded_branch:
        return False

    has_positive_rg = any(not is_exc for is_exc, _ in search_filter.ordered_rg_globs)
    has_include = bool(
        search_filter.include_globs or search_filter.find_include_path_globs or has_positive_rg
    )
    if not has_include:
        return False

    for f in rem_files:
        if search_filter.include_globs and any(
            _glob_matches_file_path(pat, f, find_path_mode=False)
            for pat in search_filter.include_globs
        ):
            return False
        if search_filter.find_include_path_globs and any(
            _glob_matches_file_path(pat, f, find_path_mode=True)
            for pat in search_filter.find_include_path_globs
        ):
            return False
        if has_positive_rg:
            _, inc = _eval_rg_ordered(f, False)
            if inc:
                return False
    return True


def _split_find_or_branches(tokens: list[str]) -> list[list[str]]:
    """Split a find expression slice on top-level -o / -or operators, ignoring -exec bodies."""
    branches: list[list[str]] = []
    cur: list[str] = []
    depth = 0
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok in ("-exec", "-execdir", "-ok", "-okdir"):
            cur.append(tok)
            i += 1
            while i < n:
                cur.append(tokens[i])
                if tokens[i] in (";", "+"):
                    i += 1
                    break
                i += 1
            continue
        if tok == "(":
            depth += 1
            cur.append(tok)
            i += 1
            continue
        if tok == ")" and depth > 0:
            depth -= 1
            cur.append(tok)
            i += 1
            continue
        if depth == 0 and tok in ("-o", "-or"):
            branches.append(cur)
            cur = []
            i += 1
            continue
        if tok in _FIND_VALUE_FLAGS and i + 1 < n:
            cur.append(tok)
            cur.append(tokens[i + 1])
            i += 2
            continue
        cur.append(tok)
        i += 1
    if cur or branches:
        branches.append(cur)
    return branches


def _parse_find_prune_atom(
    expr: list[str],
    start_i: int,
    end_i: int,
    expr_tok_offset: int,
) -> tuple[bool, bool, list[str], list[str], list[int]]:
    """Parse a single conjunction inside a leading find -prune guard."""
    type_d = False
    path_globs: list[str] = []
    name_globs: list[str] = []
    skips: list[int] = []
    k = start_i
    while k < end_i:
        tok = expr[k]
        if tok in ("-a", "-and"):
            k += 1
            continue
        if tok == "-type" and k + 1 < end_i:
            if expr[k + 1] != "d":
                return False, False, [], [], []
            type_d = True
            k += 2
            continue
        if tok in ("-path", "-ipath", "-wholename", "-iwholename") and k + 1 < end_i:
            path_globs.append(expr[k + 1])
            skips.append(expr_tok_offset + k + 1)
            k += 2
            continue
        if tok in ("-name", "-iname") and k + 1 < end_i:
            name_globs.append(expr[k + 1])
            skips.append(expr_tok_offset + k + 1)
            k += 2
            continue
        return False, False, [], [], []
    return bool(path_globs or name_globs), type_d, path_globs, name_globs, skips


def _extract_find_branch_includes(tokens_slice: list[str]) -> tuple[list[str], list[str], bool]:
    """Extract positive (-name / -path) include constraints across find OR/AND branches."""
    if not tokens_slice:
        return [], [], False
    or_branches = _split_find_or_branches(tokens_slice)
    if len(or_branches) > 1:
        all_names: list[str] = []
        all_paths: list[str] = []
        for sub in or_branches:
            sub_names, sub_paths, sub_bounded = _extract_find_branch_includes(sub)
            if not sub_bounded:
                return [], [], False
            all_names.extend(sub_names)
            all_paths.extend(sub_paths)
        return all_names, all_paths, True

    branch = or_branches[0]
    names: list[str] = []
    paths: list[str] = []
    bounded = False
    negated = False
    i = 0
    n = len(branch)
    while i < n:
        tok = branch[i]
        if tok in ("!", "-not"):
            negated = not negated
            i += 1
            continue
        if tok in ("-a", "-and"):
            negated = False
            i += 1
            continue
        if tok in ("-exec", "-execdir", "-ok", "-okdir"):
            i += 1
            while i < n:
                if branch[i] in (";", "+"):
                    i += 1
                    break
                i += 1
            negated = False
            continue
        if tok == "(":
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                if branch[j] in ("-exec", "-execdir", "-ok", "-okdir"):
                    j += 1
                    while j < n and branch[j] not in (";", "+"):
                        j += 1
                    j += 1
                    continue
                if branch[j] == "(":
                    depth += 1
                elif branch[j] == ")":
                    depth -= 1
                j += 1
            inner = branch[i + 1 : j - 1] if depth == 0 else []
            if not negated and inner:
                sub_names, sub_paths, sub_bounded = _extract_find_branch_includes(inner)
                if sub_bounded:
                    names.extend(sub_names)
                    paths.extend(sub_paths)
                    bounded = True
            i = j
            negated = False
            continue
        if tok in ("-name", "-iname") and i + 1 < n:
            if not negated:
                names.append(branch[i + 1])
                bounded = True
            i += 2
            negated = False
            continue
        if tok in ("-path", "-ipath", "-wholename", "-iwholename") and i + 1 < n:
            if not negated:
                paths.append(branch[i + 1])
                bounded = True
            i += 2
            negated = False
            continue
        if tok in _FIND_VALUE_FLAGS and i + 1 < n:
            i += 2
            negated = False
            continue
        i += 1
        negated = False
    return names, paths, bounded


def _extract_find_top_level_negated_path_exclusions(
    tokens_slice: list[str],
    tok_offset: int,
) -> tuple[list[tuple[str, bool]], list[int]]:
    """Extract top-level (-not / !) (-path / -wholename / -ipath / -iwholename) exclusions.

    Rejects expressions containing any top-level -o / -or disjunction, comma operator, or
    unbalanced parentheses, and stops before any side-effect / output / exec action flag.
    """
    if not tokens_slice:
        return [], []
    if len(_split_find_or_branches(tokens_slice)) > 1:
        return [], []

    n = len(tokens_slice)
    depth = 0
    scan_i = 0
    while scan_i < n:
        t = tokens_slice[scan_i]
        if t in ("-exec", "-execdir", "-ok", "-okdir"):
            scan_i += 1
            while scan_i < n and tokens_slice[scan_i] not in (";", "+"):
                scan_i += 1
            scan_i += 1
            continue
        if t == "(":
            depth += 1
            scan_i += 1
            continue
        if t == ")":
            depth -= 1
            if depth < 0:
                return [], []
            scan_i += 1
            continue
        if depth == 0 and t == ",":
            return [], []
        if t in _FIND_VALUE_FLAGS and scan_i + 1 < n:
            scan_i += 2
            continue
        scan_i += 1
    if depth != 0:
        return [], []

    negated_globs: list[tuple[str, bool]] = []
    skips: list[int] = []
    negated = False
    i = 0
    while i < n:
        tok = tokens_slice[i]
        if tok in _FIND_ACTION_FLAGS or tok in ("-quit", "-prune", ","):
            break
        if tok == "(":
            g_depth = 1
            j = i + 1
            has_action = False
            while j < n and g_depth > 0:
                gt = tokens_slice[j]
                if gt in _FIND_ACTION_FLAGS or gt in ("-quit", "-prune", ","):
                    has_action = True
                    break
                if gt == "(":
                    g_depth += 1
                elif gt == ")":
                    g_depth -= 1
                elif gt in _FIND_VALUE_FLAGS and j + 1 < n:
                    j += 2
                    continue
                j += 1
            if has_action or g_depth != 0:
                break
            i = j
            negated = False
            continue
        if tok in ("!", "-not"):
            negated = not negated
            i += 1
            continue
        if tok in ("-a", "-and"):
            negated = False
            i += 1
            continue
        if tok in ("-path", "-wholename", "-ipath", "-iwholename") and i + 1 < n:
            if negated:
                negated_globs.append(
                    (tokens_slice[i + 1], tok in ("-ipath", "-iwholename"))
                )
                skips.append(tok_offset + i + 1)
            i += 2
            negated = False
            continue
        if tok in _FIND_VALUE_FLAGS and i + 1 < n:
            i += 2
            negated = False
            continue
        i += 1
        negated = False

    return negated_globs, skips


def _parse_find_search_filter(
    expr: list[str],
    expr_tok_offset: int,
) -> tuple[_VaultSearchFilter | None, frozenset[int]]:
    """Parse leading -prune -o exclusions, top-level negated path exclusions, and positive includes."""
    if not expr:
        return None, frozenset()

    prune_path_globs: list[str] = []
    exclude_dir_names: list[str] = []
    exclude_path_globs: list[str] = []
    skip_indices: set[int] = set()

    idx = 0
    n = len(expr)
    while idx < n:
        if expr[idx] == "(":
            depth = 1
            j = idx + 1
            while j < n and depth > 0:
                if expr[j] == "(":
                    depth += 1
                elif expr[j] == ")":
                    depth -= 1
                j += 1
            if depth != 0:
                break
            close_i = j - 1
            k = close_i + 1
            if k < n and expr[k] in ("-a", "-and"):
                k += 1
            if k + 1 >= n or expr[k] != "-prune" or expr[k + 1] not in ("-o", "-or"):
                break
            # Split interior on -o / -or
            seg_starts: list[tuple[int, int]] = []
            seg_s = idx + 1
            m = idx + 1
            valid_group = True
            while m < close_i:
                t = expr[m]
                if t in ("(", ")", "!", "-not") or t in _FIND_ACTION_FLAGS:
                    valid_group = False
                    break
                if t in ("-o", "-or"):
                    seg_starts.append((seg_s, m))
                    seg_s = m + 1
                    m += 1
                    continue
                if t in _FIND_VALUE_FLAGS and m + 1 < close_i:
                    m += 2
                    continue
                m += 1
            seg_starts.append((seg_s, close_i))
            if not valid_group or not seg_starts:
                break
            group_paths: list[str] = []
            group_dirs: list[str] = []
            group_exc_paths: list[str] = []
            group_skips: list[int] = []
            for s_i, e_i in seg_starts:
                ok, type_d, p_globs, n_globs, skips = _parse_find_prune_atom(
                    expr, s_i, e_i, expr_tok_offset
                )
                if not ok:
                    valid_group = False
                    break
                group_paths.extend(p_globs)
                for ng in n_globs:
                    group_dirs.append(ng)
                    if not type_d:
                        group_exc_paths.append(ng)
                group_skips.extend(skips)
            if not valid_group:
                break
            prune_path_globs.extend(group_paths)
            exclude_dir_names.extend(group_dirs)
            exclude_path_globs.extend(group_exc_paths)
            skip_indices.update(group_skips)
            idx = k + 2
            continue

        # Flat leading prune guard: <predicates> -prune -o ...
        p_i = idx
        found_prune = -1
        while p_i < n:
            t = expr[p_i]
            if t == "-prune":
                found_prune = p_i
                break
            if t in ("(", ")", "!", "-not", "-o", "-or") or t in _FIND_ACTION_FLAGS:
                break
            if t in _FIND_VALUE_FLAGS and p_i + 1 < n:
                p_i += 2
                continue
            p_i += 1
        if found_prune == -1 or found_prune + 1 >= n or expr[found_prune + 1] not in ("-o", "-or"):
            break
        ok, type_d, p_globs, n_globs, skips = _parse_find_prune_atom(
            expr, idx, found_prune, expr_tok_offset
        )
        if not ok:
            break
        prune_path_globs.extend(p_globs)
        for ng in n_globs:
            exclude_dir_names.append(ng)
            if not type_d:
                exclude_path_globs.append(ng)
        skip_indices.update(skips)
        idx = found_prune + 2

    rem = expr[idx:]
    neg_path_globs, neg_skips = _extract_find_top_level_negated_path_exclusions(
        rem, expr_tok_offset + idx
    )
    skip_indices.update(neg_skips)
    inc_names, inc_paths, rem_bounded = _extract_find_branch_includes(rem)
    sf = _VaultSearchFilter(
        include_globs=tuple(inc_names),
        exclude_dir_names=tuple(exclude_dir_names),
        exclude_path_globs=tuple(exclude_path_globs),
        find_prune_path_globs=tuple(prune_path_globs),
        find_negated_path_globs=tuple(neg_path_globs),
        find_include_path_globs=tuple(inc_paths),
        has_unbounded_branch=not rem_bounded,
    )
    return sf, frozenset(skip_indices)


def _has_short_flag_char(token: str, chars: str) -> bool:
    """Return True if token is a single-dash short option cluster containing any char in chars."""
    return (
        len(token) >= 2
        and token[0] == "-"
        and not token.startswith("--")
        and any(ch in token[1:] for ch in chars)
    )


def _extract_recursive_shell_dir_targets(
    cmd_base: str,
    tokens: list[str],
    base_cwd: str,
    *,
    has_stdin_pipe: bool = False,
) -> tuple[list[_RecursiveDirTarget], frozenset[int]]:
    """Extract (recursive_dir_targets, skip_token_indices) for recursive/bulk shell commands."""
    args = tokens[1:]

    if cmd_base == "find":
        paths: list[str] = []
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "-f" and i + 1 < len(args):
                paths.append(args[i + 1])
                i += 2
                continue
            if tok in ("-H", "-L", "-P", "-E", "-X", "-d", "-s", "-x"):
                i += 1
                continue
            if tok == "-D" and i + 1 < len(args):
                i += 2
                continue
            if tok.startswith("-O"):
                i += 1
                continue
            if tok in ("(", ")", "!", ",") or tok.startswith("-"):
                break
            paths.append(tok)
            i += 1
        if not paths:
            paths = ["."]
        find_filter, skip_idxs = _parse_find_search_filter(args[i:], 1 + i)
        return (
            [_RecursiveDirTarget(p, base_cwd, True, find_filter, raw_dir_target=p) for p in paths],
            skip_idxs,
        )

    if cmd_base == "tar":
        if not args:
            return [], frozenset()
        tar_cwd = base_cwd
        is_archive_read = False
        sources: list[tuple[str, str]] = []
        i = 0
        if not args[0].startswith("-"):
            legacy = args[0]
            if any(ch in "crud" for ch in legacy) and not any(ch in "xt" for ch in legacy):
                is_archive_read = True
            i = 1
            for ch in legacy:
                if ch == "C" and i < len(args):
                    tar_cwd = _resolve_dir_step(tar_cwd, args[i])
                    i += 1
                elif ch in "fTXbVIKNLF" and i < len(args):
                    i += 1

        after_dd = False
        while i < len(args):
            tok = args[i]
            if not after_dd and tok == "--":
                after_dd = True
                i += 1
                continue
            if not after_dd and tok.startswith("-"):
                if tok in ("--create", "--append", "--update", "--diff", "--compare"):
                    is_archive_read = True
                    i += 1
                    continue
                if tok in ("--extract", "--get", "--list"):
                    is_archive_read = False
                    i += 1
                    continue
                if tok in ("--directory", "-C") and i + 1 < len(args):
                    tar_cwd = _resolve_dir_step(tar_cwd, args[i + 1])
                    i += 2
                    continue
                if tok.startswith("--directory="):
                    tar_cwd = _resolve_dir_step(tar_cwd, tok.split("=", 1)[1])
                    i += 1
                    continue
                if (
                    tok
                    in (
                        "--file",
                        "--files-from",
                        "--exclude-from",
                        "--exclude",
                        "--add-file",
                        "--use-compress-program",
                        "--label",
                        "--blocking-factor",
                    )
                    and i + 1 < len(args)
                ):
                    i += 2
                    continue
                if tok.startswith("--"):
                    i += 1
                    continue
                short = tok[1:]
                for j, ch in enumerate(short):
                    if ch in "crud":
                        is_archive_read = True
                    elif ch in "xt":
                        is_archive_read = False
                    elif ch == "C":
                        attached = short[j + 1 :]
                        if attached:
                            tar_cwd = _resolve_dir_step(tar_cwd, attached)
                        elif i + 1 < len(args):
                            tar_cwd = _resolve_dir_step(tar_cwd, args[i + 1])
                            i += 1
                        break
                    elif ch in "fTXbVIKNLF":
                        if not short[j + 1 :] and i + 1 < len(args):
                            i += 1
                        break
                i += 1
                continue
            sources.append((tok, tar_cwd))
            i += 1
        return (
            [_RecursiveDirTarget(src, eff_d, True) for src, eff_d in sources]
            if is_archive_read
            else []
        ), frozenset()

    if cmd_base == "cp":
        is_recursive = False
        has_target_dir = False
        pos: list[str] = []
        after_dd = False
        i = 0
        while i < len(args):
            tok = args[i]
            if not after_dd and tok == "--":
                after_dd = True
                i += 1
                continue
            if not after_dd and tok.startswith("-"):
                if tok in ("--recursive", "--archive") or _has_short_flag_char(tok, "rRa"):
                    is_recursive = True
                if tok in ("-t", "--target-directory") and i + 1 < len(args):
                    has_target_dir = True
                    i += 2
                    continue
                if tok.startswith("--target-directory="):
                    has_target_dir = True
                    i += 1
                    continue
                if tok in ("-S", "--suffix") and i + 1 < len(args):
                    i += 2
                    continue
                i += 1
                continue
            pos.append(tok)
            i += 1
        if not is_recursive or not pos:
            return [], frozenset()
        cp_sources = pos if has_target_dir else pos[:-1]
        return [_RecursiveDirTarget(src, base_cwd, True) for src in cp_sources], frozenset()

    if cmd_base == "rsync":
        rsync_val_flags = frozenset(
            {
                "-e",
                "--rsh",
                "--exclude",
                "--include",
                "--exclude-from",
                "--include-from",
                "--filter",
                "-f",
                "--chmod",
                "--chown",
                "--compare-dest",
                "--copy-dest",
                "--link-dest",
                "--log-file",
                "--out-format",
                "--port",
                "--temp-dir",
                "-T",
                "--backup-dir",
                "--suffix",
                "--bwlimit",
                "--max-size",
                "--min-size",
                "--files-from",
            }
        )
        pos = []
        after_dd = False
        i = 0
        while i < len(args):
            tok = args[i]
            if not after_dd and tok == "--":
                after_dd = True
                i += 1
                continue
            if not after_dd and tok.startswith("-"):
                if tok in rsync_val_flags and i + 1 < len(args):
                    i += 2
                    continue
                i += 1
                continue
            pos.append(tok)
            i += 1
        if len(pos) < 2:
            return [], frozenset()
        out_rsync: list[_RecursiveDirTarget] = []
        for src in pos[:-1]:
            colon_idx = src.find(":")
            slash_idx = src.find("/")
            if colon_idx != -1 and (slash_idx == -1 or colon_idx < slash_idx):
                continue
            out_rsync.append(_RecursiveDirTarget(src, base_cwd, True))
        return out_rsync, frozenset()

    if cmd_base == "zip":
        zip_val_flags = frozenset(
            {"-b", "-n", "-t", "-tt", "-x", "-i", "-P", "-O", "-I", "--exclude", "--include"}
        )
        pos = []
        after_dd = False
        i = 0
        while i < len(args):
            tok = args[i]
            if not after_dd and tok == "--":
                after_dd = True
                i += 1
                continue
            if not after_dd and tok.startswith("-"):
                if tok in zip_val_flags and i + 1 < len(args):
                    i += 2
                    continue
                i += 1
                continue
            pos.append(tok)
            i += 1
        if len(pos) < 2:
            return [], frozenset()
        return [_RecursiveDirTarget(src, base_cwd, True) for src in pos[1:]], frozenset()

    if cmd_base in ("7z", "7za", "7zz"):
        pos = [t for t in args if not t.startswith("-")]
        if len(pos) < 2 or pos[0] not in ("a", "u"):
            return [], frozenset()
        if len(pos) == 2:
            return [_RecursiveDirTarget(".", base_cwd, True)], frozenset()
        return [_RecursiveDirTarget(src, base_cwd, True) for src in pos[2:]], frozenset()

    if cmd_base in ("rg", "ag", "ack"):
        rg_val_flags = frozenset(
            {
                "-e",
                "--regexp",
                "-f",
                "--file",
                "-g",
                "--glob",
                "--iglob",
                "-t",
                "--type",
                "-T",
                "--type-not",
                "--type-add",
                "--type-clear",
                "-A",
                "-B",
                "-C",
                "-m",
                "--max-count",
                "--max-depth",
                "-d",
                "-j",
                "--threads",
                "-r",
                "--replace",
                "--color",
                "--colors",
                "--encoding",
                "-E",
                "--engine",
                "--ignore-file",
                "--ignore",
                "--ignore-dir",
                "--ignore-directory",
                "--max-columns",
                "--max-filesize",
                "--sort",
                "--sortr",
                "-G",
                "--file-search-regex",
            }
        )
        has_pattern_flag = False
        ordered_rg_globs: list[tuple[bool, str]] = []
        type_includes: list[str] = []
        type_excludes: list[str] = []
        exclude_dir_names: list[str] = []
        exclude_path_globs: list[str] = []
        extra_include_globs: list[str] = []
        types_mutated = False
        skip_indices: set[int] = set()
        pos = []
        after_dd = False
        i = 0
        while i < len(args):
            tok = args[i]
            if not after_dd and tok == "--":
                after_dd = True
                i += 1
                continue
            if not after_dd and tok.startswith("-"):
                if (
                    tok in ("-e", "--regexp", "-f", "--file", "--files")
                    or tok.startswith(("--regexp=", "--file="))
                    or (not tok.startswith("--") and tok.startswith(("-e", "-f")) and len(tok) > 2)
                    or (cmd_base == "ack" and tok == "-f")
                ):
                    has_pattern_flag = True
                if tok in ("--type-add", "--type-clear") or tok.startswith(
                    ("--type-add=", "--type-clear=")
                ):
                    types_mutated = True

                # Extract ripgrep globs (-g / --glob / --iglob)
                if tok in ("-g", "--glob", "--iglob") and i + 1 < len(args):
                    gval = args[i + 1].strip()
                    if gval.startswith("!"):
                        ordered_rg_globs.append((True, gval[1:]))
                        skip_indices.add(1 + i + 1)
                    elif gval:
                        ordered_rg_globs.append((False, gval))
                    i += 2
                    continue
                if tok.startswith(("--glob=", "--iglob=")):
                    gval = tok.split("=", 1)[1].strip()
                    if gval.startswith("!"):
                        ordered_rg_globs.append((True, gval[1:]))
                        skip_indices.add(1 + i)
                    elif gval:
                        ordered_rg_globs.append((False, gval))
                    i += 1
                    continue
                if not tok.startswith("--") and tok.startswith("-g") and len(tok) > 2:
                    gval = tok[2:].strip()
                    if gval.startswith("!"):
                        ordered_rg_globs.append((True, gval[1:]))
                        skip_indices.add(1 + i)
                    elif gval:
                        ordered_rg_globs.append((False, gval))
                    i += 1
                    continue

                # Extract type filters (-t / --type / -T / --type-not)
                if tok in ("-t", "--type") and i + 1 < len(args):
                    tval = args[i + 1].strip().lower()
                    if cmd_base == "ack" and tval.startswith("no") and len(tval) > 2:
                        type_excludes.append(tval[2:])
                    elif tval:
                        type_includes.append(tval)
                    i += 2
                    continue
                if tok.startswith("--type="):
                    tval = tok.split("=", 1)[1].strip().lower()
                    if cmd_base == "ack" and tval.startswith("no") and len(tval) > 2:
                        type_excludes.append(tval[2:])
                    elif tval:
                        type_includes.append(tval)
                    i += 1
                    continue
                if not tok.startswith("--") and tok.startswith("-t") and len(tok) > 2:
                    type_includes.append(tok[2:].strip().lower())
                    i += 1
                    continue
                if tok in ("-T", "--type-not") and i + 1 < len(args):
                    type_excludes.append(args[i + 1].strip().lower())
                    i += 2
                    continue
                if tok.startswith("--type-not="):
                    type_excludes.append(tok.split("=", 1)[1].strip().lower())
                    i += 1
                    continue
                if not tok.startswith("--") and tok.startswith("-T") and len(tok) > 2:
                    type_excludes.append(tok[2:].strip().lower())
                    i += 1
                    continue

                # Extract ag/ack ignore flags (--ignore / --ignore-dir / --ignore-directory)
                if tok in ("--ignore-dir", "--ignore-directory") and i + 1 < len(args):
                    exclude_dir_names.append(args[i + 1].strip())
                    skip_indices.add(1 + i + 1)
                    i += 2
                    continue
                if tok.startswith(("--ignore-dir=", "--ignore-directory=")):
                    raw_ig = tok.split("=", 1)[1].strip()
                    if raw_ig.startswith("is:"):
                        raw_ig = raw_ig[3:]
                    exclude_dir_names.append(raw_ig)
                    skip_indices.add(1 + i)
                    i += 1
                    continue
                if tok == "--ignore" and i + 1 < len(args):
                    exclude_path_globs.append(args[i + 1].strip())
                    skip_indices.add(1 + i + 1)
                    i += 2
                    continue
                if tok.startswith("--ignore="):
                    exclude_path_globs.append(tok.split("=", 1)[1].strip())
                    skip_indices.add(1 + i)
                    i += 1
                    continue

                # ag/ack shorthand language flags (--python, --js, --nocsv, etc.)
                if cmd_base in ("ag", "ack") and tok.startswith("--") and "=" not in tok:
                    lang_key = tok[2:].lower()
                    if lang_key in _RIPGREP_TYPE_GLOBS:
                        type_includes.append(lang_key)
                    elif lang_key.startswith("no") and lang_key[2:] in _RIPGREP_TYPE_GLOBS:
                        type_excludes.append(lang_key[2:])

                # ag -G '\.py$' simple extension regex
                if cmd_base == "ag" and tok in ("-G", "--file-search-regex") and i + 1 < len(args):
                    rx_m = re.fullmatch(r"\\\.([A-Za-z0-9]+)\$", args[i + 1].strip())
                    if rx_m:
                        extra_include_globs.append(f"*.{rx_m.group(1)}")
                    i += 2
                    continue

                if tok in rg_val_flags and i + 1 < len(args):
                    if cmd_base == "ack" and tok == "-f":
                        i += 1
                        continue
                    i += 2
                    continue
                i += 1
                continue
            pos.append(tok)
            i += 1

        search_paths = pos if has_pattern_flag else pos[1:]
        if not search_paths:
            if has_stdin_pipe:
                return [], frozenset(skip_indices)
            search_paths = ["."]

        include_globs_list: list[str] = list(extra_include_globs)
        exclude_globs_list: list[str] = []
        has_unbounded = False
        if type_includes:
            if types_mutated:
                has_unbounded = True
            else:
                for tname in type_includes:
                    mapped = _RIPGREP_TYPE_GLOBS.get(tname)
                    if mapped is None:
                        has_unbounded = True
                    else:
                        include_globs_list.extend(mapped)
        if type_excludes and not types_mutated:
            for tname in type_excludes:
                mapped = _RIPGREP_TYPE_GLOBS.get(tname)
                if mapped is not None:
                    exclude_globs_list.extend(mapped)

        rg_filter: _VaultSearchFilter | None = None
        if (
            include_globs_list
            or exclude_globs_list
            or exclude_dir_names
            or exclude_path_globs
            or ordered_rg_globs
            or has_unbounded
        ):
            rg_filter = _VaultSearchFilter(
                include_globs=tuple(include_globs_list),
                exclude_globs=tuple(exclude_globs_list),
                exclude_dir_names=tuple(exclude_dir_names),
                exclude_path_globs=tuple(exclude_path_globs),
                ordered_rg_globs=tuple(ordered_rg_globs),
                has_unbounded_branch=has_unbounded,
            )
        return (
            [_RecursiveDirTarget(p, base_cwd, True, rg_filter) for p in search_paths],
            frozenset(skip_indices),
        )

    if cmd_base in ("grep", "egrep", "fgrep", "ggrep"):
        grep_val_flags = frozenset(
            {
                "-e",
                "--regexp",
                "-f",
                "--file",
                "-m",
                "--max-count",
                "-A",
                "-B",
                "-C",
                "--include",
                "--exclude",
                "--exclude-dir",
                "--exclude-from",
                "--label",
                "-D",
                "--devices",
                "-d",
                "--directories",
                "--binary-files",
                "--color",
            }
        )
        is_recursive = False
        has_pattern_flag = False
        include_globs_grep: list[str] = []
        exclude_globs_grep: list[str] = []
        exclude_dirs_grep: list[str] = []
        skip_indices = set()
        pos = []
        after_dd = False
        i = 0
        while i < len(args):
            tok = args[i]
            if not after_dd and tok == "--":
                after_dd = True
                i += 1
                continue
            if not after_dd and tok.startswith("-"):
                if (
                    tok in ("--recursive", "--dereference-recursive", "--directories=recurse")
                    or _has_short_flag_char(tok, "rR")
                ):
                    is_recursive = True
                if tok in ("-d", "--directories") and i + 1 < len(args) and args[i + 1] == "recurse":
                    is_recursive = True
                if (
                    tok in ("-e", "--regexp", "-f", "--file")
                    or tok.startswith(("--regexp=", "--file="))
                    or (not tok.startswith("--") and tok.startswith(("-e", "-f")) and len(tok) > 2)
                ):
                    has_pattern_flag = True
                if tok == "--include" and i + 1 < len(args):
                    include_globs_grep.append(args[i + 1].strip())
                    i += 2
                    continue
                if tok.startswith("--include="):
                    include_globs_grep.append(tok.split("=", 1)[1].strip())
                    i += 1
                    continue
                if tok == "--exclude" and i + 1 < len(args):
                    exclude_globs_grep.append(args[i + 1].strip())
                    skip_indices.add(1 + i + 1)
                    i += 2
                    continue
                if tok.startswith("--exclude="):
                    exclude_globs_grep.append(tok.split("=", 1)[1].strip())
                    skip_indices.add(1 + i)
                    i += 1
                    continue
                if tok == "--exclude-dir" and i + 1 < len(args):
                    exclude_dirs_grep.append(args[i + 1].strip())
                    skip_indices.add(1 + i + 1)
                    i += 2
                    continue
                if tok.startswith("--exclude-dir="):
                    exclude_dirs_grep.append(tok.split("=", 1)[1].strip())
                    skip_indices.add(1 + i)
                    i += 1
                    continue
                if tok in grep_val_flags and i + 1 < len(args):
                    i += 2
                    continue
                i += 1
                continue
            pos.append(tok)
            i += 1
        if not is_recursive:
            return [], frozenset()
        search_paths = pos if has_pattern_flag else pos[1:]
        if not search_paths:
            search_paths = ["."]
        grep_filter: _VaultSearchFilter | None = None
        if include_globs_grep or exclude_globs_grep or exclude_dirs_grep:
            grep_filter = _VaultSearchFilter(
                include_globs=tuple(include_globs_grep),
                exclude_globs=tuple(exclude_globs_grep),
                exclude_dir_names=tuple(exclude_dirs_grep),
            )
        return (
            [_RecursiveDirTarget(p, base_cwd, True, grep_filter) for p in search_paths],
            frozenset(skip_indices),
        )

    if cmd_base in ("fd", "fdfind"):
        fd_val_flags = frozenset(
            {
                "-d",
                "--max-depth",
                "--min-depth",
                "--exact-depth",
                "-t",
                "--type",
                "-e",
                "--extension",
                "-E",
                "--exclude",
                "-c",
                "--color",
                "-j",
                "--threads",
                "-S",
                "--size",
                "--changed-within",
                "--changed-before",
                "-o",
                "--owner",
                "--path-separator",
                "--max-results",
                "--format",
                "--ignore-file",
                "--and",
            }
        )
        explicit_dirs: list[str] = []
        include_globs_fd: list[str] = []
        exclude_paths_fd: list[str] = []
        skip_indices = set()
        fd_cwd = base_cwd
        pos = []
        after_dd = False
        i = 0
        while i < len(args):
            tok = args[i]
            if not after_dd and tok in ("-x", "--exec", "-X", "--exec-batch"):
                break
            if not after_dd and tok == "--":
                after_dd = True
                i += 1
                continue
            if not after_dd and tok.startswith("-"):
                if tok in ("-e", "--extension") and i + 1 < len(args):
                    ext = args[i + 1].strip().lstrip(".")
                    if ext:
                        include_globs_fd.append(f"*.{ext}")
                    i += 2
                    continue
                if tok.startswith("--extension="):
                    ext = tok.split("=", 1)[1].strip().lstrip(".")
                    if ext:
                        include_globs_fd.append(f"*.{ext}")
                    i += 1
                    continue
                if tok in ("-E", "--exclude") and i + 1 < len(args):
                    exclude_paths_fd.append(args[i + 1].strip())
                    skip_indices.add(1 + i + 1)
                    i += 2
                    continue
                if tok.startswith("--exclude="):
                    exclude_paths_fd.append(tok.split("=", 1)[1].strip())
                    skip_indices.add(1 + i)
                    i += 1
                    continue
                if tok == "--search-path" and i + 1 < len(args):
                    explicit_dirs.append(args[i + 1])
                    i += 2
                    continue
                if tok.startswith("--search-path="):
                    explicit_dirs.append(tok.split("=", 1)[1])
                    i += 1
                    continue
                if tok == "--base-directory" and i + 1 < len(args):
                    fd_cwd = _resolve_dir_step(fd_cwd, args[i + 1])
                    i += 2
                    continue
                if tok.startswith("--base-directory="):
                    fd_cwd = _resolve_dir_step(fd_cwd, tok.split("=", 1)[1])
                    i += 1
                    continue
                if tok in fd_val_flags and i + 1 < len(args):
                    i += 2
                    continue
                i += 1
                continue
            pos.append(tok)
            i += 1
        fd_paths = [*explicit_dirs, *pos[1:]] if len(pos) >= 2 else explicit_dirs
        if not fd_paths:
            fd_paths = ["."]
        fd_filter: _VaultSearchFilter | None = None
        if include_globs_fd or exclude_paths_fd:
            fd_filter = _VaultSearchFilter(
                include_globs=tuple(include_globs_fd),
                exclude_path_globs=tuple(exclude_paths_fd),
            )
        return (
            [_RecursiveDirTarget(p, fd_cwd, True, fd_filter) for p in fd_paths],
            frozenset(skip_indices),
        )

    if cmd_base == "tree":
        tree_val_flags = frozenset(
            {
                "-L",
                "-P",
                "-I",
                "-o",
                "-H",
                "-T",
                "--charset",
                "--filelimit",
                "--timefmt",
                "--sort",
                "--infofile",
            }
        )
        include_globs_tree: list[str] = []
        exclude_dirs_tree: list[str] = []
        exclude_paths_tree: list[str] = []
        skip_indices = set()
        pos = []
        after_dd = False
        i = 0
        while i < len(args):
            tok = args[i]
            if not after_dd and tok == "--":
                after_dd = True
                i += 1
                continue
            if not after_dd and tok.startswith("-"):
                if tok == "-P" and i + 1 < len(args):
                    for part in args[i + 1].split("|"):
                        if part.strip():
                            include_globs_tree.append(part.strip())
                    i += 2
                    continue
                if tok == "-I" and i + 1 < len(args):
                    for part in args[i + 1].split("|"):
                        cleaned_p = part.strip()
                        if cleaned_p:
                            exclude_dirs_tree.append(cleaned_p)
                            exclude_paths_tree.append(cleaned_p)
                    skip_indices.add(1 + i + 1)
                    i += 2
                    continue
                if tok in tree_val_flags and i + 1 < len(args):
                    i += 2
                    continue
                i += 1
                continue
            pos.append(tok)
            i += 1
        if not pos:
            pos = ["."]
        tree_filter: _VaultSearchFilter | None = None
        if include_globs_tree or exclude_dirs_tree or exclude_paths_tree:
            tree_filter = _VaultSearchFilter(
                include_globs=tuple(include_globs_tree),
                exclude_dir_names=tuple(exclude_dirs_tree),
                exclude_path_globs=tuple(exclude_paths_tree),
            )
        return (
            [_RecursiveDirTarget(p, base_cwd, True, tree_filter) for p in pos],
            frozenset(skip_indices),
        )

    if cmd_base == "ls":
        ls_val_flags = frozenset(
            {
                "-T",
                "-w",
                "-I",
                "--hide",
                "--ignore",
                "--sort",
                "--time",
                "--time-style",
                "--format",
                "--color",
                "--block-size",
                "--quoting-style",
            }
        )
        is_recursive = False
        exclude_dirs_ls: list[str] = []
        skip_indices = set()
        pos = []
        after_dd = False
        i = 0
        while i < len(args):
            tok = args[i]
            if not after_dd and tok == "--":
                after_dd = True
                i += 1
                continue
            if not after_dd and tok.startswith("-"):
                if tok == "--recursive" or _has_short_flag_char(tok, "R"):
                    is_recursive = True
                if tok in ("-I", "--ignore", "--hide") and i + 1 < len(args):
                    exclude_dirs_ls.append(args[i + 1].strip())
                    skip_indices.add(1 + i + 1)
                    i += 2
                    continue
                if tok.startswith(("--ignore=", "--hide=")):
                    exclude_dirs_ls.append(tok.split("=", 1)[1].strip())
                    skip_indices.add(1 + i)
                    i += 1
                    continue
                if tok in ls_val_flags and i + 1 < len(args):
                    i += 2
                    continue
                i += 1
                continue
            pos.append(tok)
            i += 1
        if not is_recursive:
            return [], frozenset()
        if not pos:
            pos = ["."]
        ls_filter: _VaultSearchFilter | None = (
            _VaultSearchFilter(exclude_dir_names=tuple(exclude_dirs_ls))
            if exclude_dirs_ls
            else None
        )
        return (
            [_RecursiveDirTarget(p, base_cwd, True, ls_filter) for p in pos],
            frozenset(skip_indices),
        )

    return [], frozenset()


def _inspect_shell_vault_targets(
    command: str,
    initial_cwd: str,
    *,
    workspace_cwd: str = "",
    depth: int = 0,
) -> tuple[list[tuple[str, str, bool]], list[_RecursiveDirTarget]]:
    """Extract (path_candidates, recursive_dir_targets) from a shell command.

    path_candidates: list of (candidate_path_or_glob, effective_cwd, allow_bare_wildcard_glob)
    recursive_dir_targets: list of _RecursiveDirTarget
    """
    if not command.strip() or depth > 2:
        return [], []

    ws_root = workspace_cwd or initial_cwd
    results: list[tuple[str, str, bool]] = []
    seen: set[tuple[str, str, bool]] = set()
    dir_targets: list[_RecursiveDirTarget] = []
    seen_dirs: set[_RecursiveDirTarget] = set()

    def _add(raw: str, eff_cwd: str, allow_bare: bool = False) -> None:
        cleaned = raw.strip().strip("'\"")
        if not cleaned:
            return
        for expanded in _expand_simple_braces(cleaned):
            key = (expanded, eff_cwd, allow_bare)
            if key not in seen:
                seen.add(key)
                results.append(key)

    def _add_dir(
        raw: str,
        eff_cwd: str,
        include_ws_root: bool,
        search_filter: _VaultSearchFilter | None = None,
        raw_dir_target: str = "",
    ) -> None:
        cleaned = raw.strip().strip("'\"")
        if not cleaned:
            return
        for expanded in _expand_simple_braces(cleaned):
            key = _RecursiveDirTarget(
                expanded,
                eff_cwd,
                include_ws_root,
                search_filter,
                raw_dir_target=raw_dir_target or expanded,
            )
            if key not in seen_dirs:
                seen_dirs.add(key)
                dir_targets.append(key)

    def _merge_sub(
        sub_paths: Sequence[tuple[str, str, bool]],
        sub_dirs: Sequence[_RecursiveDirTarget],
    ) -> None:
        for item in sub_paths:
            if item not in seen:
                seen.add(item)
                results.append(item)
        for d_item in sub_dirs:
            if d_item not in seen_dirs:
                seen_dirs.add(d_item)
                dir_targets.append(d_item)

    heredoc_bodies = [m.group(2) for m in _SHELL_HEREDOC_RE.finditer(command)]
    cmd_no_heredocs = _SHELL_HEREDOC_RE.sub("", command)

    cur_cwd = initial_cwd
    prev_cwd = initial_cwd

    for clause in _split_shell_clauses(cmd_no_heredocs):
        stripped_clause = clause.strip()
        if stripped_clause.startswith("(") and stripped_clause.endswith(")"):
            inner = stripped_clause[1:-1].strip()
            sub_p, sub_d = _inspect_shell_vault_targets(
                inner, cur_cwd, workspace_cwd=ws_root, depth=depth + 1
            )
            _merge_sub(sub_p, sub_d)
            continue

        pipe_segs = _split_shell_pipes(stripped_clause)
        for seg_idx, seg in enumerate(pipe_segs):
            raw_tokens = _split_shell_tokens(seg)
            if not raw_tokens:
                continue

            tokens, wrapper_chdir = _strip_shell_wrappers(raw_tokens)
            if not tokens:
                continue

            base_seg_cwd = _resolve_dir_step(cur_cwd, wrapper_chdir) if wrapper_chdir else cur_cwd
            seg_cwd = base_seg_cwd
            cmd_token = tokens[0]
            cmd_base = Path(cmd_token).name

            # Track cd / pushd directory changes across compound clauses.
            if cmd_base in ("cd", "pushd"):
                dest = ""
                for tok in tokens[1:]:
                    if tok in ("-L", "-P", "--"):
                        continue
                    dest = tok
                    break
                if dest == "-":
                    prev_cwd, cur_cwd = cur_cwd, prev_cwd
                elif not dest:
                    prev_cwd, cur_cwd = cur_cwd, os.path.expanduser("~")
                else:
                    _add(dest, cur_cwd, allow_bare=False)
                    if _has_glob_meta(dest):
                        expanded_dirs = [
                            p for p in _expand_glob_pattern(dest, cur_cwd) if os.path.isdir(p)
                        ]
                        for d in expanded_dirs:
                            _add(d, cur_cwd, allow_bare=False)
                        if expanded_dirs:
                            prev_cwd, cur_cwd = cur_cwd, expanded_dirs[0]
                    else:
                        next_dir = _resolve_dir_step(cur_cwd, dest)
                        prev_cwd, cur_cwd = cur_cwd, next_dir
                continue

            # Track -C <dir> flag on tools such as git/make/tar for generic token extraction.
            idx_c = 1
            while idx_c < len(tokens):
                if tokens[idx_c] == "-C" and idx_c + 1 < len(tokens):
                    seg_cwd = _resolve_dir_step(seg_cwd, tokens[idx_c + 1])
                    idx_c += 2
                    continue
                idx_c += 1

            # Structured git read/export inspection (using base_seg_cwd before generic -C scan).
            if cmd_base == "git":
                git_paths, git_dirs = _extract_git_read_targets(
                    tokens,
                    base_seg_cwd,
                    ws_root,
                    prev_pipe_segments=pipe_segs[:seg_idx],
                    heredoc_bodies=heredoc_bodies,
                )
                for g_path, g_cwd in git_paths:
                    _add(g_path, g_cwd, allow_bare=False)
                for g_dir, g_cwd, inc_root in git_dirs:
                    _add_dir(g_dir, g_cwd, inc_root)

            # Recursive/archive/copy/traversal directory targets (using base_seg_cwd).
            rec_dirs, skip_tok_indices_raw = _extract_recursive_shell_dir_targets(
                cmd_base,
                tokens,
                base_seg_cwd,
                has_stdin_pipe=seg_idx > 0,
            )
            skip_tok_indices: set[int] = set(skip_tok_indices_raw)
            for rec_dir in rec_dirs:
                _add_dir(
                    rec_dir.dir_target,
                    rec_dir.effective_cwd,
                    rec_dir.include_workspace_root,
                    rec_dir.search_filter,
                    rec_dir.raw_dir_target,
                )

            # When python -c <code> parses cleanly with stdlib ast, delegate inspection of
            # the code token to _extract_python_vault_targets rather than raw regex scraping.
            py_inline_code = ""
            if cmd_base == "python" or cmd_base.startswith("python3"):
                i_py = 1
                while i_py < len(tokens):
                    t_py = tokens[i_py]
                    if t_py == "-c" and i_py + 1 < len(tokens):
                        cand_code = tokens[i_py + 1]
                        try:
                            ast.parse(cand_code)
                        except SyntaxError:
                            pass
                        else:
                            py_inline_code = cand_code
                            skip_tok_indices.add(i_py + 1)
                        break
                    if t_py.startswith("-c") and len(t_py) > 2:
                        cand_code = t_py[2:]
                        try:
                            ast.parse(cand_code)
                        except SyntaxError:
                            pass
                        else:
                            py_inline_code = cand_code
                            skip_tok_indices.add(i_py)
                        break
                    if t_py in ("-m", "-"):
                        break
                    if t_py.startswith("-"):
                        i_py += 1
                        continue
                    break

            allow_bare_for_cmd = cmd_base in _SHELL_BARE_GLOB_FILE_CMDS
            # Check raw token quoting to avoid expanding quoted "*" like `echo "*"`.
            for tok_idx, tok in enumerate(tokens):
                if tok_idx in skip_tok_indices:
                    continue
                stripped = _SHELL_REDIR_PREFIX_RE.sub("", tok)
                is_bare_unquoted = (
                    allow_bare_for_cmd
                    and _is_bare_wildcard_only(stripped)
                    and f"'{stripped}'" not in seg
                    and f'"{stripped}"' not in seg
                )
                if stripped:
                    _add(stripped, seg_cwd, allow_bare=is_bare_unquoted)
                if "=" in stripped:
                    _, rhs = stripped.split("=", 1)
                    if rhs:
                        _add(rhs, seg_cwd, allow_bare=False)
                for qm in _INLINE_QUOTED_LIT_RE.finditer(tok):
                    _add(qm.group(2), seg_cwd, allow_bare=False)
                if "/" in tok or "\\" in tok:
                    for piece in _INLINE_PATH_SPLIT_RE.split(tok):
                        if piece:
                            _add(_SHELL_REDIR_PREFIX_RE.sub("", piece), seg_cwd, allow_bare=False)

            # Nested shell commands: sh -c / bash -c / script.sh / heredocs
            if cmd_base in _SHELL_INTERPRETERS:
                sub_code = ""
                script_arg = ""
                i_tok = 1
                while i_tok < len(tokens):
                    t = tokens[i_tok]
                    if t in ("-c", "-lc", "-ec") and i_tok + 1 < len(tokens):
                        sub_code = tokens[i_tok + 1]
                        break
                    if t.startswith("-"):
                        i_tok += 1
                        continue
                    script_arg = t
                    break
                if sub_code:
                    sub_p, sub_d = _inspect_shell_vault_targets(
                        sub_code, seg_cwd, workspace_cwd=ws_root, depth=depth + 1
                    )
                    _merge_sub(sub_p, sub_d)
                elif script_arg:
                    _, script_text = _read_local_script_text(script_arg, seg_cwd)
                    if script_text:
                        sub_p, sub_d = _inspect_shell_vault_targets(
                            script_text, seg_cwd, workspace_cwd=ws_root, depth=depth + 1
                        )
                        _merge_sub(sub_p, sub_d)
                elif heredoc_bodies:
                    for body in heredoc_bodies:
                        sub_p, sub_d = _inspect_shell_vault_targets(
                            body, seg_cwd, workspace_cwd=ws_root, depth=depth + 1
                        )
                        _merge_sub(sub_p, sub_d)

            # Indirect Python reads: python -c, python script.py, python -m mod, python - <<EOF
            elif cmd_base == "python" or cmd_base.startswith("python3"):
                py_code = py_inline_code
                py_script = ""
                py_mod = ""
                if not py_code:
                    i_tok = 1
                    while i_tok < len(tokens):
                        t = tokens[i_tok]
                        if t == "-c" and i_tok + 1 < len(tokens):
                            py_code = tokens[i_tok + 1]
                            break
                        if t.startswith("-c") and len(t) > 2:
                            py_code = t[2:]
                            break
                        if t == "-m" and i_tok + 1 < len(tokens):
                            py_mod = tokens[i_tok + 1]
                            break
                        if t == "-":
                            break
                        if t.startswith("-"):
                            i_tok += 1
                            continue
                        py_script = t
                        break
                if py_code:
                    py_paths, py_dirs = _extract_python_vault_targets(py_code, seg_cwd)
                    for cand_p, eff_d in py_paths:
                        _add(cand_p, eff_d, allow_bare=False)
                    for py_dir in py_dirs:
                        _add_dir(
                            py_dir.dir_target,
                            py_dir.effective_cwd,
                            py_dir.include_workspace_root,
                            py_dir.search_filter,
                        )
                elif py_script:
                    _, script_text = _read_local_script_text(py_script, seg_cwd)
                    if script_text:
                        py_paths, py_dirs = _extract_python_vault_targets(script_text, seg_cwd)
                        for cand_p, eff_d in py_paths:
                            _add(cand_p, eff_d, allow_bare=False)
                        for py_dir in py_dirs:
                            _add_dir(
                                py_dir.dir_target,
                                py_dir.effective_cwd,
                                py_dir.include_workspace_root,
                                py_dir.search_filter,
                            )
                elif py_mod:
                    _, mod_text = _resolve_python_module_file(py_mod, seg_cwd)
                    if mod_text:
                        py_paths, py_dirs = _extract_python_vault_targets(mod_text, seg_cwd)
                        for cand_p, eff_d in py_paths:
                            _add(cand_p, eff_d, allow_bare=False)
                        for py_dir in py_dirs:
                            _add_dir(
                                py_dir.dir_target,
                                py_dir.effective_cwd,
                                py_dir.include_workspace_root,
                                py_dir.search_filter,
                            )
                elif heredoc_bodies:
                    for body in heredoc_bodies:
                        py_paths, py_dirs = _extract_python_vault_targets(body, seg_cwd)
                        for cand_p, eff_d in py_paths:
                            _add(cand_p, eff_d, allow_bare=False)
                        for py_dir in py_dirs:
                            _add_dir(
                                py_dir.dir_target,
                                py_dir.effective_cwd,
                                py_dir.include_workspace_root,
                                py_dir.search_filter,
                            )

            # Direct local script invocation (e.g. ./peek.py or scripts/peek.sh)
            elif "/" in cmd_token or cmd_token.endswith((".py", ".sh")):
                script_p, script_text = _read_local_script_text(cmd_token, seg_cwd)
                if script_p is not None and script_text:
                    first_line = script_text.splitlines()[0] if script_text.splitlines() else ""
                    if script_p.suffix.lower() == ".py" or "python" in first_line.lower():
                        py_paths, py_dirs = _extract_python_vault_targets(script_text, seg_cwd)
                        for cand_p, eff_d in py_paths:
                            _add(cand_p, eff_d, allow_bare=False)
                        for py_dir in py_dirs:
                            _add_dir(
                                py_dir.dir_target,
                                py_dir.effective_cwd,
                                py_dir.include_workspace_root,
                                py_dir.search_filter,
                            )
                    elif script_p.suffix.lower() in (".sh", ".bash", ".zsh") or first_line.startswith("#!"):
                        sub_p, sub_d = _inspect_shell_vault_targets(
                            script_text, seg_cwd, workspace_cwd=ws_root, depth=depth + 1
                        )
                        _merge_sub(sub_p, sub_d)

    return results, dir_targets


def _extract_shell_candidates_with_cwd(
    command: str,
    initial_cwd: str,
    *,
    depth: int = 0,
) -> list[tuple[str, str, bool]]:
    """Extract (candidate_path_or_glob, effective_cwd, allow_bare_wildcard_glob) from a shell command."""
    path_candidates, _ = _inspect_shell_vault_targets(command, initial_cwd, depth=depth)
    return path_candidates


def _extract_shell_path_candidates(command: str) -> list[str]:
    candidates: list[str] = []
    seen: set[str] = set()
    for raw, _, _ in _extract_shell_candidates_with_cwd(command, ""):
        if raw not in seen:
            seen.add(raw)
            candidates.append(raw)
    return candidates


def _extract_shell_mutation_targets_with_cwd(
    command: str,
    initial_cwd: str,
    *,
    depth: int = 0,
) -> list[tuple[str, str]]:
    """Extract (target_path, effective_cwd) for file-mutating shell operations."""
    if not command.strip() or depth > 2:
        return []

    targets: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(raw: str, eff_cwd: str) -> None:
        cleaned = raw.strip().strip("'\"")
        if not cleaned or cleaned.startswith(("/dev/", "&")):
            return
        for expanded in _expand_simple_braces(cleaned):
            key = (expanded, eff_cwd)
            if key not in seen:
                seen.add(key)
                targets.append(key)

    heredoc_bodies = [m.group(2) for m in _SHELL_HEREDOC_RE.finditer(command)]
    cmd_no_heredocs = _SHELL_HEREDOC_RE.sub("", command)

    cur_cwd = initial_cwd
    prev_cwd = initial_cwd

    for clause in _split_shell_clauses(cmd_no_heredocs):
        stripped_clause = clause.strip()
        if stripped_clause.startswith("(") and stripped_clause.endswith(")"):
            for item in _extract_shell_mutation_targets_with_cwd(
                stripped_clause[1:-1].strip(), cur_cwd, depth=depth + 1
            ):
                if item not in seen:
                    seen.add(item)
                    targets.append(item)
            continue

        for seg in _split_shell_pipes(stripped_clause):
            for rm in _SHELL_MUTATION_REDIR_RE.finditer(seg):
                _add(rm.group(1), cur_cwd)
            for tm in _SHELL_TEE_TARGET_RE.finditer(seg):
                rest = tm.group(1).strip()
                t_args = _split_shell_tokens(rest)
                for arg in t_args:
                    if not arg.startswith("-"):
                        _add(arg, cur_cwd)

            raw_tokens = _split_shell_tokens(seg)
            if not raw_tokens:
                continue
            tokens, wrapper_chdir = _strip_shell_wrappers(raw_tokens)
            if not tokens:
                continue
            seg_cwd = _resolve_dir_step(cur_cwd, wrapper_chdir) if wrapper_chdir else cur_cwd
            cmd_base = Path(tokens[0]).name

            if cmd_base in ("cd", "pushd"):
                dest = next((t for t in tokens[1:] if t not in ("-L", "-P", "--")), "")
                if dest == "-":
                    prev_cwd, cur_cwd = cur_cwd, prev_cwd
                elif not dest:
                    prev_cwd, cur_cwd = cur_cwd, os.path.expanduser("~")
                else:
                    prev_cwd, cur_cwd = cur_cwd, _resolve_dir_step(cur_cwd, dest)
                continue

            if cmd_base in ("cp", "mv", "ln", "install"):
                pos = [t for t in tokens[1:] if t and not t.startswith("-")]
                if len(pos) >= 2:
                    dst = pos[-1]
                    _add(dst, seg_cwd)
                    dst_abs = _resolve_dir_step(seg_cwd, dst)
                    if dst.endswith("/") or os.path.isdir(dst_abs):
                        for src in pos[:-1]:
                            _add(posixpath.join(dst.rstrip("/"), Path(src).name), seg_cwd)
            elif cmd_base in ("touch", "truncate", "rm", "unlink", "chmod", "sed", "gsed", "perl"):
                for tok in tokens[1:]:
                    if not tok.startswith("-"):
                        _add(tok, seg_cwd)
            elif cmd_base == "dd":
                for tok in tokens[1:]:
                    if tok.startswith("of="):
                        _add(tok[3:], seg_cwd)
            elif cmd_base in _SHELL_INTERPRETERS:
                sub_code = ""
                for idx_t, t in enumerate(tokens[1:], start=1):
                    if t in ("-c", "-lc", "-ec") and idx_t + 1 < len(tokens):
                        sub_code = tokens[idx_t + 1]
                        break
                if sub_code:
                    for item in _extract_shell_mutation_targets_with_cwd(
                        sub_code, seg_cwd, depth=depth + 1
                    ):
                        if item not in seen:
                            seen.add(item)
                            targets.append(item)
            elif cmd_base == "python" or cmd_base.startswith("python3"):
                py_code = ""
                py_script = ""
                for idx_t, t in enumerate(tokens[1:], start=1):
                    if t == "-c" and idx_t + 1 < len(tokens):
                        py_code = tokens[idx_t + 1]
                        break
                    if not t.startswith("-") and t != "-":
                        py_script = t
                        break
                if py_code:
                    for cand_p, eff_d in _extract_python_code_candidates(
                        py_code, seg_cwd, writes_only=True
                    ):
                        _add(cand_p, eff_d)
                elif py_script:
                    _, script_text = _read_local_script_text(py_script, seg_cwd)
                    if script_text:
                        for cand_p, eff_d in _extract_python_code_candidates(
                            script_text, seg_cwd, writes_only=True
                        ):
                            _add(cand_p, eff_d)
                elif heredoc_bodies:
                    for body in heredoc_bodies:
                        for cand_p, eff_d in _extract_python_code_candidates(
                            body, seg_cwd, writes_only=True
                        ):
                            _add(cand_p, eff_d)

    return targets


_UNLOCK_VAULT_CODE_RE = re.compile(
    r"(?:\bwrite_vault_unlock_receipt\b|\b_run_unlock_vault\b|"
    r"(?:epistemic[-_]hooks|epistemic_guard)[^\n]{0,160}\bunlock-vault\b)",
    re.IGNORECASE,
)


def _command_invokes_vault_unlock(command: str, cwd: str = "", *, depth: int = 0) -> bool:
    """Return True if a shell command invokes epistemic-hooks unlock-vault or receipt writer."""
    if not command.strip() or depth > 2:
        return False

    heredoc_bodies = [m.group(2) for m in _SHELL_HEREDOC_RE.finditer(command)]
    cmd_no_heredocs = _SHELL_HEREDOC_RE.sub("", command)

    cur_cwd = cwd
    prev_cwd = cwd

    for clause in _split_shell_clauses(cmd_no_heredocs):
        stripped_clause = clause.strip()
        if stripped_clause.startswith("(") and stripped_clause.endswith(")"):
            if _command_invokes_vault_unlock(stripped_clause[1:-1].strip(), cur_cwd, depth=depth + 1):
                return True
            continue

        pipe_segs = _split_shell_pipes(stripped_clause)
        for seg_idx, seg in enumerate(pipe_segs):
            raw_tokens = _split_shell_tokens(seg)
            if not raw_tokens:
                continue
            tokens, wrapper_chdir = _strip_shell_wrappers(raw_tokens)
            if not tokens:
                continue
            seg_cwd = _resolve_dir_step(cur_cwd, wrapper_chdir) if wrapper_chdir else cur_cwd
            cmd_base = Path(tokens[0]).name

            if cmd_base in ("cd", "pushd"):
                dest = next((t for t in tokens[1:] if t not in ("-L", "-P", "--")), "")
                if dest == "-":
                    prev_cwd, cur_cwd = cur_cwd, prev_cwd
                elif not dest:
                    prev_cwd, cur_cwd = cur_cwd, os.path.expanduser("~")
                else:
                    prev_cwd, cur_cwd = cur_cwd, _resolve_dir_step(cur_cwd, dest)
                continue

            if (
                cmd_base in ("epistemic-hooks", "epistemic_hooks", "epistemic_guard.py")
                and "unlock-vault" in tokens[1:]
            ):
                return True

            if cmd_base == "python" or cmd_base.startswith("python3"):
                rest = tokens[1:]
                # python -m epistemic_hooks unlock-vault / python hooks/epistemic_guard.py unlock-vault
                for idx_r, tok in enumerate(rest):
                    if tok == "-m" and idx_r + 1 < len(rest):
                        mod = rest[idx_r + 1]
                        if (
                            mod in ("epistemic_hooks", "epistemic_hooks.cli", "epistemic_hooks.__main__")
                            and "unlock-vault" in rest[idx_r + 2 :]
                        ):
                            return True
                    if tok == "-c" and idx_r + 1 < len(rest):
                        code = rest[idx_r + 1]
                        if _UNLOCK_VAULT_CODE_RE.search(code) is not None or (
                            "unlock-vault" in code and ("epistemic" in code or "main(" in code)
                        ):
                            return True
                if any(
                    Path(t).name in ("epistemic_guard.py", "cli.py") for t in rest if not t.startswith("-")
                ) and "unlock-vault" in rest:
                    return True
                for tok in rest:
                    if not tok.startswith("-") and tok != "-":
                        _, script_text = _read_local_script_text(tok, seg_cwd)
                        if script_text and _UNLOCK_VAULT_CODE_RE.search(script_text) is not None:
                            return True
                        break
                if heredoc_bodies and any(_UNLOCK_VAULT_CODE_RE.search(b) for b in heredoc_bodies):
                    return True

            if cmd_base in _SHELL_INTERPRETERS or cmd_base in ("eval", "xargs"):
                for idx_t, tok in enumerate(tokens[1:], start=1):
                    if (
                        tok in ("-c", "-lc", "-ec")
                        and idx_t + 1 < len(tokens)
                        and _command_invokes_vault_unlock(tokens[idx_t + 1], seg_cwd, depth=depth + 1)
                    ):
                        return True
                if cmd_base == "eval":
                    eval_body = " ".join(tokens[1:])
                    if _command_invokes_vault_unlock(eval_body, seg_cwd, depth=depth + 1):
                        return True
                if seg_idx > 0:
                    prev_pipe = " | ".join(pipe_segs[:seg_idx])
                    if _UNLOCK_VAULT_CODE_RE.search(prev_pipe) is not None:
                        return True
                for tok in tokens[1:]:
                    if not tok.startswith("-"):
                        _, script_text = _read_local_script_text(tok, seg_cwd)
                        if script_text and _command_invokes_vault_unlock(
                            script_text, seg_cwd, depth=depth + 1
                        ):
                            return True
                        break
                if heredoc_bodies and any(
                    _command_invokes_vault_unlock(b, seg_cwd, depth=depth + 1) for b in heredoc_bodies
                ):
                    return True

            if "/" in tokens[0] or tokens[0].endswith((".py", ".sh")):
                script_p, script_text = _read_local_script_text(tokens[0], seg_cwd)
                if (
                    script_p is not None
                    and script_text
                    and (
                        _UNLOCK_VAULT_CODE_RE.search(script_text) is not None
                        or _command_invokes_vault_unlock(script_text, seg_cwd, depth=depth + 1)
                    )
                ):
                    return True

    return False


def _extract_tool_target_paths(tool_name: str, tool_args: Mapping[str, Any]) -> list[str]:
    norm_name = tool_name.strip()
    short_name = norm_name.split(":")[-1].split(".")[-1]
    effective_tool = (
        norm_name
        if (
            norm_name in SHELL_COMMAND_TOOLS
            or norm_name in EDIT_WRITE_TOOLS
            or norm_name in READ_SEARCH_TOOLS
        )
        else short_name
    )

    if effective_tool in SHELL_COMMAND_TOOLS:
        cmd = _first_str(tool_args, ("command", "CommandLine", "cmd"))
        return _extract_shell_path_candidates(cmd) if cmd else []

    if effective_tool not in EDIT_WRITE_TOOLS and effective_tool not in READ_SEARCH_TOOLS:
        return []

    candidates: list[str] = []
    seen: set[str] = set()
    dir_values: list[str] = []

    def _add(raw: str) -> None:
        cleaned = raw.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            candidates.append(cleaned)

    for key in _DIRECT_PATH_ARG_KEYS:
        val = tool_args.get(key)
        if isinstance(val, str) and val.strip():
            _add(val)
            dir_values.append(val.strip())

    for key in _LIST_PATH_ARG_KEYS:
        val = tool_args.get(key)
        if isinstance(val, list):
            for item in val:
                if isinstance(item, str) and item.strip() and not item.strip().startswith("!"):
                    _add(item)
        elif isinstance(val, str) and val.strip() and not val.strip().startswith("!"):
            _add(val)

    glob_val = tool_args.get("glob")
    if isinstance(glob_val, str) and glob_val.strip() and not glob_val.strip().startswith("!"):
        _add(glob_val)
        for base_dir in dir_values:
            _add(posixpath.join(base_dir.replace("\\", "/"), glob_val.strip()))

    if effective_tool in _GLOB_SEARCH_TOOLS:
        for pkey in ("pattern", "Pattern"):
            pval = tool_args.get(pkey)
            if isinstance(pval, str) and pval.strip():
                _add(pval)
                for base_dir in dir_values:
                    _add(posixpath.join(base_dir.replace("\\", "/"), pval.strip()))

    return candidates


def _candidate_matches_globs_with_expansion(
    raw_target: str,
    globs: tuple[str, ...],
    *,
    workspace_cwd: str,
    effective_cwd: str,
    match_dir_prefix: bool,
    allow_bare_wildcard: bool = False,
) -> str | None:
    cleaned = raw_target.strip()
    if not cleaned:
        return None

    expanded_user = os.path.expanduser(cleaned)
    if effective_cwd and not os.path.isabs(expanded_user):
        cand_for_check = os.path.join(effective_cwd, expanded_user)
    else:
        cand_for_check = expanded_user

    canonical = canonicalize_posix_path(cleaned)
    if matches_path_globs(cand_for_check, globs, cwd=workspace_cwd, match_dir_prefix=match_dir_prefix):
        return canonical or cleaned
    if canonical and matches_path_globs(
        canonical, globs, cwd=workspace_cwd, match_dir_prefix=match_dir_prefix
    ):
        return canonical
    if canonical != cleaned and matches_path_globs(
        cleaned, globs, cwd=workspace_cwd, match_dir_prefix=match_dir_prefix
    ):
        return canonical or cleaned

    if _has_glob_meta(cleaned) and not cleaned.startswith("-"):
        if _is_bare_wildcard_only(cleaned) and not allow_bare_wildcard:
            return None
        for matched_disk_path in _expand_glob_pattern(cleaned, effective_cwd or workspace_cwd):
            real_hit = os.path.realpath(matched_disk_path)
            if matches_path_globs(
                matched_disk_path, globs, cwd=workspace_cwd, match_dir_prefix=match_dir_prefix
            ) or matches_path_globs(
                real_hit, globs, cwd=workspace_cwd, match_dir_prefix=match_dir_prefix
            ):
                if workspace_cwd:
                    try:
                        rel_hit = Path(real_hit).relative_to(Path(os.path.realpath(workspace_cwd)))
                        return canonicalize_posix_path(rel_hit.as_posix())
                    except ValueError:
                        pass
                return canonical or cleaned
    return None


def _extract_search_tool_dir_targets(effective_tool: str, tool_args: Mapping[str, Any]) -> list[str]:
    """Extract explicit directory targets from recursive search/glob tool arguments."""
    targets: list[str] = []
    seen: set[str] = set()

    def _add(raw: str) -> None:
        cleaned = raw.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            targets.append(cleaned)

    for key in _DIRECT_PATH_ARG_KEYS:
        val = tool_args.get(key)
        if isinstance(val, str) and val.strip():
            _add(val)

    for key in _SEARCH_LIST_DIR_KEYS:
        val = tool_args.get(key)
        if isinstance(val, list):
            for item in val:
                if isinstance(item, str) and item.strip():
                    _add(item)
        elif isinstance(val, str) and val.strip():
            _add(val)

    if effective_tool in _GLOB_SEARCH_TOOLS:
        for pkey in ("pattern", "Pattern"):
            pval = tool_args.get(pkey)
            if isinstance(pval, str) and "**" in pval:
                norm_p = pval.strip().replace("\\", "/")
                idx_rr = norm_p.find("**")
                prefix = norm_p[:idx_rr].rstrip("/")
                if prefix and prefix != "." and not _has_glob_meta(prefix):
                    _add(prefix)

    if not targets:
        targets.append(".")

    return targets


def _extract_search_tool_filter(
    effective_tool: str,
    tool_args: Mapping[str, Any],
) -> _VaultSearchFilter | None:
    """Extract file-inclusion and path-exclusion constraints from recursive search tool args."""
    include_globs: list[str] = []
    exclude_dir_names: list[str] = []
    exclude_path_globs: list[str] = []
    ordered_rg_globs: list[tuple[bool, str]] = []
    has_unbounded = False

    def _consume_glob_entries(raw_val: Any) -> None:
        items: list[str] = []
        if isinstance(raw_val, str) and raw_val.strip():
            items.append(raw_val.strip())
        elif isinstance(raw_val, list):
            for item in raw_val:
                if isinstance(item, str) and item.strip():
                    items.append(item.strip())
        for entry in items:
            if entry.startswith("!"):
                ordered_rg_globs.append((True, entry[1:]))
            else:
                ordered_rg_globs.append((False, entry))

    _consume_glob_entries(tool_args.get("glob"))
    for key in ("Includes", "include"):
        _consume_glob_entries(tool_args.get(key))

    for key in ("Excludes", "exclude", "excludes"):
        raw_exc = tool_args.get(key)
        exc_items: list[str] = []
        if isinstance(raw_exc, str) and raw_exc.strip():
            exc_items.append(raw_exc.strip())
        elif isinstance(raw_exc, list):
            for item in raw_exc:
                if isinstance(item, str) and item.strip():
                    exc_items.append(item.strip())
        for entry in exc_items:
            cleaned_e = entry.lstrip("!").strip()
            if not cleaned_e:
                continue
            exclude_path_globs.append(cleaned_e)
            if "/" not in _strip_filter_glob(cleaned_e).rstrip("/"):
                exclude_dir_names.append(cleaned_e)

    type_val = tool_args.get("type")
    if isinstance(type_val, str) and type_val.strip():
        mapped = _RIPGREP_TYPE_GLOBS.get(type_val.strip().lower())
        if mapped is None:
            has_unbounded = True
        else:
            include_globs.extend(mapped)

    for key in ("Extensions", "extensions"):
        raw_exts = tool_args.get(key)
        ext_items: list[str] = []
        if isinstance(raw_exts, str) and raw_exts.strip():
            ext_items.append(raw_exts.strip())
        elif isinstance(raw_exts, list):
            for item in raw_exts:
                if isinstance(item, str) and item.strip():
                    ext_items.append(item.strip())
        for ext in ext_items:
            cleaned_ext = ext.lstrip(".")
            if cleaned_ext:
                include_globs.append(f"*.{cleaned_ext}")

    if effective_tool in _GLOB_SEARCH_TOOLS:
        for pkey in ("pattern", "Pattern"):
            pval = tool_args.get(pkey)
            if isinstance(pval, str) and pval.strip():
                include_globs.append(pval.strip())

    if not (
        include_globs
        or exclude_dir_names
        or exclude_path_globs
        or ordered_rg_globs
        or has_unbounded
    ):
        return None
    return _VaultSearchFilter(
        include_globs=tuple(include_globs),
        exclude_dir_names=tuple(exclude_dir_names),
        exclude_path_globs=tuple(exclude_path_globs),
        ordered_rg_globs=tuple(ordered_rg_globs),
        has_unbounded_branch=has_unbounded,
    )


def _find_vault_matched_targets(
    tool_name: str,
    tool_args: Mapping[str, Any],
    vault_globs: tuple[str, ...],
    cwd: str,
) -> list[str]:
    if not vault_globs:
        return []
    norm_name = tool_name.strip()
    short_name = norm_name.split(":")[-1].split(".")[-1]
    effective_tool = (
        norm_name
        if (
            norm_name in SHELL_COMMAND_TOOLS
            or norm_name in EDIT_WRITE_TOOLS
            or norm_name in READ_SEARCH_TOOLS
        )
        else short_name
    )

    matched: list[str] = []
    seen: set[str] = set()

    if effective_tool in SHELL_COMMAND_TOOLS:
        cmd = _first_str(tool_args, ("command", "CommandLine", "cmd"))
        if not cmd:
            return []
        path_candidates, dir_targets = _inspect_shell_vault_targets(cmd, cwd, workspace_cwd=cwd)
        for raw_target, eff_cwd, allow_bare in path_candidates:
            hit = _candidate_matches_globs_with_expansion(
                raw_target,
                vault_globs,
                workspace_cwd=cwd,
                effective_cwd=eff_cwd,
                match_dir_prefix=True,
                allow_bare_wildcard=allow_bare,
            )
            if hit and hit not in seen:
                seen.add(hit)
                matched.append(hit)
        for rec_dir in dir_targets:
            dir_hit = directory_contains_vault_target(
                rec_dir.dir_target,
                vault_globs,
                workspace_cwd=cwd,
                effective_cwd=rec_dir.effective_cwd,
                include_workspace_root=rec_dir.include_workspace_root,
            )
            can_apply_search_filter = dir_hit == "." or (
                dir_hit is not None
                and rec_dir.search_filter is not None
                and bool(rec_dir.search_filter.python_path_exclusions)
                and (
                    not rec_dir.effective_cwd
                    or (
                        bool(cwd)
                        and os.path.realpath(rec_dir.effective_cwd) == os.path.realpath(cwd)
                    )
                )
                and not matches_path_globs(
                    rec_dir.dir_target, vault_globs, cwd=cwd, match_dir_prefix=True
                )
            )
            if can_apply_search_filter and _search_filter_excludes_all_vault_paths(
                rec_dir.search_filter,
                vault_globs,
                cwd,
                raw_dir_target=rec_dir.raw_dir_target or rec_dir.dir_target,
            ):
                dir_hit = None
            if dir_hit and dir_hit not in seen:
                seen.add(dir_hit)
                matched.append(dir_hit)
        return matched

    for raw_target in _extract_tool_target_paths(tool_name, tool_args):
        hit = _candidate_matches_globs_with_expansion(
            raw_target,
            vault_globs,
            workspace_cwd=cwd,
            effective_cwd=cwd,
            match_dir_prefix=True,
            allow_bare_wildcard=effective_tool in _GLOB_SEARCH_TOOLS,
        )
        if hit and hit not in seen:
            seen.add(hit)
            matched.append(hit)

    if effective_tool in _RECURSIVE_SEARCH_TOOLS:
        tool_filter = _extract_search_tool_filter(effective_tool, tool_args)
        for dir_target in _extract_search_tool_dir_targets(effective_tool, tool_args):
            dir_hit = directory_contains_vault_target(
                dir_target,
                vault_globs,
                workspace_cwd=cwd,
                effective_cwd=cwd,
                include_workspace_root=True,
            )
            if dir_hit == "." and _search_filter_excludes_all_vault_paths(
                tool_filter, vault_globs, cwd
            ):
                dir_hit = None
            if dir_hit and dir_hit not in seen:
                seen.add(dir_hit)
                matched.append(dir_hit)
    return matched


def _find_receipt_mutation_targets(
    tool_name: str,
    tool_args: Mapping[str, Any],
    conf: EpistemicConfig,
    cwd: str,
) -> list[str]:
    """Detect Write/Edit/NotebookEdit or shell file-mutation targeting vault unlock receipts."""
    norm_name = tool_name.strip()
    short_name = norm_name.split(":")[-1].split(".")[-1]
    effective_tool = (
        norm_name
        if (
            norm_name in SHELL_COMMAND_TOOLS
            or norm_name in EDIT_WRITE_TOOLS
            or norm_name == "NotebookEdit"
        )
        else short_name
    )

    receipt_globs_list: list[str] = list(_PROTECTED_VAULT_RECEIPT_GLOBS)
    exact_realpaths: set[str] = set()
    raw_receipt = conf.vault_unlock_receipt.strip()
    if raw_receipt:
        norm_r = canonicalize_posix_path(raw_receipt)
        if norm_r and norm_r not in receipt_globs_list:
            receipt_globs_list.append(norm_r)
        p_receipt = Path(os.path.expanduser(raw_receipt))
        if p_receipt.is_absolute():
            exact_realpaths.add(os.path.realpath(str(p_receipt)))
        elif cwd:
            exact_realpaths.add(os.path.realpath(str(Path(cwd) / p_receipt)))
            shared = resolve_shared_state_root(cwd)
            if shared is not None:
                exact_realpaths.add(os.path.realpath(str(shared / p_receipt)))
    receipt_globs = tuple(receipt_globs_list)

    def _matches_receipt(cand: str, eff_cwd: str) -> str | None:
        hit = _candidate_matches_globs_with_expansion(
            cand,
            receipt_globs,
            workspace_cwd=cwd,
            effective_cwd=eff_cwd,
            match_dir_prefix=False,
            allow_bare_wildcard=False,
        )
        if hit:
            return hit
        expanded = os.path.expanduser(cand.strip())
        if not expanded:
            return None
        cand_abs = (
            expanded
            if _is_abs_path_str(expanded)
            else (os.path.join(eff_cwd, expanded) if eff_cwd else expanded)
        )
        if os.path.realpath(cand_abs) in exact_realpaths:
            return canonicalize_posix_path(cand) or cand
        return None

    hits: list[str] = []
    seen: set[str] = set()
    if effective_tool in EDIT_WRITE_TOOLS or effective_tool == "NotebookEdit":
        for raw_target in _extract_tool_target_paths(tool_name, tool_args):
            h = _matches_receipt(raw_target, cwd)
            if h and h not in seen:
                seen.add(h)
                hits.append(h)
        return hits

    if effective_tool in SHELL_COMMAND_TOOLS:
        cmd = _first_str(tool_args, ("command", "CommandLine", "cmd"))
        if not cmd:
            return []
        for raw_target, eff_cwd in _extract_shell_mutation_targets_with_cwd(cmd, cwd):
            h = _matches_receipt(raw_target, eff_cwd)
            if h and h not in seen:
                seen.add(h)
                hits.append(h)
        return hits

    return []


def _targets_vault_key(
    tool_name: str,
    tool_args: Mapping[str, Any],
    cwd: str,
) -> bool:
    """Return True if a tool call attempts to read or modify the out-of-band vault HMAC key."""
    key_path = resolve_vault_key_path()

    def _norm_key_cmp(raw_p: str) -> str:
        return os.path.normcase(raw_p).replace("\\", "/")

    key_reals = {
        _norm_key_cmp(os.path.realpath(str(key_path))),
        _norm_key_cmp(os.path.normpath(str(key_path))),
        _norm_key_cmp(canonicalize_posix_path(str(key_path))),
    }
    norm_name = tool_name.strip()
    short_name = norm_name.split(":")[-1].split(".")[-1]
    effective_tool = (
        norm_name
        if (
            norm_name in SHELL_COMMAND_TOOLS
            or norm_name in EDIT_WRITE_TOOLS
            or norm_name in READ_SEARCH_TOOLS
        )
        else short_name
    )

    def _is_key_candidate(cand: str, eff_cwd: str) -> bool:
        cleaned = cand.strip()
        if not cleaned or cleaned.startswith("-"):
            return False
        expanded = os.path.expanduser(cleaned)
        cand_abs = (
            expanded
            if _is_abs_path_str(expanded)
            else (os.path.join(eff_cwd, expanded) if eff_cwd else expanded)
        )
        if (
            _norm_key_cmp(os.path.realpath(cand_abs)) in key_reals
            or _norm_key_cmp(os.path.normpath(cand_abs)) in key_reals
            or _norm_key_cmp(canonicalize_posix_path(cand_abs)) in key_reals
        ):
            return True
        if _has_glob_meta(cleaned) and not _is_bare_wildcard_only(cleaned):
            for hit in _expand_glob_pattern(cleaned, eff_cwd or cwd):
                if _norm_key_cmp(os.path.realpath(hit)) in key_reals:
                    return True
        return False

    if effective_tool in SHELL_COMMAND_TOOLS:
        cmd = _first_str(tool_args, ("command", "CommandLine", "cmd"))
        if not cmd:
            return False
        for raw_target, eff_cwd, _ in _extract_shell_candidates_with_cwd(cmd, cwd):
            if _is_key_candidate(raw_target, eff_cwd):
                return True
        return False

    if effective_tool in EDIT_WRITE_TOOLS or effective_tool in READ_SEARCH_TOOLS:
        for raw_target in _extract_tool_target_paths(tool_name, tool_args):
            if _is_key_candidate(raw_target, cwd):
                return True
    return False


_POST_TOOL_Z_RE = re.compile(
    r"(?<![A-Za-z0-9_])z(?:[-_]?(?:stat|score))?\s*[:=]\s*([+-]?\d+(?:\.\d+)?)\b",
    re.IGNORECASE,
)


def _extract_post_tool_z_stat(payload: Mapping[str, Any]) -> float | None:
    """Extract an optional z-statistic emitted in PostToolUse / AfterTool output payloads."""
    raw_texts: list[str] = []
    for key in ("tool_response", "toolResponse", "output", "stdout", "result", "tool_output"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            raw_texts.append(val)
        elif isinstance(val, Mapping):
            for subkey in ("stdout", "output", "content", "text", "result"):
                sub = val.get(subkey)
                if isinstance(sub, str) and sub.strip():
                    raw_texts.append(sub)
    if not raw_texts:
        return None
    joined = "\n".join(raw_texts)
    found: list[float] = []
    for m in _POST_TOOL_Z_RE.finditer(joined):
        try:
            found.append(float(m.group(1)))
        except ValueError:
            continue
    return max(found) if found else None


_DRY_RUN_LONG_FLAGS: frozenset[str] = frozenset(
    {"--dry-run", "--list", "--help", "--version", "--check", "--explain"}
)
_DRY_RUN_VALUE_OPTION_FLAGS: frozenset[str] = frozenset(
    {
        "-m",
        "-o",
        "--notes",
        "--tag",
        "--label",
        "--run-label",
        "--out",
        "--output",
        "--name",
        "--desc",
        "--description",
        "--msg",
        "--message",
        "--comment",
    }
)
_DRY_RUN_BOOL_TRUE: frozenset[str] = frozenset({"true", "1", "yes"})
_DRY_RUN_BOOL_FALSE: frozenset[str] = frozenset({"false", "0", "no", "off"})
_DRY_RUN_FAST_FAIL_RE = re.compile(r"^--[a-z0-9_-]*fast[-_]fail[a-z0-9_-]*(?:=(.*))?$")
_POST_TOOL_EXITED_CODE_RE = re.compile(r"(?i)\bcommand\s+exited\s+with\s+(?:exit\s+)?code\s+(-?\d+)\b")
_POST_TOOL_INT_STR_RE = re.compile(r"^-?\d+$")
_POST_TOOL_FAILED_STATUSES: frozenset[str] = frozenset(
    {"ERROR", "CANCELED", "CANCELLED", "FAILED", "FAILURE", "TIMEOUT", "TIMED_OUT", "ABORTED"}
)
_POST_TOOL_EXIT_CODE_KEYS: tuple[str, ...] = (
    "exit_code",
    "exitCode",
    "returncode",
    "return_code",
    "exitStatus",
    "exit_status",
)
_POST_TOOL_RESPONSE_CONTAINERS: tuple[str, ...] = (
    "tool_response",
    "toolResponse",
    "toolResult",
    "result",
    "tool_output",
    "output",
    "response",
)
_PASSIVE_HEAD_BINARIES: frozenset[str] = frozenset(
    {
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "ag",
        "ack",
        "nl",
        "cat",
        "bat",
        "head",
        "tail",
        "less",
        "more",
        "awk",
        "gawk",
        "mawk",
        "nawk",
        "wc",
        "ls",
        "fd",
        "stat",
        "file",
        "diff",
        "cmp",
        "comm",
        "sort",
        "uniq",
        "cut",
        "tr",
        "echo",
        "printf",
        "true",
        "false",
        "test",
        "[",
        "[[",
        "git",
        "gh",
        "mypy",
        "pyright",
        "ruff",
        "flake8",
        "black",
        "isort",
        "pylint",
        "bandit",
        "vulture",
        "pyflakes",
        "pycodestyle",
        "pydocstyle",
        "autopep8",
        "yapf",
        "ast-merge-gate",
        "epistemic-hooks",
        "execution-governor",
        "git-ledger-rotate",
        "eutectic",
        "which",
        "type",
        "whereis",
        "dirname",
        "basename",
        "realpath",
        "readlink",
        "pwd",
        "cd",
        "pushd",
        "popd",
        "export",
        "unset",
        "set",
        "alias",
        "unalias",
        "hash",
        "sleep",
        "date",
        "uname",
        "id",
        "whoami",
        "hostname",
        "df",
        "du",
        "free",
        "ps",
        "lsof",
        "pgrep",
        "md5",
        "md5sum",
        "shasum",
        "sha256sum",
        "sha1sum",
        "cksum",
        "strings",
        "hexdump",
        "xxd",
        "od",
        "tree",
        "tac",
        "rev",
        "paste",
        "join",
        "fold",
        "fmt",
        "column",
        "jq",
        "yq",
        "tee",
        "touch",
        "mkdir",
        "rmdir",
        "cp",
        "mv",
        "rm",
        "ln",
        "chmod",
        "chown",
    }
)
_PASSIVE_PYTHON_MODULES: frozenset[str] = frozenset(
    {
        "py_compile",
        "compileall",
        "mypy",
        "pyright",
        "ruff",
        "flake8",
        "black",
        "isort",
        "pylint",
        "bandit",
        "vulture",
        "pyflakes",
        "pycodestyle",
        "pydocstyle",
        "ast_merge_gate",
        "epistemic_hooks",
        "execution_governor",
        "git_ledger_rotate",
        "eutectic",
        "pip",
        "venv",
        "ensurepip",
        "site",
        "sysconfig",
        "inspect",
        "dis",
        "ast",
        "tokenize",
        "json.tool",
        "http.server",
    }
)
_PYTEST_NON_EXEC_FLAGS: frozenset[str] = frozenset(
    {"--collect-only", "--co", "--fixtures", "--markers", "--setup-only", "--setup-plan"}
)
_TASK_RUNNER_BINARIES: frozenset[str] = frozenset(
    {
        "make",
        "just",
        "task",
        "rake",
        "npm",
        "pnpm",
        "yarn",
        "bun",
        "cargo",
        "go",
        "bazel",
        "buck",
        "buck2",
        "gradle",
        "mvn",
        "nox",
        "tox",
        "hatch",
        "pdm",
        "rye",
    }
)
_INLINE_PY_EVAL_CALL_RE = re.compile(
    r"(?i)(?:^|_)(?:eval|evaluate|evaluation|fit|train|predict|score|backtest|"
    r"simulate|sim|optimize|opt|bench|benchmark|run|main|execute|pipeline|"
    r"sweep|search|infer|inference|calibrate|validate|cv|cross_val|fold|trial|"
    r"experiment|compute|solve|check_holdout)(?:$|_|s$)"
)
_INLINE_PY_READONLY_MODULES: frozenset[str] = frozenset(
    {
        "inspect",
        "ast",
        "dis",
        "tokenize",
        "typing",
        "dataclasses",
        "pkgutil",
        "json",
        "tomllib",
        "tomli",
        "csv",
        "pathlib",
        "re",
        "fnmatch",
        "hashlib",
        "pprint",
        "textwrap",
        "collections",
        "itertools",
        "functools",
        "math",
        "statistics",
        "datetime",
        "sys",
        "platform",
        "posixpath",
        "ntpath",
    }
)
_INLINE_PY_READONLY_BUILTINS: frozenset[str] = frozenset(
    {
        "print",
        "len",
        "sorted",
        "list",
        "dict",
        "set",
        "frozenset",
        "tuple",
        "str",
        "repr",
        "type",
        "isinstance",
        "issubclass",
        "dir",
        "vars",
        "getattr",
        "hasattr",
        "id",
        "enumerate",
        "zip",
        "range",
        "min",
        "max",
        "sum",
        "any",
        "all",
        "bool",
        "int",
        "float",
        "round",
        "abs",
        "format",
        "iter",
        "next",
        "map",
        "filter",
        "reversed",
        "chr",
        "ord",
        "hex",
        "hash",
        "callable",
        "help",
    }
)
_INLINE_PY_READONLY_METHODS: frozenset[str] = frozenset(
    {
        "read_parquet_schema",
        "scan_parquet",
        "collect_schema",
        "read_schema",
        "read_metadata",
        "parquetfile",
        "get_schema",
        "schema",
        "columns",
        "dtypes",
        "shape",
        "head",
        "tail",
        "describe",
        "glimpse",
        "info",
        "load",
        "loads",
        "safe_load",
        "reader",
        "dictreader",
        "read_text",
        "read_bytes",
        "stat",
        "exists",
        "is_file",
        "is_dir",
        "glob",
        "rglob",
        "iterdir",
        "resolve",
        "relative_to",
        "as_posix",
        "listdir",
        "walk",
        "getsource",
        "getsourcelines",
        "signature",
        "getfile",
        "getmembers",
        "getdoc",
        "getmodule",
        "items",
        "keys",
        "values",
        "get",
        "strip",
        "lstrip",
        "rstrip",
        "split",
        "splitlines",
        "join",
        "replace",
        "startswith",
        "endswith",
        "lower",
        "upper",
        "find",
        "count",
        "format",
        "append",
        "extend",
        "sort",
        "copy",
        "add",
        "update",
        "encode",
        "decode",
        "read",
        "readline",
        "readlines",
        "close",
        "path",
    }
)
_HEREDOC_TAG_RE = re.compile(r"<<-?(__EH_HEREDOC_\d+__)")
_DRY_RUN_OPAQUE_CMDS: frozenset[str] = frozenset(
    {"eval", "xargs", "source", ".", "echo", "printf"}
)
_DRY_RUN_OPAQUE_PY_MODS: frozenset[str] = frozenset(
    {"code", "runpy", "timeit", "pdb", "cprofile", "profile", "trace"}
)
_DRY_RUN_SCRIPT_INTERPRETERS: frozenset[str] = frozenset(
    {"node", "perl", "ruby", "php", "lua"}
)
_DRY_RUN_SHELL_REDIR_OPS: frozenset[str] = frozenset(
    {"<", ">", ">>", "<<", "<<<", "<>", ">|", "1>", "1>>", "2>", "2>>", "&>", "&>>"}
)
_DRY_RUN_SHELL_REDIR_RE = re.compile(r"^\d*[<>]{1,3}&?(?:\d+|-)?$")
_DRY_RUN_SHELL_FD_DUP_RE = re.compile(r"^\d*[<>]&(?:\d+|-)$")
_DRY_RUN_PY_SHORT_C_RE = re.compile(r"^-[bBdEiIOqPsSuvVxRt]*c")
_DRY_RUN_PY_SHORT_M_RE = re.compile(r"^-[bBdEiIOqPsSuvVxRt]*m")
_DRY_RUN_MAX_DEPTH: int = 4


def _normalize_cmd_base(tok: str) -> str:
    base = Path(tok).name.lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return base


def _is_python_interpreter_name(cmd_base: str) -> bool:
    return (
        cmd_base in ("python", "python2", "pypy", "pypy3")
        or cmd_base.startswith("python3")
    )


def _segment_has_shell_substitution_or_heredoc(seg: str) -> bool:
    """Return True if seg contains active $(...), backtick, process substitution, or heredoc."""
    in_single = False
    in_double = False
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = not in_double
            i += 1
            continue
        if ch == "`":
            return True
        if ch == "$" and i + 1 < n and seg[i + 1] == "(":
            return True
        if not in_double:
            if ch in ("<", ">") and i + 1 < n and seg[i + 1] == "(":
                return True
            if ch == "<" and i + 1 < n and seg[i + 1] == "<":
                return True
        i += 1
    return False


def _unwrap_balanced_shell_group(seg: str) -> tuple[bool, str]:
    """Unwrap a single outer (...) or {...} group only when nothing trails its closing delimiter."""
    if not seg or seg[0] not in ("(", "{"):
        return False, seg
    open_ch = seg[0]
    close_ch = ")" if open_ch == "(" else "}"
    depth = 0
    in_single = False
    in_double = False
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = not in_double
            i += 1
            continue
        if not in_double:
            if ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    if i == n - 1:
                        return True, seg[1:-1].strip()
                    return True, ""
        i += 1
    return True, ""


def _strip_unquoted_shell_comment(seg: str) -> str:
    """Strip an unquoted POSIX shell comment starting at a word-boundary '#'."""
    in_single = False
    in_double = False
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = not in_double
            i += 1
            continue
        if (
            not in_double
            and ch == "#"
            and (i == 0 or seg[i - 1].isspace() or seg[i - 1] in ";|&(")
        ):
            return seg[:i].rstrip()
        i += 1
    return seg


def _split_shell_bg_segments(clause: str) -> list[str]:
    """Split a shell clause on top-level unquoted background '&' (excluding &&, &>, >&, <&)."""
    parts: list[str] = []
    cur: list[str] = []
    in_single = False
    in_double = False
    paren_depth = 0
    i = 0
    n = len(clause)
    while i < n:
        ch = clause[i]
        if in_single:
            cur.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            cur.append(ch)
            cur.append(clause[i + 1])
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = True
            cur.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = not in_double
            cur.append(ch)
            i += 1
            continue
        if not in_double:
            if ch == "(":
                paren_depth += 1
            elif ch == ")" and paren_depth > 0:
                paren_depth -= 1
            elif (
                paren_depth == 0
                and ch == "&"
                and (i == 0 or clause[i - 1] not in ("<", ">", "&"))
                and (i + 1 >= n or clause[i + 1] not in (">", "&"))
            ):
                piece = "".join(cur).strip()
                if piece:
                    parts.append(piece)
                cur = []
                i += 1
                continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _has_opaque_env_split_string(tokens: Sequence[str]) -> bool:
    """Return True if leading wrapper tokens invoke `env -S` / `env --split-string`."""
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tok):
            idx += 1
            continue
        base = _normalize_cmd_base(tok)
        if base == "env":
            j = idx + 1
            while j < n and tokens[j].startswith("-"):
                flag = tokens[j]
                if flag == "--":
                    break
                if flag == "--split-string" or flag.startswith("--split-string="):
                    return True
                if not flag.startswith("--") and "S" in flag[1:]:
                    return True
                if flag in ("-C", "--chdir", "-u") and j + 1 < n:
                    j += 2
                    continue
                j += 1
            return False
        if base in _SHELL_WRAPPER_CMDS:
            idx += 1
            continue
        break
    return False


def _tokens_have_dry_run_flag(args: Sequence[str]) -> bool:
    """Return True if pre-'--' option tokens carry a genuine dry-run or inspection flag."""
    idx = 0
    n = len(args)
    while idx < n:
        tok = args[idx]
        if tok == "--":
            return False
        if tok in _DRY_RUN_SHELL_REDIR_OPS or _DRY_RUN_SHELL_REDIR_RE.match(tok) is not None:
            idx += 1 if _DRY_RUN_SHELL_FD_DUP_RE.match(tok) is not None else 2
            continue
        if tok == "-h":
            return True
        low = tok.lower()
        if low in _DRY_RUN_VALUE_OPTION_FLAGS:
            idx += 2
            continue
        if low in _DRY_RUN_LONG_FLAGS:
            return True
        if low.startswith("--dry-run=") and low.split("=", 1)[1].strip() in _DRY_RUN_BOOL_TRUE:
            return True
        ff_m = _DRY_RUN_FAST_FAIL_RE.match(low)
        if ff_m is not None:
            ff_val = ff_m.group(1)
            if ff_val is None or ff_val.strip() not in _DRY_RUN_BOOL_FALSE:
                return True
        if low == "--stage=dry-run" or (low.startswith("--stage=") and "fast-fail" in low.split("=", 1)[1]):
            return True
        if low == "--stage":
            if idx + 1 < n:
                stage_val = args[idx + 1].strip().lower()
                if stage_val == "dry-run" or "fast-fail" in stage_val:
                    return True
            idx += 2
            continue
        idx += 1
    return False


def _segment_has_dry_run_flag(
    seg: str,
    eval_patterns: Sequence[re.Pattern[str]] | None = None,
    *,
    _depth: int = 0,
) -> bool:
    """Return True if a single shell command segment carries a genuine pre-'--' dry-run/inspection flag."""
    if _depth > _DRY_RUN_MAX_DEPTH:
        return False
    stripped = _strip_unquoted_shell_comment(seg).strip()
    if not stripped:
        return False
    if _segment_has_shell_substitution_or_heredoc(stripped):
        return False
    is_group, inner_group = _unwrap_balanced_shell_group(stripped)
    if is_group:
        if not inner_group:
            return False
        if eval_patterns is not None:
            return _is_dry_run_eval_command(inner_group, eval_patterns, _depth=_depth + 1)
        return _segment_has_dry_run_flag(inner_group, None, _depth=_depth + 1)

    tokens = _split_shell_tokens(stripped)
    if _has_opaque_env_split_string(tokens):
        return False
    core, _ = _strip_shell_wrappers(tokens)
    if not core or core[0].startswith(("(", "{")):
        return False

    cmd_base = _normalize_cmd_base(core[0])
    if cmd_base in _DRY_RUN_OPAQUE_CMDS:
        return False

    if cmd_base in _SHELL_INTERPRETERS:
        has_c = False
        idx = 1
        n = len(core)
        while idx < n:
            tok = core[idx]
            if tok == "--":
                idx += 1
                break
            if tok in ("-o", "+o", "--rcfile", "--init-file"):
                idx += 2
                continue
            if tok.startswith("--"):
                if tok == "--command":
                    has_c = True
                idx += 1
                continue
            if tok.startswith("-") and tok != "-":
                flags = tok[1:]
                if "c" in flags:
                    has_c = True
                if "s" in flags:
                    return False
                if flags.endswith("o"):
                    idx += 2
                    continue
                idx += 1
                continue
            if tok.startswith("+"):
                idx += 1
                continue
            break
        if idx >= n:
            return False
        target = core[idx]
        if has_c:
            if eval_patterns is not None:
                return _is_dry_run_eval_command(target, eval_patterns, _depth=_depth + 1)
            return _segment_has_dry_run_flag(target, None, _depth=_depth + 1)
        if target == "-":
            return False
        if eval_patterns is not None and not any(
            rx.search(target) or rx.search(" ".join(core[: idx + 1]))
            for rx in eval_patterns
        ):
            return False
        return _tokens_have_dry_run_flag(core[idx + 1 :])

    if _is_python_interpreter_name(cmd_base):
        idx = 1
        n = len(core)
        while idx < n:
            tok = core[idx]
            if tok in ("--", "-"):
                return False
            if tok in ("-W", "-X", "--check-hash-based-pycs"):
                idx += 2
                continue
            if tok.startswith(("-W", "-X", "--check-hash-based-pycs=")):
                idx += 1
                continue
            if _DRY_RUN_PY_SHORT_C_RE.match(tok) is not None:
                return False
            if _DRY_RUN_PY_SHORT_M_RE.match(tok) is not None:
                m_pos = tok.index("m")
                if m_pos + 1 < len(tok):
                    mod = tok[m_pos + 1 :]
                    mod_args = core[idx + 1 :]
                else:
                    if idx + 1 >= n:
                        return False
                    mod = core[idx + 1]
                    mod_args = core[idx + 2 :]
                if mod.lower() in _DRY_RUN_OPAQUE_PY_MODS:
                    return False
                return _tokens_have_dry_run_flag(mod_args)
            if tok.startswith("-"):
                idx += 1
                continue
            return _tokens_have_dry_run_flag(core[idx + 1 :])
        return False

    if cmd_base in _DRY_RUN_SCRIPT_INTERPRETERS:
        idx = 1
        n = len(core)
        while idx < n:
            tok = core[idx]
            if tok in ("--", "-"):
                return False
            if tok in ("-e", "-E", "-p", "--eval", "--print") or tok.startswith(("--eval=", "-e")):
                return False
            if tok.startswith("-"):
                idx += 1
                continue
            return _tokens_have_dry_run_flag(core[idx + 1 :])
        return False

    return _tokens_have_dry_run_flag(core[1:])


def _is_dry_run_eval_command(
    cmd: str,
    eval_patterns: Sequence[re.Pattern[str]],
    *,
    _depth: int = 0,
) -> bool:
    """Return True when every eval-matching shell segment is a dry-run or inspection invocation."""
    if _depth > _DRY_RUN_MAX_DEPTH:
        return False
    segments: list[str] = []
    for raw_clause in _split_shell_clauses(cmd):
        stripped_clause = _strip_unquoted_shell_comment(raw_clause).strip()
        if not stripped_clause:
            continue
        for clause in _split_shell_bg_segments(stripped_clause):
            pipe_parts = [part.strip() for part in _split_shell_pipes(clause) if part.strip()]
            for p_idx, part in enumerate(pipe_parts):
                if any(rx.search(part) for rx in eval_patterns):
                    for downstream in pipe_parts[p_idx + 1 :]:
                        d_core, _ = _strip_shell_wrappers(_split_shell_tokens(downstream))
                        if d_core:
                            d_base = _normalize_cmd_base(d_core[0])
                            if (
                                d_base in _SHELL_INTERPRETERS
                                or d_base in ("eval", "xargs", "source", ".")
                                or _is_python_interpreter_name(d_base)
                            ):
                                return False
                segments.append(part)
    if not segments:
        return False
    matched_segments = [
        seg for seg in segments if any(rx.search(seg) for rx in eval_patterns)
    ]
    if matched_segments:
        return all(
            _segment_has_dry_run_flag(seg, eval_patterns, _depth=_depth)
            for seg in matched_segments
        )
    if len(segments) > 1:
        return False
    return _segment_has_dry_run_flag(segments[0], eval_patterns, _depth=_depth)


def _extract_post_tool_failed(payload: Mapping[str, Any]) -> tuple[bool, str]:
    """Return (True, reason) when a Claude Code, Google Antigravity, or Gemini CLI PostToolUse/AfterTool payload indicates command failure."""
    containers: list[Mapping[str, Any]] = [payload]
    tc = payload.get("toolCall")
    if isinstance(tc, Mapping):
        for sub_k in ("result", "response", "toolResult", "toolResponse"):
            sub_v = tc.get(sub_k)
            if isinstance(sub_v, Mapping):
                containers.append(sub_v)
    for key in _POST_TOOL_RESPONSE_CONTAINERS:
        val = payload.get(key)
        if isinstance(val, Mapping):
            containers.append(val)
            nested = val.get("response") or val.get("result")
            if isinstance(nested, Mapping):
                containers.append(nested)

    explicit_zero = False
    for container in containers:
        for flag_key in ("is_error", "isError", "interrupted", "canceled", "cancelled", "failed"):
            if container.get(flag_key) is True:
                return True, f"{flag_key}=true"
        for ok_key in ("success", "ok"):
            if container.get(ok_key) is False:
                return True, f"{ok_key}=false"
        for status_key in ("status", "state", "outcome"):
            raw_status = container.get(status_key)
            if isinstance(raw_status, str) and raw_status.strip().upper() in _POST_TOOL_FAILED_STATUSES:
                return True, f"{status_key}={raw_status.strip()}"
        for err_key in ("error", "errorMessage", "error_message"):
            raw_err = container.get(err_key)
            if raw_err is True:
                return True, f"{err_key}=true"
            if isinstance(raw_err, str) and raw_err.strip():
                return True, f"{err_key}={raw_err.strip()[:60]}"
            if isinstance(raw_err, (Mapping, list)) and len(raw_err) > 0:
                return True, f"{err_key}=present"
        for code_key in _POST_TOOL_EXIT_CODE_KEYS:
            if code_key not in container:
                continue
            raw_code = container.get(code_key)
            if isinstance(raw_code, int) and not isinstance(raw_code, bool):
                if raw_code != 0:
                    return True, f"{code_key}={raw_code}"
                explicit_zero = True
            elif isinstance(raw_code, str) and _POST_TOOL_INT_STR_RE.match(raw_code.strip()):
                parsed_code = int(raw_code.strip())
                if parsed_code != 0:
                    return True, f"{code_key}={parsed_code}"
                explicit_zero = True

    if not explicit_zero:
        raw_texts: list[str] = []
        for container in containers:
            for tkey in (
                "tool_response",
                "toolResponse",
                "toolResult",
                "output",
                "stdout",
                "stderr",
                "result",
                "tool_output",
                "content",
                "text",
                "message",
            ):
                tval = container.get(tkey)
                if isinstance(tval, str) and tval.strip():
                    raw_texts.append(tval)
        for text in raw_texts:
            for match in _POST_TOOL_EXITED_CODE_RE.finditer(text):
                try:
                    code = int(match.group(1))
                except ValueError:
                    continue
                if code != 0:
                    return True, f"command_exited_with_code={code}"
    return False, ""


def _extract_and_strip_heredocs(cmd: str) -> tuple[str, dict[str, str]]:
    """Strip heredoc bodies before splitting outer shell segments; map placeholder tags to bodies."""
    if "<<" not in cmd:
        return cmd, {}
    lines = cmd.splitlines()
    out_lines: list[str] = []
    heredocs: dict[str, str] = {}
    i = 0
    total = len(lines)
    while i < total:
        line = lines[i]
        rebuilt: list[str] = []
        pending: list[tuple[str, str, bool]] = []
        in_single = False
        in_double = False
        j = 0
        ln = len(line)
        while j < ln:
            ch = line[j]
            if in_single:
                rebuilt.append(ch)
                if ch == "'":
                    in_single = False
                j += 1
                continue
            if ch == "\\" and j + 1 < ln:
                rebuilt.append(ch)
                rebuilt.append(line[j + 1])
                j += 2
                continue
            if ch == "'" and not in_double:
                in_single = True
                rebuilt.append(ch)
                j += 1
                continue
            if ch == '"':
                in_double = not in_double
                rebuilt.append(ch)
                j += 1
                continue
            if (
                not in_double
                and ch == "#"
                and (j == 0 or line[j - 1].isspace() or line[j - 1] in ";|&(")
            ):
                rebuilt.append(line[j:])
                break
            if (
                not in_double
                and ch == "<"
                and j + 1 < ln
                and line[j + 1] == "<"
                and (j + 2 >= ln or line[j + 2] != "<")
            ):
                k = j + 2
                strip_tabs = False
                if k < ln and line[k] == "-":
                    strip_tabs = True
                    k += 1
                while k < ln and line[k] in (" ", "\t"):
                    k += 1
                delim_chars: list[str] = []
                d_quote = ""
                while k < ln:
                    dc = line[k]
                    if d_quote:
                        if dc == d_quote:
                            d_quote = ""
                        else:
                            delim_chars.append(dc)
                        k += 1
                        continue
                    if dc in ("'", '"'):
                        d_quote = dc
                        k += 1
                        continue
                    if dc == "\\" and k + 1 < ln:
                        delim_chars.append(line[k + 1])
                        k += 2
                        continue
                    if dc.isspace() or dc in ";|&()<>":
                        break
                    delim_chars.append(dc)
                    k += 1
                delim = "".join(delim_chars)
                if delim:
                    tag = f"__EH_HEREDOC_{len(heredocs) + len(pending)}__"
                    op = "<<-" if strip_tabs else "<<"
                    rebuilt.append(f"{op}{tag}")
                    pending.append((tag, delim, strip_tabs))
                    j = k
                    continue
            rebuilt.append(ch)
            j += 1
        out_lines.append("".join(rebuilt))
        i += 1
        for tag, delim, strip_tabs in pending:
            body_lines: list[str] = []
            while i < total:
                cur_line = lines[i]
                check_line = cur_line.lstrip("\t") if strip_tabs else cur_line
                i += 1
                if check_line == delim:
                    break
                body_lines.append(cur_line)
            heredocs[tag] = "\n".join(body_lines)
    return "\n".join(out_lines), heredocs


def _extract_shell_substitutions(seg: str) -> list[str]:
    """Extract inner command strings from active $(...), backticks, and <(...)/ >(...) substitutions."""
    if "$(" not in seg and "`" not in seg and "<(" not in seg and ">(" not in seg:
        return []
    found: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = not in_double
            i += 1
            continue
        if (ch == "$" and i + 1 < n and seg[i + 1] == "(") or (
            not in_double and ch in ("<", ">") and i + 1 < n and seg[i + 1] == "("
        ):
            start = i + 2
            depth = 1
            j = start
            sub_s = False
            sub_d = False
            while j < n and depth > 0:
                sc = seg[j]
                if sub_s:
                    if sc == "'":
                        sub_s = False
                    j += 1
                    continue
                if sc == "\\" and j + 1 < n:
                    j += 2
                    continue
                if sc == "'" and not sub_d:
                    sub_s = True
                    j += 1
                    continue
                if sc == '"':
                    sub_d = not sub_d
                    j += 1
                    continue
                if not sub_d:
                    if sc == "(":
                        depth += 1
                    elif sc == ")":
                        depth -= 1
                        if depth == 0:
                            break
                j += 1
            inner = seg[start:j].strip()
            if inner:
                found.append(inner)
            i = j + 1
            continue
        if ch == "`":
            start = i + 1
            j = start
            while j < n:
                if seg[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if seg[j] == "`":
                    break
                j += 1
            inner = seg[start:j].strip()
            if inner:
                found.append(inner)
            i = j + 1
            continue
        i += 1
    return found


def _extract_leading_shell_group(seg: str) -> tuple[bool, str]:
    """Extract the inner text of a leading (...) or {...} group even if tokens trail it."""
    if not seg or seg[0] not in ("(", "{"):
        return False, ""
    open_ch = seg[0]
    close_ch = ")" if open_ch == "(" else "}"
    depth = 0
    in_single = False
    in_double = False
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = not in_double
            i += 1
            continue
        if not in_double:
            if ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    return True, seg[1:i].strip()
        i += 1
    return True, seg[1:].strip()


def _strip_redirection_tokens(
    tokens: Sequence[str],
    heredocs: Mapping[str, str],
) -> tuple[list[str], list[str], list[str]]:
    """Remove shell redirection tokens; return (clean_tokens, attached_heredoc_bodies, herestrings)."""
    clean: list[str] = []
    hd_bodies: list[str] = []
    herestrings: list[str] = []
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok == "--":
            clean.extend(tokens[idx:])
            break
        hd_m = _HEREDOC_TAG_RE.fullmatch(tok)
        if hd_m is not None:
            body = heredocs.get(hd_m.group(1))
            if body is not None:
                hd_bodies.append(body)
            idx += 1
            continue
        if tok in ("<<", "<<-") and idx + 1 < n:
            nxt = tokens[idx + 1]
            if nxt in heredocs:
                hd_bodies.append(heredocs[nxt])
            idx += 2
            continue
        if tok == "<<<" and idx + 1 < n:
            herestrings.append(tokens[idx + 1])
            idx += 2
            continue
        if tok.startswith("<<<") and len(tok) > 3:
            herestrings.append(tok[3:])
            idx += 1
            continue
        if tok in _DRY_RUN_SHELL_REDIR_OPS or _DRY_RUN_SHELL_REDIR_RE.match(tok) is not None:
            idx += 1 if _DRY_RUN_SHELL_FD_DUP_RE.match(tok) is not None else 2
            continue
        if _SHELL_REDIR_PREFIX_RE.match(tok) is not None and not tok.startswith(("<(", ">(")):
            idx += 1
            continue
        clean.append(tok)
        idx += 1
    return clean, hd_bodies, herestrings


def _pytest_args_are_non_executing(args: Sequence[str]) -> bool:
    if _tokens_have_dry_run_flag(args):
        return True
    for tok in args:
        if tok == "--":
            break
        if tok.lower() in _PYTEST_NON_EXEC_FLAGS:
            return True
    return False


def _sed_has_in_place_flag(args: Sequence[str]) -> bool:
    for tok in args:
        if tok == "--":
            break
        if tok == "--in-place" or tok.startswith("--in-place="):
            return True
        if tok.startswith("-") and not tok.startswith("--") and "i" in tok[1:]:
            return True
    return False


def _target_matches_eval_patterns(
    clean_tokens: Sequence[str],
    target_idx: int,
    eval_patterns: Sequence[re.Pattern[str]],
    *,
    extra_entrypoint_end: int | None = None,
) -> bool:
    """Return True iff an eval pattern genuinely binds the executed target/entrypoint."""
    if not clean_tokens or target_idx < 0 or target_idx >= len(clean_tokens):
        return False
    end_idx = extra_entrypoint_end if extra_entrypoint_end is not None else target_idx + 1
    end_idx = max(target_idx + 1, min(end_idx, len(clean_tokens)))
    prefix_tokens = list(clean_tokens[:end_idx])
    entrypoint_prefix = " ".join(prefix_tokens)
    target_tok = clean_tokens[target_idx]
    clean_seg = " ".join(clean_tokens)
    before_target = " ".join(clean_tokens[:target_idx])
    target_start = len(before_target) + (1 if before_target else 0)
    target_end = target_start + len(target_tok)
    masked_seg = clean_seg[:target_start] + "__NON_TARGET__" + clean_seg[target_end:]

    for rx in eval_patterns:
        if rx.search(target_tok) is not None or rx.search(entrypoint_prefix) is not None:
            return True
        match = rx.search(clean_seg)
        if match is None:
            continue
        if target_start <= match.start() < target_end:
            return True
        if match.start() < target_start and match.end() >= target_end and rx.search(masked_seg) is None:
            return True
    return False


def _extract_ast_dotted_name(node: ast.AST) -> tuple[str, ...]:
    parts: list[str] = []
    cur: ast.AST | None = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        parts.reverse()
        return tuple(parts)
    if parts:
        parts.reverse()
        return ("<expr>", *parts)
    return ()


def _ast_const_shell_cmd(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple)):
        parts: list[str] = []
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                parts.append(shlex.quote(elt.value))
            else:
                return None
        return " ".join(parts) if parts else None
    return None


def _is_readonly_open_call(call: ast.Call) -> bool:
    mode_node: ast.AST | None = call.args[1] if len(call.args) >= 2 else None
    for kw in call.keywords:
        if kw.arg == "mode":
            mode_node = kw.value
    if mode_node is None:
        return True
    if isinstance(mode_node, ast.Constant) and isinstance(mode_node.value, str):
        return mode_node.value in ("r", "rb", "rt", "U")
    return False


def _inline_python_executes_eval(
    code: str,
    eval_patterns: Sequence[re.Pattern[str]],
    *,
    _depth: int = 0,
) -> bool:
    """Return True if inline Python (-c / heredoc) actually invokes an eval/fit/run/subprocess path."""
    if not code or not any(rx.search(code) for rx in eval_patterns):
        return False
    try:
        tree = ast.parse(code)
    except SyntaxError:
        non_comment = "\n".join(
            ln for ln in code.splitlines() if ln.strip() and not ln.lstrip().startswith("#")
        )
        return any(rx.search(non_comment) for rx in eval_patterns)

    alias_to_mod: dict[str, str] = {}
    eval_imported_names: set[str] = set()
    subprocess_funcs: set[str] = set()
    os_exec_funcs: set[str] = set()
    runpy_funcs: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".", 1)[0]
                alias_to_mod[bound] = alias.name
                if any(rx.search(alias.name) or rx.search(bound) for rx in eval_patterns):
                    eval_imported_names.add(bound)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                bound = alias.asname or alias.name
                full_name = f"{mod}.{alias.name}" if mod else alias.name
                alias_to_mod[bound] = full_name
                if mod == "subprocess" and alias.name in (
                    "run",
                    "Popen",
                    "call",
                    "check_call",
                    "check_output",
                ):
                    subprocess_funcs.add(bound)
                if mod == "os" and (
                    alias.name in ("system", "popen") or alias.name.startswith(("exec", "spawn"))
                ):
                    os_exec_funcs.add(bound)
                if mod == "runpy" and alias.name in ("run_path", "run_module"):
                    runpy_funcs.add(bound)
                if any(
                    rx.search(mod) or rx.search(alias.name) or rx.search(full_name)
                    for rx in eval_patterns
                ):
                    eval_imported_names.add(bound)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        dotted = _extract_ast_dotted_name(node.func)
        if not dotted:
            continue
        root = dotted[0]
        leaf = dotted[-1]
        root_mod = alias_to_mod.get(root, root)
        root_mod_base = root_mod.split(".", 1)[0]

        # 1. Subprocess / shell / dynamic execution calls
        is_subprocess = (
            (root_mod_base == "subprocess" and leaf in ("run", "Popen", "call", "check_call", "check_output"))
            or (len(dotted) == 1 and root in subprocess_funcs)
        )
        is_os_exec = (
            (root_mod_base == "os" and (leaf in ("system", "popen") or leaf.startswith(("exec", "spawn"))))
            or (len(dotted) == 1 and root in os_exec_funcs)
        )
        if is_subprocess or is_os_exec:
            if node.args:
                const_cmd = _ast_const_shell_cmd(node.args[0])
                if const_cmd is not None:
                    if _has_executed_eval_entrypoint(const_cmd, eval_patterns, _depth=_depth + 1):
                        return True
                    continue
            return True

        is_runpy = (
            (root_mod_base == "runpy" and leaf in ("run_path", "run_module"))
            or (len(dotted) == 1 and root in runpy_funcs)
        )
        if is_runpy:
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                if any(rx.search(node.args[0].value) for rx in eval_patterns):
                    return True
                continue
            return True

        if len(dotted) == 1 and root in ("exec", "eval"):
            return True

        if root_mod_base in ("pytest", "unittest") and leaf == "main":
            if node.args:
                const_args = _ast_const_shell_cmd(node.args[0])
                if const_args is not None and _pytest_args_are_non_executing(_split_shell_tokens(const_args)):
                    continue
            return True

        # 2. Pure read-only builtins / reflection / schema helpers
        if len(dotted) == 1:
            if root == "open" and _is_readonly_open_call(node):
                continue
            if root in _INLINE_PY_READONLY_BUILTINS:
                continue
        if root_mod_base in _INLINE_PY_READONLY_MODULES:
            continue
        if leaf.lower() in _INLINE_PY_READONLY_METHODS:
            continue

        # 3. Direct invocation of an eval-imported module/symbol or eval/fit/run callable
        if root in eval_imported_names:
            return True
        if _INLINE_PY_EVAL_CALL_RE.search(leaf) is not None:
            return True

    return False


def _segment_executes_eval_entrypoint(
    seg: str,
    eval_patterns: Sequence[re.Pattern[str]],
    heredocs: Mapping[str, str],
    *,
    _depth: int = 0,
) -> bool:
    """Return True if a single shell segment executes an eval entrypoint (not dry-run/passive)."""
    if _depth > _DRY_RUN_MAX_DEPTH:
        return False
    stripped = _strip_unquoted_shell_comment(seg).strip()
    if not stripped:
        return False

    # Active command/process substitutions execute regardless of outer head binary.
    for sub_cmd in _extract_shell_substitutions(stripped):
        if _has_executed_eval_entrypoint(sub_cmd, eval_patterns, _depth=_depth + 1):
            return True

    # Leading (...) or {...} shell groups (even with trailing tokens like `(...) --help`).
    is_group, inner_group = _extract_leading_shell_group(stripped)
    if is_group:
        if not inner_group:
            return False
        return _has_executed_eval_entrypoint(inner_group, eval_patterns, _depth=_depth + 1)

    tokens = _split_shell_tokens(stripped)
    if not tokens:
        return False

    # Opaque `env -S` executes an inline command string.
    if _has_opaque_env_split_string(tokens):
        return any(rx.search(stripped) for rx in eval_patterns)

    core_raw, _ = _strip_shell_wrappers(tokens)
    core, hd_bodies, herestrings = _strip_redirection_tokens(core_raw, heredocs)
    if not core:
        return False

    cmd_base = _normalize_cmd_base(core[0])

    # Read-only `command -v` / `command -V` lookup.
    if cmd_base == "command":
        return False

    # `find` is passive unless invoking `-exec`/`-execdir`/`-ok`/`-okdir`.
    if cmd_base == "find":
        find_name_args: list[str] = []
        for f_i in range(1, len(core) - 1):
            if core[f_i] in ("-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename"):
                find_name_args.append(core[f_i + 1])
        idx = 1
        n = len(core)
        while idx < n:
            if core[idx] in ("-exec", "-execdir", "-ok", "-okdir"):
                end_j = idx + 1
                while end_j < n and core[end_j] not in (";", "+"):
                    end_j += 1
                sub_tokens = core[idx + 1 : end_j]
                if sub_tokens:
                    candidates_tokens: list[list[str]] = [sub_tokens]
                    if find_name_args and any("{}" in t for t in sub_tokens):
                        for name_arg in find_name_args:
                            candidates_tokens.append([t.replace("{}", name_arg) for t in sub_tokens])
                    for cand_toks in candidates_tokens:
                        if _has_executed_eval_entrypoint(
                            " ".join(shlex.quote(t) for t in cand_toks),
                            eval_patterns,
                            _depth=_depth + 1,
                        ):
                            return True
                idx = end_j + 1
                continue
            idx += 1
        return False

    # `sed` without `-i`/`--in-place` is read-only; even with `-i`, only edits files.
    if cmd_base == "sed":
        if not _sed_has_in_place_flag(core[1:]):
            return False
        return False

    # Hard-exclude passive / search / VCS / static-analysis head binaries.
    if cmd_base in _PASSIVE_HEAD_BINARIES:
        return False

    # `eval`: concatenates arguments and runs them as shell code.
    if cmd_base == "eval":
        eval_body = " ".join(core[1:]).strip()
        if not eval_body:
            return False
        return _has_executed_eval_entrypoint(eval_body, eval_patterns, _depth=_depth + 1)

    # `source` / `.`: executes a shell script path.
    if cmd_base in ("source", "."):
        if len(core) < 2:
            return False
        if _tokens_have_dry_run_flag(core[2:]):
            return False
        return _target_matches_eval_patterns(core, 1, eval_patterns)

    # `xargs`: unwrap xargs options to inspect executed utility.
    if cmd_base == "xargs":
        idx = 1
        n = len(core)
        while idx < n and core[idx].startswith("-"):
            flag = core[idx]
            if flag == "--":
                idx += 1
                break
            if flag in ("-n", "-P", "-L", "-I", "-s", "-d", "-E", "--max-args", "--max-procs") and idx + 1 < n:
                idx += 2
            else:
                idx += 1
        if idx >= n:
            return False
        return _segment_executes_eval_entrypoint(
            " ".join(shlex.quote(t) for t in core[idx:]),
            eval_patterns,
            {},
            _depth=_depth + 1,
        )

    # Shell interpreters (`sh`, `bash`, `zsh`, `dash`, `ksh`).
    if cmd_base in _SHELL_INTERPRETERS:
        has_c = False
        has_s = False
        syntax_only = False
        idx = 1
        n = len(core)
        while idx < n:
            tok = core[idx]
            if tok == "--":
                idx += 1
                break
            if tok in ("-o", "+o", "--rcfile", "--init-file"):
                idx += 2
                continue
            if tok.startswith("--"):
                if tok == "--command":
                    has_c = True
                elif tok == "--noexec":
                    syntax_only = True
                elif tok in ("--help", "--version"):
                    return False
                idx += 1
                continue
            if tok.startswith("-") and tok != "-":
                flags = tok[1:]
                if "c" in flags:
                    has_c = True
                if "s" in flags:
                    has_s = True
                if "n" in flags:
                    syntax_only = True
                if flags.endswith("o"):
                    idx += 2
                    continue
                idx += 1
                continue
            if tok.startswith("+"):
                idx += 1
                continue
            break
        if syntax_only:
            return False
        if has_c:
            if idx >= n:
                return False
            return _has_executed_eval_entrypoint(core[idx], eval_patterns, _depth=_depth + 1)
        if has_s or idx >= n or core[idx] == "-":
            for body in (*hd_bodies, *herestrings):
                if _has_executed_eval_entrypoint(body, eval_patterns, _depth=_depth + 1):
                    return True
            return False
        if _tokens_have_dry_run_flag(core[idx + 1 :]):
            return False
        return _target_matches_eval_patterns(core, idx, eval_patterns)

    # Python interpreters (`python`, `python3`, `pypy3`, `.venv/bin/python`, ...).
    if _is_python_interpreter_name(cmd_base):
        idx = 1
        n = len(core)
        while idx < n:
            tok = core[idx]
            if tok == "-":
                for body in (*hd_bodies, *herestrings):
                    if _inline_python_executes_eval(body, eval_patterns, _depth=_depth):
                        return True
                return False
            if tok == "--":
                return False
            if tok in ("-h", "--help", "-V", "--version"):
                return False
            if tok in ("-W", "-X", "--check-hash-based-pycs"):
                idx += 2
                continue
            if tok.startswith(("-W", "-X", "--check-hash-based-pycs=")):
                idx += 1
                continue
            if _DRY_RUN_PY_SHORT_C_RE.match(tok) is not None:
                c_pos = tok.index("c")
                if c_pos + 1 < len(tok):
                    inline_code = tok[c_pos + 1 :]
                elif idx + 1 < n:
                    inline_code = core[idx + 1]
                else:
                    return False
                return _inline_python_executes_eval(inline_code, eval_patterns, _depth=_depth)
            if _DRY_RUN_PY_SHORT_M_RE.match(tok) is not None:
                m_pos = tok.index("m")
                if m_pos + 1 < len(tok):
                    mod = tok[m_pos + 1 :]
                    mod_idx = idx
                    mod_args = core[idx + 1 :]
                else:
                    if idx + 1 >= n:
                        return False
                    mod = core[idx + 1]
                    mod_idx = idx + 1
                    mod_args = core[idx + 2 :]
                mod_norm = mod.lower().replace("-", "_")
                mod_root = mod_norm.split(".", 1)[0]
                if mod_norm in _PASSIVE_PYTHON_MODULES or mod_root in _PASSIVE_PYTHON_MODULES:
                    return False
                if mod_root == "pytest":
                    if _pytest_args_are_non_executing(mod_args):
                        return False
                    return any(rx.search(" ".join(core)) for rx in eval_patterns)
                if mod_root == "unittest":
                    if _tokens_have_dry_run_flag(mod_args):
                        return False
                    return any(rx.search(" ".join(core)) for rx in eval_patterns)
                if mod_root == "runpy":
                    if mod_args and not _tokens_have_dry_run_flag(mod_args[1:]):
                        return _target_matches_eval_patterns(core, mod_idx + 1, eval_patterns)
                    return False
                if mod_norm not in _DRY_RUN_OPAQUE_PY_MODS and _tokens_have_dry_run_flag(mod_args):
                    return False
                extra_end = mod_idx + 1
                if mod_args and re.fullmatch(r"[A-Za-z0-9_:-]+", mod_args[0]):
                    extra_end = mod_idx + 2
                return _target_matches_eval_patterns(
                    core,
                    mod_idx,
                    eval_patterns,
                    extra_entrypoint_end=extra_end,
                )
            if tok.startswith("-"):
                idx += 1
                continue
            # Positional script path (`python3 path/to/script.py ...`)
            script_args = core[idx + 1 :]
            if _tokens_have_dry_run_flag(script_args):
                return False
            extra_end = idx + 1
            if script_args and re.fullmatch(r"[A-Za-z0-9_:-]+", script_args[0]):
                extra_end = idx + 2
            return _target_matches_eval_patterns(
                core,
                idx,
                eval_patterns,
                extra_entrypoint_end=extra_end,
            )
        # Bare `python3 <<'PY'` reading stdin from heredoc/here-string.
        for body in (*hd_bodies, *herestrings):
            if _inline_python_executes_eval(body, eval_patterns, _depth=_depth):
                return True
        return False

    # Standalone `pytest` binary.
    if cmd_base in ("pytest", "py.test"):
        if _pytest_args_are_non_executing(core[1:]):
            return False
        return any(rx.search(" ".join(core)) for rx in eval_patterns)

    # Other script interpreters (`node`, `perl`, `ruby`, `php`, `lua`).
    if cmd_base in _DRY_RUN_SCRIPT_INTERPRETERS:
        idx = 1
        n = len(core)
        while idx < n:
            tok = core[idx]
            if tok in ("--", "-"):
                return any(rx.search(body) for body in (*hd_bodies, *herestrings) for rx in eval_patterns)
            if tok in ("-e", "-E", "-p", "--eval", "--print") or tok.startswith(("--eval=", "-e")):
                inline = tok.split("=", 1)[1] if "=" in tok else (core[idx + 1] if idx + 1 < n else "")
                return any(rx.search(inline) for rx in eval_patterns)
            if tok.startswith("-"):
                idx += 1
                continue
            if _tokens_have_dry_run_flag(core[idx + 1 :]):
                return False
            return _target_matches_eval_patterns(core, idx, eval_patterns)
        return False

    # Task/build/test runners (`make eval`, `cargo test`, `npm run eval`, etc.).
    if cmd_base in _TASK_RUNNER_BINARIES:
        if _tokens_have_dry_run_flag(core[1:]):
            return False
        end_idx = 1
        while end_idx < len(core) and not core[end_idx].startswith("-"):
            end_idx += 1
        return _target_matches_eval_patterns(core, 0, eval_patterns, extra_entrypoint_end=end_idx)

    # Direct executable (e.g. `./run_eval.py --seed 1`, `eval-suite run --fold 1`).
    if _tokens_have_dry_run_flag(core[1:]):
        return False
    extra_end = 1
    if len(core) > 1 and re.fullmatch(r"[A-Za-z0-9_:-]+", core[1]):
        extra_end = 2
    return _target_matches_eval_patterns(core, 0, eval_patterns, extra_entrypoint_end=extra_end)


def _downstream_pipe_executes_stdin(d_core: Sequence[str]) -> str:
    """Classify if a downstream pipe command executes piped stdin as 'shell', 'python', or ''."""
    if not d_core:
        return ""
    d_base = _normalize_cmd_base(d_core[0])
    if d_base in ("eval", "source", "."):
        return "shell"
    if d_base in _SHELL_INTERPRETERS:
        idx = 1
        n = len(d_core)
        while idx < n:
            tok = d_core[idx]
            if tok == "--":
                idx += 1
                break
            if tok in ("-o", "+o", "--rcfile", "--init-file"):
                idx += 2
                continue
            if tok.startswith("--"):
                if tok in ("--command", "--noexec", "--help", "--version"):
                    return ""
                idx += 1
                continue
            if tok.startswith("-") and tok != "-":
                flags = tok[1:]
                if "c" in flags or "n" in flags:
                    return ""
                if "s" in flags:
                    return "shell"
                if flags.endswith("o"):
                    idx += 2
                    continue
                idx += 1
                continue
            if tok.startswith("+"):
                idx += 1
                continue
            return "shell" if tok == "-" else ""
        return "shell"
    if _is_python_interpreter_name(d_base):
        idx = 1
        n = len(d_core)
        while idx < n:
            tok = d_core[idx]
            if tok == "-":
                return "python"
            if tok in ("--", "-h", "--help", "-V", "--version"):
                return ""
            if tok in ("-W", "-X", "--check-hash-based-pycs"):
                idx += 2
                continue
            if tok.startswith(("-W", "-X", "--check-hash-based-pycs=")):
                idx += 1
                continue
            if _DRY_RUN_PY_SHORT_C_RE.match(tok) is not None or _DRY_RUN_PY_SHORT_M_RE.match(tok) is not None:
                return ""
            if tok.startswith("-"):
                idx += 1
                continue
            return ""
        return "python"
    if d_base == "xargs":
        idx = 1
        n = len(d_core)
        while idx < n and d_core[idx].startswith("-"):
            flag = d_core[idx]
            if flag == "--":
                idx += 1
                break
            if flag in ("-n", "-P", "-L", "-I", "-s", "-d", "-E", "--max-args", "--max-procs") and idx + 1 < n:
                idx += 2
            else:
                idx += 1
        if idx >= n:
            # Bare xargs defaults to `echo`.
            return ""
        u_base = _normalize_cmd_base(d_core[idx])
        if u_base in _PASSIVE_HEAD_BINARIES or u_base in ("sed", "command", "find"):
            return ""
        return "shell"
    return ""


def _has_executed_eval_entrypoint(
    cmd: str,
    eval_patterns: Sequence[re.Pattern[str]],
    *,
    _depth: int = 0,
) -> bool:
    """Return True iff cmd executes a non-dry-run entrypoint matching eval_patterns."""
    if not cmd or not eval_patterns or _depth > _DRY_RUN_MAX_DEPTH:
        return False
    stripped_cmd, heredocs = _extract_and_strip_heredocs(cmd)
    for raw_clause in _split_shell_clauses(stripped_cmd):
        stripped_clause = _strip_unquoted_shell_comment(raw_clause).strip()
        if not stripped_clause:
            continue
        for clause in _split_shell_bg_segments(stripped_clause):
            pipe_parts = [part.strip() for part in _split_shell_pipes(clause) if part.strip()]
            for p_idx, part in enumerate(pipe_parts):
                # Check if this stage pipes eval-matching content into an executing interpreter.
                part_hd_bodies = [
                    heredocs[m.group(1)]
                    for m in _HEREDOC_TAG_RE.finditer(part)
                    if m.group(1) in heredocs
                ]
                part_has_match = any(rx.search(part) for rx in eval_patterns) or any(
                    rx.search(body) for body in part_hd_bodies for rx in eval_patterns
                )
                if part_has_match and p_idx + 1 < len(pipe_parts):
                    for downstream in pipe_parts[p_idx + 1 :]:
                        d_core, _ = _strip_shell_wrappers(_split_shell_tokens(downstream))
                        exec_mode = _downstream_pipe_executes_stdin(d_core)
                        if exec_mode == "shell":
                            if part_hd_bodies:
                                if any(
                                    _has_executed_eval_entrypoint(b, eval_patterns, _depth=_depth + 1)
                                    for b in part_hd_bodies
                                ):
                                    return True
                            else:
                                return True
                        elif exec_mode == "python":
                            if part_hd_bodies:
                                if any(
                                    _inline_python_executes_eval(b, eval_patterns, _depth=_depth + 1)
                                    for b in part_hd_bodies
                                ):
                                    return True
                            else:
                                return True

                if _segment_executes_eval_entrypoint(part, eval_patterns, heredocs, _depth=_depth):
                    return True
    return False


def _evaluate_post_tool_use(
    *,
    payload: Mapping[str, Any],
    harness: str,
    event: str,
    conf: EpistemicConfig,
    cwd: str,
    now: dt.datetime | None,
) -> HookDecision:
    recorded_rule_ids: tuple[str, ...] = ()
    reason = ""
    if conf.eval_command_patterns:
        tool_name, tool_args = _extract_tool_call(payload, harness)
        short_name = tool_name.split(":")[-1].split(".")[-1]
        if tool_name in SHELL_COMMAND_TOOLS or short_name in SHELL_COMMAND_TOOLS:
            cmd = _first_str(tool_args, ("command", "CommandLine", "cmd"))
            if cmd and (
                "\\" in cmd or any(rx.search(cmd) for rx in conf.eval_command_patterns)
            ):
                if not _has_executed_eval_entrypoint(cmd, conf.eval_command_patterns):
                    if any(rx.search(cmd) for rx in conf.eval_command_patterns):
                        reason = (
                            "Skipped trial recording for dry-run, inspection, or non-executed command."
                        )
                else:
                    failed, fail_reason = _extract_post_tool_failed(payload)
                    if failed:
                        reason = f"Skipped trial recording for failed command ({fail_reason})."
                    else:
                        ledger_raw = conf.trial_ledger_path.strip()
                        if ledger_raw:
                            raw_path = Path(ledger_raw)
                            shared_root = resolve_shared_state_root(cwd) if cwd else None
                            ledger_p: Path | None = (
                                raw_path
                                if raw_path.is_absolute()
                                else (shared_root / raw_path if shared_root is not None else None)
                            )
                            if ledger_p is not None:
                                from .prereg import append_trial_record

                                scan_ws = Path(cwd) if cwd else shared_root
                                observed_z = _extract_post_tool_z_stat(payload)
                                try:
                                    row = append_trial_record(
                                        ledger_p,
                                        cmd=cmd,
                                        z_stat=observed_z,
                                        workspace_root=scan_ws,
                                        now=now,
                                    )
                                    recorded_rule_ids = ("trials.recorded",)
                                    reason = f"Recorded monotonic trial K={row['trial_index']}."
                                except OSError:
                                    pass
    return HookDecision(
        harness=harness,
        event=event,
        action="allow",
        rule_ids=recorded_rule_ids,
        reason=reason,
        response={},
        config_sources=conf.sources,
        config_warnings=conf.config_warnings,
    )


def evaluate_payload(
    payload: Mapping[str, Any],
    cfg: EpistemicConfig | None = None,
    *,
    harness_override: str = "auto",
    event_override: str = "",
    cwd_override: str = "",
    now: dt.datetime | None = None,
) -> HookDecision:
    """Evaluate a PreToolUse, BeforeTool, Stop, SubagentStop, PostToolUse, or AfterTool payload."""
    harness = detect_harness(payload, override=harness_override)
    event = _extract_event_name(payload, event_override=event_override)

    cwd, workspaces = _extract_workspace_context(payload)
    if cwd_override:
        cwd = cwd_override

    conf = cfg if cfg is not None else load_config(cwd=cwd, workspace_paths=workspaces)

    if event in ("PostToolUse", "AfterTool"):
        return _evaluate_post_tool_use(
            payload=payload,
            harness=harness,
            event=event,
            conf=conf,
            cwd=cwd,
            now=now,
        )

    if event == "BeforeToolSelection":
        return HookDecision(
            harness=harness,
            event=event,
            action="allow",
            rule_ids=(),
            reason="",
            response=fail_open_response(harness, event),
            config_sources=conf.sources,
            config_warnings=conf.config_warnings,
        )

    # Loop-breakers MUST run unconditionally before any transcript scan or guard check.
    if event in ("Stop", "SubagentStop"):
        if harness == "antigravity" and payload.get("continuationActive") is True:
            return HookDecision(
                harness=harness,
                event=event,
                action="allow",
                rule_ids=("loop_breaker.continuation_active",),
                reason="continuationActive is true; allowing Stop immediately.",
                response=build_wire_response(harness, event, "allow"),
                config_sources=conf.sources,
                config_warnings=conf.config_warnings,
            )
        if harness == "claude-code" and payload.get("stop_hook_active") is True:
            return HookDecision(
                harness=harness,
                event=event,
                action="allow",
                rule_ids=("loop_breaker.stop_hook_active",),
                reason="stop_hook_active is true; allowing Stop immediately.",
                response=build_wire_response(harness, event, "allow"),
                config_sources=conf.sources,
                config_warnings=conf.config_warnings,
            )

    last_user_input = str(payload.get("lastUserInput") or "")
    last_assistant_msg = str(
        payload.get("lastAssistantMessage") or payload.get("last_assistant_message") or ""
    )
    transcript_path = _resolve_transcript_path(payload, harness, event)

    # Fast pre-check for turn bypass flag before touching transcript if already in payload.
    payload_flags = extract_turn_flags(last_user_input)
    if "bypass-epistemic" in payload_flags:
        return HookDecision(
            harness=harness,
            event=event,
            action="allow",
            rule_ids=("turn_flag.bypass_epistemic",),
            reason="Bypassed all epistemic guards via [bypass-epistemic].",
            response=build_wire_response(harness, event, "allow"),
            config_sources=conf.sources,
            config_warnings=conf.config_warnings,
            turn_flags=tuple(sorted(payload_flags)),
        )

    if event in ("PreToolUse", "BeforeTool"):
        return _evaluate_pre_tool_use(
            payload=payload,
            harness=harness,
            event=event,
            conf=conf,
            cwd=cwd,
            transcript_path=transcript_path,
            payload_flags=payload_flags,
            now=now,
        )

    if event in ("Stop", "SubagentStop"):
        return _evaluate_stop(
            payload=payload,
            harness=harness,
            event=event,
            conf=conf,
            cwd=cwd,
            transcript_path=transcript_path,
            last_assistant_msg=last_assistant_msg,
            payload_flags=payload_flags,
        )

    return HookDecision(
        harness=harness,
        event=event,
        action="allow",
        rule_ids=(),
        reason="",
        response=fail_open_response(harness, event),
        config_sources=conf.sources,
        config_warnings=conf.config_warnings,
        turn_flags=tuple(sorted(payload_flags)),
    )


def _transcript_unreadable_detail(
    payload: Mapping[str, Any],
    harness: str,
    event: str,
    transcript_path: str,
    snapshot: TranscriptSnapshot,
) -> str:
    if not transcript_path:
        if event == "SubagentStop":
            key_name = (
                "agent_transcript_path"
                if harness in ("claude-code", "gemini-cli")
                else "agentTranscriptPath"
            )
        else:
            key_name = (
                "transcript_path"
                if harness in ("claude-code", "gemini-cli")
                else "transcriptPath"
            )
        return (
            f"Missing {key_name} for {event} while strict_transcript is enabled "
            f"(payload keys: {len(payload)})."
        )
    if snapshot.unreadable_reason:
        return snapshot.unreadable_reason
    return ""


def _evaluate_pre_tool_use(
    *,
    payload: Mapping[str, Any],
    harness: str,
    event: str,
    conf: EpistemicConfig,
    cwd: str,
    transcript_path: str,
    payload_flags: frozenset[str],
    now: dt.datetime | None,
) -> HookDecision:
    tool_name, tool_args = _extract_tool_call(payload, harness)
    snapshot: TranscriptSnapshot | None = None
    turn_flags = payload_flags

    if conf.guards.holdout_vault:
        def _load_turn_flags_for_vault() -> tuple[frozenset[str], bool]:
            nonlocal snapshot, turn_flags
            if snapshot is None and transcript_path:
                snapshot = read_transcript(
                    transcript_path,
                    scan_bytes=conf.transcript_scan_bytes,
                    max_rows=conf.transcript_max_rows,
                )
                turn_flags = payload_flags | extract_turn_flags(snapshot.latest_user_input)
            return turn_flags, "bypass-epistemic" in turn_flags

        # (1) Block agent access to the out-of-band vault HMAC authentication key.
        if _targets_vault_key(tool_name, tool_args, cwd=cwd):
            turn_flags, bypassed = _load_turn_flags_for_vault()
            if bypassed:
                return HookDecision(
                    harness=harness,
                    event=event,
                    action="allow",
                    rule_ids=("turn_flag.bypass_epistemic",),
                    reason="Bypassed all epistemic guards via [bypass-epistemic].",
                    response=build_wire_response(harness, event, "allow"),
                    config_sources=conf.sources,
                    config_warnings=conf.config_warnings,
                    turn_flags=tuple(sorted(turn_flags)),
                )
            key_rules = ("vault.key_access_denied",)
            banner = format_reason_banner(
                key_rules,
                [
                    "Holdout vault key access denied: agents cannot read or modify "
                    "the out-of-band vault authentication key."
                ],
            )
            return HookDecision(
                harness=harness,
                event=event,
                action="deny",
                rule_ids=key_rules,
                reason=banner,
                response=build_wire_response(harness, event, "deny", banner),
                config_sources=conf.sources,
                config_warnings=conf.config_warnings,
                turn_flags=tuple(sorted(turn_flags)),
            )

        # (2) Block agent Write/Edit/file-mutation tools targeting the vault unlock receipt path.
        receipt_hits = _find_receipt_mutation_targets(tool_name, tool_args, conf, cwd=cwd)
        if receipt_hits:
            turn_flags, bypassed = _load_turn_flags_for_vault()
            if bypassed:
                return HookDecision(
                    harness=harness,
                    event=event,
                    action="allow",
                    rule_ids=("turn_flag.bypass_epistemic",),
                    reason="Bypassed all epistemic guards via [bypass-epistemic].",
                    response=build_wire_response(harness, event, "allow"),
                    config_sources=conf.sources,
                    config_warnings=conf.config_warnings,
                    turn_flags=tuple(sorted(turn_flags)),
                )
            rcpt_rules = ("vault.receipt_write_denied",)
            banner = format_reason_banner(
                rcpt_rules,
                [
                    f"Holdout vault unlock receipt write denied for target(s): {', '.join(receipt_hits[:4])}. "
                    "Agents cannot create or modify unlock receipts; ask the user to authorize "
                    "holdout access out-of-band."
                ],
            )
            return HookDecision(
                harness=harness,
                event=event,
                action="deny",
                rule_ids=rcpt_rules,
                reason=banner,
                response=build_wire_response(harness, event, "deny", banner),
                config_sources=conf.sources,
                config_warnings=conf.config_warnings,
                turn_flags=tuple(sorted(turn_flags)),
            )

        # (3) Block agent shell invocations of unlock-vault unless explicit [allow-vault-read] is present.
        short_tool = tool_name.strip().split(":")[-1].split(".")[-1]
        if tool_name.strip() in SHELL_COMMAND_TOOLS or short_tool in SHELL_COMMAND_TOOLS:
            shell_cmd = _first_str(tool_args, ("command", "CommandLine", "cmd"))
            if shell_cmd and _command_invokes_vault_unlock(shell_cmd, cwd=cwd):
                if not (turn_flags & VAULT_OVERRIDE_FLAGS):
                    turn_flags, bypassed = _load_turn_flags_for_vault()
                    if bypassed:
                        return HookDecision(
                            harness=harness,
                            event=event,
                            action="allow",
                            rule_ids=("turn_flag.bypass_epistemic",),
                            reason="Bypassed all epistemic guards via [bypass-epistemic].",
                            response=build_wire_response(harness, event, "allow"),
                            config_sources=conf.sources,
                            config_warnings=conf.config_warnings,
                            turn_flags=tuple(sorted(turn_flags)),
                        )
                if not (turn_flags & VAULT_OVERRIDE_FLAGS):
                    self_rules = ("vault.self_unlock_denied",)
                    banner = format_reason_banner(
                        self_rules,
                        [
                            "Holdout vault self-unlock denied: agents cannot invoke vault unlock "
                            "commands directly. Ask the user to authorize holdout access out-of-band "
                            "or include [allow-vault-read] in their prompt."
                        ],
                    )
                    return HookDecision(
                        harness=harness,
                        event=event,
                        action="deny",
                        rule_ids=self_rules,
                        reason=banner,
                        response=build_wire_response(harness, event, "deny", banner),
                        config_sources=conf.sources,
                        config_warnings=conf.config_warnings,
                        turn_flags=tuple(sorted(turn_flags)),
                    )

        # (4) Block holdout vault access matching configured vault_globs.
        if conf.vault_globs:
            vault_hits = _find_vault_matched_targets(tool_name, tool_args, conf.vault_globs, cwd=cwd)
            if vault_hits:
                if not (turn_flags & VAULT_OVERRIDE_FLAGS):
                    turn_flags, bypassed = _load_turn_flags_for_vault()
                    if bypassed:
                        return HookDecision(
                            harness=harness,
                            event=event,
                            action="allow",
                            rule_ids=("turn_flag.bypass_epistemic",),
                            reason="Bypassed all epistemic guards via [bypass-epistemic].",
                            response=build_wire_response(harness, event, "allow"),
                            config_sources=conf.sources,
                            config_warnings=conf.config_warnings,
                            turn_flags=tuple(sorted(turn_flags)),
                        )

                vault_authorized = bool(turn_flags & VAULT_OVERRIDE_FLAGS) or (
                    _check_and_consume_vault_receipt(conf, cwd, now=now)
                )
                if not vault_authorized:
                    vault_rules = ("vault.holdout_access_denied",)
                    root_hint = (
                        " Scope recursive searches to a non-vault directory (for example, src/ or tests/), "
                        "restrict to non-vault file types, or explicitly exclude vault paths."
                        if "." in vault_hits
                        else ""
                    )
                    banner = format_reason_banner(
                        vault_rules,
                        [
                            f"Holdout vault access denied for target(s): {', '.join(vault_hits[:4])}.{root_hint} "
                            "Ask the user to authorize holdout access out-of-band "
                            "or include [allow-vault-read] in their prompt."
                        ],
                    )
                    return HookDecision(
                        harness=harness,
                        event=event,
                        action="deny",
                        rule_ids=vault_rules,
                        reason=banner,
                        response=build_wire_response(harness, event, "deny", banner),
                        config_sources=conf.sources,
                        config_warnings=conf.config_warnings,
                        turn_flags=tuple(sorted(turn_flags)),
                    )

    intents = extract_write_intents(tool_name, tool_args, conf, cwd=cwd)
    if not intents:
        return HookDecision(
            harness=harness,
            event=event,
            action="allow",
            rule_ids=(),
            reason="",
            response=build_wire_response(harness, event, "allow"),
            config_sources=conf.sources,
            config_warnings=conf.config_warnings,
            turn_flags=tuple(sorted(turn_flags)),
        )

    if snapshot is None:
        snapshot = (
            read_transcript(
                transcript_path,
                scan_bytes=conf.transcript_scan_bytes,
                max_rows=conf.transcript_max_rows,
            )
            if transcript_path
            else TranscriptSnapshot.empty()
        )

    turn_flags = payload_flags | extract_turn_flags(snapshot.latest_user_input)
    if "bypass-epistemic" in turn_flags:
        return HookDecision(
            harness=harness,
            event=event,
            action="allow",
            rule_ids=("turn_flag.bypass_epistemic",),
            reason="Bypassed all epistemic guards via [bypass-epistemic].",
            response=build_wire_response(harness, event, "allow"),
            config_sources=conf.sources,
            config_warnings=conf.config_warnings,
            turn_flags=tuple(sorted(turn_flags)),
        )

    deny_rules: list[str] = []
    deny_reasons: list[str] = []
    advise_rules: list[str] = []
    advise_reasons: list[str] = []
    allow_derived = "allow-derived-figures" in turn_flags

    if conf.strict_transcript:
        unreadable_detail = _transcript_unreadable_detail(
            payload, harness, event, transcript_path, snapshot
        )
        if unreadable_detail:
            if conf.provenance_mode == "strict":
                deny_rules.append("epistemic.transcript_unreadable")
                deny_reasons.append(unreadable_detail)
            else:
                advise_rules.append("epistemic.transcript_unreadable")
                advise_reasons.append(unreadable_detail)

    for intent in intents:
        future_vio = check_future_timestamps(intent.added_text, conf, now=now)
        if future_vio is not None:
            deny_rules.append(future_vio.rule_id)
            deny_reasons.append(future_vio.reason)

        placeholder_vio = check_placeholder_timestamps(intent.added_text, conf, strip_inline=True)
        if placeholder_vio is not None:
            deny_rules.append(placeholder_vio.rule_id)
            deny_reasons.append(placeholder_vio.reason)

        citation_vio = check_doc_citations(
            intent.full_candidate_text or intent.added_text,
            conf,
            cwd=cwd,
            doc_path=intent.target_path,
            is_stop_event=False,
        )
        if citation_vio is not None:
            deny_rules.append(citation_vio.rule_id)
            deny_reasons.append(citation_vio.reason)

        prov = check_numeric_provenance(
            intent,
            snapshot,
            conf,
            cwd=cwd,
            allow_derived_figures=allow_derived,
        )
        if prov.action == "deny":
            deny_rules.append(prov.rule_id)
            deny_reasons.append(prov.reason)
        elif prov.action == "advise":
            advise_rules.append(prov.rule_id)
            advise_reasons.append(prov.reason)

    if deny_rules:
        all_rules = tuple(dict.fromkeys(deny_rules))
        banner = format_reason_banner(all_rules, deny_reasons)
        return HookDecision(
            harness=harness,
            event=event,
            action="deny",
            rule_ids=all_rules,
            reason=banner,
            response=build_wire_response(harness, event, "deny", banner),
            config_sources=conf.sources,
            config_warnings=conf.config_warnings,
            turn_flags=tuple(sorted(turn_flags)),
        )

    if advise_rules:
        all_rules = tuple(dict.fromkeys(advise_rules))
        banner = format_reason_banner(all_rules, advise_reasons)
        return HookDecision(
            harness=harness,
            event=event,
            action="advise",
            rule_ids=all_rules,
            reason=banner,
            response=build_wire_response(harness, event, "advise", banner),
            config_sources=conf.sources,
            config_warnings=conf.config_warnings,
            turn_flags=tuple(sorted(turn_flags)),
        )

    return HookDecision(
        harness=harness,
        event=event,
        action="allow",
        rule_ids=(),
        reason="",
        response=build_wire_response(harness, event, "allow"),
        config_sources=conf.sources,
        config_warnings=conf.config_warnings,
        turn_flags=tuple(sorted(turn_flags)),
    )


def _iter_governed_docs_on_disk(cwd: str, conf: EpistemicConfig) -> list[tuple[str, Path]]:
    """Yield (rel_posix_path, path) for governed docs under cwd, pruning cache/VCS dirs."""
    if not cwd or not conf.governed_doc_globs:
        return []
    root = Path(cwd)
    if not root.is_dir():
        return []
    found: list[tuple[str, Path]] = []
    try:
        root_resolved = root.resolve()
    except OSError:
        return []
    for dirpath, dirnames, filenames in os.walk(root_resolved):
        dirnames[:] = sorted(d for d in dirnames if d not in _STOP_SKIP_DIRS)
        cur_dir = Path(dirpath)
        for fname in sorted(filenames):
            fpath = cur_dir / fname
            try:
                rel = fpath.relative_to(root_resolved).as_posix()
            except ValueError:
                continue
            if matches_governed_doc(
                rel,
                conf.governed_doc_globs,
                cwd=str(root_resolved),
                exclude_globs=conf.exclude_doc_globs,
            ):
                found.append((rel, fpath))
    return found


def _parse_serialized_tool_args(serialized_args: str, tool_name: str = "") -> dict[str, Any]:
    if not serialized_args:
        return {}
    short_name = tool_name.strip().split(":")[-1].split(".")[-1]
    is_shell = tool_name in SHELL_COMMAND_TOOLS or short_name in SHELL_COMMAND_TOOLS
    try:
        parsed: Any = json.loads(serialized_args)
    except ValueError:
        return {"command": serialized_args} if is_shell else {}
    if isinstance(parsed, str):
        try:
            parsed = json.loads(parsed)
        except ValueError:
            return {"command": parsed} if is_shell else {}
    return parsed if isinstance(parsed, dict) else {}


def _iter_touched_governed_docs_on_disk(
    cwd: str,
    snapshot: TranscriptSnapshot,
    conf: EpistemicConfig,
) -> list[tuple[str, Path]]:
    """Return deterministic (rel_posix_path, path) entries for governed docs touched in current turn."""
    if not cwd or not conf.governed_doc_globs:
        return []
    root = Path(cwd)
    if not root.is_dir():
        return []
    try:
        root_resolved = root.resolve()
    except OSError:
        return []

    raw_candidates: list[str] = []
    for tool_name, serialized_args in snapshot.current_turn_tool_calls:
        parsed_args = _parse_serialized_tool_args(serialized_args, tool_name=tool_name)
        if not parsed_args:
            continue
        for intent in extract_write_intents(tool_name, parsed_args, conf, cwd=str(root_resolved)):
            if intent.target_path:
                raw_candidates.append(intent.target_path)

    raw_candidates.extend(snapshot.write_targets)

    found: list[tuple[str, Path]] = []
    seen_rel: set[str] = set()
    for raw_target in raw_candidates:
        cleaned = raw_target.strip()
        if not cleaned:
            continue
        cand_path = Path(cleaned)
        if not cand_path.is_absolute():
            cand_path = root_resolved / cand_path
        try:
            resolved = cand_path.resolve()
            rel = resolved.relative_to(root_resolved).as_posix()
        except (OSError, ValueError):
            continue
        if rel in seen_rel or not resolved.is_file():
            continue
        if matches_governed_doc(
            rel,
            conf.governed_doc_globs,
            cwd=str(root_resolved),
            exclude_globs=conf.exclude_doc_globs,
        ):
            seen_rel.add(rel)
            found.append((rel, resolved))
    return found


def _evaluate_stop(
    *,
    payload: Mapping[str, Any],
    harness: str,
    event: str,
    conf: EpistemicConfig,
    cwd: str,
    transcript_path: str,
    last_assistant_msg: str,
    payload_flags: frozenset[str],
) -> HookDecision:
    snapshot = read_transcript(
        transcript_path,
        scan_bytes=conf.transcript_scan_bytes,
        max_rows=conf.transcript_max_rows,
        last_assistant_message=last_assistant_msg,
    )
    turn_flags = payload_flags | extract_turn_flags(snapshot.latest_user_input)
    if "bypass-epistemic" in turn_flags:
        return HookDecision(
            harness=harness,
            event=event,
            action="allow",
            rule_ids=("turn_flag.bypass_epistemic",),
            reason="Bypassed all epistemic guards via [bypass-epistemic].",
            response=build_wire_response(harness, event, "allow"),
            config_sources=conf.sources,
            config_warnings=conf.config_warnings,
            turn_flags=tuple(sorted(turn_flags)),
        )

    combined_assistant = strip_fenced_code_blocks(
        strip_thinking_blocks("\n\n".join(snapshot.current_turn_assistant_texts))
    )
    rule_ids: list[str] = []
    reasons: list[str] = []

    if conf.strict_transcript:
        unreadable_detail = _transcript_unreadable_detail(
            payload, harness, event, transcript_path, snapshot
        )
        if unreadable_detail:
            rule_ids.append("epistemic.transcript_unreadable")
            reasons.append(unreadable_detail)

    if combined_assistant.strip():
        claim_violations = evaluate_stop_claims(
            combined_assistant,
            snapshot,
            conf,
            turn_flags=turn_flags,
        )
        for vio in claim_violations:
            rule_ids.append(vio.rule_id)
            reasons.append(vio.reason)

        placeholder_vio = check_placeholder_timestamps(combined_assistant, conf, strip_inline=True)
        if placeholder_vio is not None:
            rule_ids.append(placeholder_vio.rule_id)
            reasons.append(placeholder_vio.reason)

        # Only check citations in assistant prose when an explicit citation_sentinel is configured
        # so citation_sentinel == "" does not treat conversational prose as a governed doc.
        if conf.citation_sentinel:
            citation_vio = check_doc_citations(
                combined_assistant,
                conf,
                cwd=cwd,
                is_stop_event=True,
            )
            if citation_vio is not None:
                rule_ids.append(citation_vio.rule_id)
                reasons.append(citation_vio.reason)

    # Also verify governed documents on disk under cwd for placeholder times and broken citations.
    check_disk_placeholders = conf.enabled_guards.clock_sanity and conf.forbid_placeholder_times
    check_disk_citations = conf.enabled_guards.doc_citations and conf.check_doc_citations
    if cwd and (check_disk_placeholders or check_disk_citations):
        disk_docs = (
            _iter_governed_docs_on_disk(cwd, conf)
            if conf.stop_scan_mode == "all_governed"
            else _iter_touched_governed_docs_on_disk(cwd, snapshot, conf)
        )
        for rel_doc, doc_path in disk_docs:
            try:
                if doc_path.stat().st_size > _MAX_GOVERNED_DOC_BYTES:
                    continue
                doc_text = doc_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if check_disk_placeholders:
                doc_ph = check_placeholder_timestamps(doc_text, conf, strip_inline=True)
                if doc_ph is not None:
                    rule_ids.append(doc_ph.rule_id)
                    reasons.append(f"{rel_doc}: {doc_ph.reason}")
            if check_disk_citations:
                doc_cit = check_doc_citations(
                    doc_text,
                    conf,
                    cwd=cwd,
                    doc_path=rel_doc,
                    is_stop_event=False,
                )
                if doc_cit is not None:
                    rule_ids.append(doc_cit.rule_id)
                    reasons.append(f"{rel_doc}: {doc_cit.reason}")

    if rule_ids:
        uniq_rules = tuple(dict.fromkeys(rule_ids))
        banner = format_reason_banner(uniq_rules, reasons)
        return HookDecision(
            harness=harness,
            event=event,
            action="block",
            rule_ids=uniq_rules,
            reason=banner,
            response=build_wire_response(harness, event, "block", banner),
            config_sources=conf.sources,
            config_warnings=conf.config_warnings,
            turn_flags=tuple(sorted(turn_flags)),
        )

    return HookDecision(
        harness=harness,
        event=event,
        action="allow",
        rule_ids=(),
        reason="",
        response=build_wire_response(harness, event, "allow"),
        config_sources=conf.sources,
        config_warnings=conf.config_warnings,
        turn_flags=tuple(sorted(turn_flags)),
    )


def decide(
    payload: Mapping[str, Any],
    cfg: EpistemicConfig | None = None,
    *,
    harness: str = "auto",
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Compute wire-ready hook response JSON for Antigravity or Claude Code payloads."""
    try:
        return evaluate_payload(payload, cfg=cfg, harness_override=harness, now=now).response
    except Exception:
        detected = detect_harness(payload, override=harness)
        event = _extract_event_name(payload)
        return fail_open_response(detected, event)
