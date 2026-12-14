"""Standalone Git-preregistered experiment & report validator (check-report)."""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tempfile
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .clock import _strip_line_col_suffix, decode_file_uri, parse_iso_timestamp
from .config import (
    EpistemicConfig,
    ReportConfig,
    glob_to_regex,
    load_config,
)
from .config import (
    load_toml_text as load_toml_text,
)
from .config import (
    parse_toml_subset as parse_toml_subset,
)
from .provenance import _contains_figure_with_boundary, extract_decimal_figures
from .transcript import strip_fenced_code_blocks

VALID_CHECK_STATUSES: frozenset[str] = frozenset({"pass", "fail", "needs_reader"})

_FENCE_OPEN_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})([^\n]*)$")
_HEADING_RE = re.compile(r"^[ \t]{0,3}(#{1,6})[ \t]+(.+?)[ \t]*#*$")
_TABLE_SEP_RE = re.compile(r"^[ \t]*\|?[ \t]*:?-{3,}:?[ \t]*(?:\|[ \t]*:?-{3,}:?[ \t]*)+\|?[ \t]*$")

_DELTA_HEADER_RE = re.compile(
    r"(?:\b(?:delta|diff|difference|gap|lift|change|minus)\b|Δ)",
    re.IGNORECASE,
)
_BRACKET_INTERVAL_RE = re.compile(
    r"\[\s*(-?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?)\s*,\s*(-?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?)\s*\]"
)
_INTERVAL_RE = re.compile(
    r"(?:\[\s*-?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?\s*,\s*-?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?\s*\]"
    r"|\b\d{2}%\s*CI\b|\bCI\b|±|\+/-|\bSE\b|\bbootstrap\b|\bp[- ]?value\b)",
    re.IGNORECASE,
)
_EXACT_COUNT_DISCLOSURE_RE = re.compile(
    r"\b(?:exact[\s-]?count|non-resampled|no[\s-]?resample|deterministic|exhaustive|census|zero\s+sampling\s+variance)\b",
    re.IGNORECASE,
)
_UNPAIRED_DELTA_NOTE_RE = re.compile(
    r"\b(?:paired\s+quantities\s+omitted|pre-?computed\s+delta|single-series\s+delta|unpaired\s+delta)\b",
    re.IGNORECASE,
)
_SOURCE_TABLE_HEADER_RE = re.compile(
    r"\b(?:grade|evidence|strength|epistemic|tier)\b",
    re.IGNORECASE,
)
_SOURCE_TABLE_REF_RE = re.compile(
    r"\b(?:source|reference|citation|claim|paper|url|study|link)\b",
    re.IGNORECASE,
)
_EXTERNAL_SECTION_RE = re.compile(
    r"\b(?:external\s+sources?|literature|references?|prior\s+work|evidence\s+table)\b",
    re.IGNORECASE,
)
_ANSWER_VERDICT_RE = re.compile(
    r"\b(?:yes|no|pass|passed|fail|failed|reduced|increased|improved|regressed|reproduced|"
    r"confirmed|rejected|supported|falsified|outperformed|equivalent|unchanged|verdict|answer)\b",
    re.IGNORECASE,
)
_MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\)")
_BACKTICK_RE = re.compile(r"`([^`\n]{2,200})`")
_NUMERIC_CELL_RE = re.compile(r"-?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?")
_WORD_RE = re.compile(r"[a-zA-Z0-9_]{2,}")

_STOPWORDS: frozenset[str] = frozenset(
    {
        "am",
        "an",
        "as",
        "at",
        "be",
        "by",
        "do",
        "go",
        "he",
        "if",
        "in",
        "is",
        "it",
        "me",
        "my",
        "no",
        "of",
        "on",
        "or",
        "so",
        "to",
        "up",
        "us",
        "we",
        "all",
        "and",
        "any",
        "are",
        "but",
        "can",
        "did",
        "for",
        "get",
        "got",
        "had",
        "has",
        "her",
        "him",
        "his",
        "how",
        "its",
        "let",
        "may",
        "new",
        "not",
        "now",
        "off",
        "one",
        "our",
        "out",
        "own",
        "per",
        "put",
        "run",
        "saw",
        "say",
        "see",
        "she",
        "the",
        "too",
        "top",
        "try",
        "two",
        "use",
        "via",
        "was",
        "way",
        "who",
        "why",
        "yes",
        "yet",
        "you",
        "this",
        "that",
        "with",
        "from",
        "into",
        "over",
        "under",
        "does",
        "when",
        "what",
        "which",
        "where",
        "their",
        "there",
        "have",
        "will",
        "would",
        "should",
        "could",
        "about",
        "after",
        "before",
        "between",
        "using",
        "based",
        "without",
        "within",
        "across",
        "whether",
    }
)

_DEFAULT_VALID_GRADES: tuple[str, ...] = ("measured", "argued", "asserted")
_DEFAULT_REGISTRATION_PATTERNS: tuple[str, ...] = (
    "registration*",
    "hypothes*",
    "prereg*",
    "*registration*",
    "*hypothes*",
    "*prereg*",
)

_SCRIPT_EXTENSIONS: frozenset[str] = frozenset({".py", ".sh"})
_TEXT_LOG_EXTENSIONS: frozenset[str] = frozenset({".log", ".txt", ".json", ".jsonl", ".csv", ".tsv"})
_ALL_ARTIFACT_EXTENSIONS: frozenset[str] = _SCRIPT_EXTENSIONS | _TEXT_LOG_EXTENSIONS | frozenset(
    {".parquet", ".duckdb", ".sqlite"}
)


@dataclass(frozen=True)
class MarkdownSection:
    """Parsed Markdown heading section ignoring fenced code blocks."""

    heading: str
    level: int
    start_line: int
    end_line: int
    body: str


@dataclass(frozen=True)
class MarkdownTable:
    """Parsed GitHub-Flavored Markdown table outside fenced code blocks."""

    headers: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]
    start_line: int
    end_line: int
    section_heading: str


@dataclass(frozen=True)
class CheckResult:
    """Result of one preregistration / report integrity check."""

    name: str
    status: str  # "pass" | "fail" | "needs_reader"
    summary: str
    evidence: tuple[str, ...] = ()

    @property
    def check_id(self) -> str:
        return self.name

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "summary": self.summary,
            "evidence": list(self.evidence),
        }


@dataclass(frozen=True)
class ReportAudit:
    """Complete 12-check triaged audit output for check-report."""

    brief_path: str
    report_path: str
    logs_dir: str
    repo_root: str
    checks: tuple[CheckResult, ...]
    strict_reader: bool = False

    @property
    def verdict(self) -> str:
        if any(c.status == "fail" for c in self.checks):
            return "fail"
        if any(c.status == "needs_reader" for c in self.checks):
            return "needs_reader"
        return "pass"

    @property
    def passed(self) -> bool:
        if self.strict_reader:
            return self.verdict == "pass"
        return self.verdict != "fail"

    @property
    def exit_code(self) -> int:
        return 0 if self.passed else 1

    def to_dict(self) -> dict[str, Any]:
        counts = {
            "pass": sum(1 for c in self.checks if c.status == "pass"),
            "fail": sum(1 for c in self.checks if c.status == "fail"),
            "needs_reader": sum(1 for c in self.checks if c.status == "needs_reader"),
        }
        return {
            "brief": self.brief_path,
            "report": self.report_path,
            "logs": self.logs_dir,
            "root": self.repo_root,
            "strict_reader": self.strict_reader,
            "verdict": self.verdict,
            "passed": self.passed,
            "exit_code": self.exit_code,
            "counts": counts,
            "checks": [c.to_dict() for c in self.checks],
        }


_MAX_EVIDENCE_SCAN_BYTES: int = 2 * 1024 * 1024
_MAX_BRIEF_HASH_BYTES: int = 2 * 1024 * 1024
_MAX_DISCOVERED_BRIEFS: int = 512
_BRIEF_HASH_CACHE_MAX: int = 2048
_CMD_PREVIEW_MAX_CHARS: int = 200
_BRIEF_HASH_CACHE: OrderedDict[tuple[str, int, int], tuple[str, str]] = OrderedDict()

_CMD_REDACT_ENV_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|AUTH|CREDENTIAL|PRIVATE_KEY|COOKIE)[A-Z0-9_]*)="
    r"('[^']*'|\"[^\"]*\"|\S+)"
)
_CMD_REDACT_FLAG_RE = re.compile(
    r"(?i)(--(?:api[-_]?key|access[-_]?token|auth[-_]?token|token|secret|password|passwd|bearer|client[-_]?secret))"
    r"(?:=(\S+)|\s+('[^']*'|\"[^\"]*\"|\S+))"
)
_CMD_REDACT_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
_CMD_REDACT_URL_CRED_RE = re.compile(r"(https?://)([^/\s:@]+:[^/\s@]+)@")
_CMD_REDACT_PROVIDER_KEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|"
    r"AKIA[0-9A-Z]{12,}|AIza[0-9A-Za-z_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
)

_BRIEF_SCAN_SKIP_DIRS: frozenset[str] = frozenset(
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
        ".agents",
    }
)


def clear_brief_hash_cache() -> None:
    """Clear the in-process stat-keyed brief hash cache."""
    _BRIEF_HASH_CACHE.clear()


def _lock_file(fd: int) -> None:
    if sys.platform != "win32":
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX)


def _unlock_file(fd: int) -> None:
    if sys.platform != "win32":
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)


def compute_git_blob_sha(data: bytes) -> str:
    """Compute the exact Git object-model blob SHA-1 digest without invoking a subprocess."""
    header = f"blob {len(data)}\0".encode("ascii")
    return hashlib.sha1(header + data).hexdigest()


def _compute_file_hashes_with_stat(resolved_path: Path, st: os.stat_result) -> tuple[str, str]:
    cache_key = (str(resolved_path), st.st_mtime_ns, st.st_size)
    cached = _BRIEF_HASH_CACHE.get(cache_key)
    if cached is not None:
        _BRIEF_HASH_CACHE.move_to_end(cache_key)
        return cached
    data = resolved_path.read_bytes()
    digest = (hashlib.sha256(data).hexdigest(), compute_git_blob_sha(data))
    _BRIEF_HASH_CACHE[cache_key] = digest
    while len(_BRIEF_HASH_CACHE) > _BRIEF_HASH_CACHE_MAX:
        _BRIEF_HASH_CACHE.popitem(last=False)
    return digest


def compute_file_hashes(path: Path) -> tuple[str, str]:
    """Return (sha256_hex, git_blob_sha1_hex) for a file on disk using an in-process stat cache."""
    resolved = Path(os.path.realpath(str(path)))
    st = resolved.stat()
    return _compute_file_hashes_with_stat(resolved, st)


def _normalize_brief_hash_map(raw_map: Mapping[str, Any]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for rel, entry in sorted(raw_map.items()):
        if isinstance(entry, Mapping):
            out[str(rel)] = {
                "sha256": str(entry.get("sha256") or ""),
                "git_blob": str(entry.get("git_blob") or ""),
            }
    return out


def compute_brief_manifest_sha256(brief_hashes: Mapping[str, Mapping[str, str]]) -> str:
    """Compute canonical SHA-256 digest over a brief_hashes mapping."""
    canonical = _normalize_brief_hash_map(brief_hashes)
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _format_cmd_preview(cmd: str, max_len: int = _CMD_PREVIEW_MAX_CHARS) -> str:
    """Return a whitespace-normalized, secret-redacted command preview bounded to max_len chars."""
    if not cmd or not cmd.strip():
        return ""
    collapsed = " ".join(cmd.split())
    redacted = _CMD_REDACT_URL_CRED_RE.sub(r"\1<REDACTED>@", collapsed)
    redacted = _CMD_REDACT_ENV_RE.sub(r"\1=<REDACTED>", redacted)
    redacted = _CMD_REDACT_FLAG_RE.sub(r"\1=<REDACTED>", redacted)
    redacted = _CMD_REDACT_BEARER_RE.sub(r"\1<REDACTED>", redacted)
    redacted = _CMD_REDACT_PROVIDER_KEY_RE.sub("<REDACTED>", redacted)
    if len(redacted) <= max_len:
        return redacted
    if max_len <= 3:
        return redacted[:max_len]
    return redacted[: max_len - 3].rstrip() + "..."


def discover_prereg_brief_hashes(
    workspace_root: Path,
    *,
    explicit_brief: Path | None = None,
    cmd: str = "",
) -> tuple[dict[str, dict[str, str]], str]:
    """Discover live preregistration brief files under workspace_root and hash their contents.

    Prioritizes command-referenced directories, active ``experiments/**`` paths, and newest
    ``mtime_ns`` descending up to ``_MAX_DISCOVERED_BRIEFS`` (512), using pure-Python
    ``hashlib`` with an in-process ``(abs_path, mtime_ns, size)`` cache (0 git subprocesses).

    Returns (brief_hashes_by_rel_posix, primary_brief_rel_posix).
    """
    hashes: dict[str, dict[str, str]] = {}
    try:
        root_res = Path(os.path.realpath(str(workspace_root)))
    except OSError:
        return hashes, ""

    norm_cmd = cmd.replace("\\", "/") if cmd else ""

    def _hash_explicit(fpath: Path) -> str:
        try:
            f_res = Path(os.path.realpath(str(fpath)))
            st = f_res.stat()
            if not f_res.is_file() or st.st_size > _MAX_BRIEF_HASH_BYTES:
                return ""
            sha256_hex, blob_hex = _compute_file_hashes_with_stat(f_res, st)
        except OSError:
            return ""
        try:
            rel = f_res.relative_to(root_res).as_posix()
        except ValueError:
            rel = f_res.name
        hashes[rel] = {"sha256": sha256_hex, "git_blob": blob_hex}
        return rel

    explicit_rel = ""
    if explicit_brief is not None:
        exp_p = explicit_brief if explicit_brief.is_absolute() else (root_res / explicit_brief)
        explicit_rel = _hash_explicit(exp_p)

    if root_res.is_dir():
        candidates: list[tuple[int, int, int, str, Path, os.stat_result]] = []
        seen_rels: set[str] = {explicit_rel} if explicit_rel else set()
        for dirpath, dirnames, filenames in os.walk(root_res):
            dirnames[:] = sorted(d for d in dirnames if d not in _BRIEF_SCAN_SKIP_DIRS)
            cur_dir = Path(dirpath)
            for fname in filenames:
                if not _matches_any_glob(fname, _DEFAULT_REGISTRATION_PATTERNS):
                    continue
                if Path(fname).suffix.lower() in _SCRIPT_EXTENSIONS:
                    continue
                fpath = cur_dir / fname
                try:
                    f_res = Path(os.path.realpath(str(fpath)))
                    st = f_res.stat()
                    if not f_res.is_file() or st.st_size > _MAX_BRIEF_HASH_BYTES:
                        continue
                except OSError:
                    continue
                try:
                    rel = f_res.relative_to(root_res).as_posix()
                except ValueError:
                    rel = f_res.name
                if rel in seen_rels:
                    continue
                seen_rels.add(rel)
                parent_dir = Path(rel).parent.as_posix()
                cmd_hit = (
                    0
                    if (norm_cmd and parent_dir and parent_dir != "." and parent_dir in norm_cmd)
                    else 1
                )
                in_experiments = (
                    0 if (rel.startswith("experiments/") or "/experiments/" in rel) else 1
                )
                candidates.append((cmd_hit, in_experiments, -st.st_mtime_ns, rel, f_res, st))

        candidates.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
        remaining_slots = max(0, _MAX_DISCOVERED_BRIEFS - len(hashes))
        for _cmd_hit, _in_exp, _neg_mtime, rel, f_res, st in candidates[:remaining_slots]:
            try:
                sha256_hex, blob_hex = _compute_file_hashes_with_stat(f_res, st)
            except OSError:
                continue
            hashes[rel] = {"sha256": sha256_hex, "git_blob": blob_hex}

    sorted_hashes = dict(sorted(hashes.items()))
    if explicit_rel and explicit_rel in sorted_hashes:
        return sorted_hashes, explicit_rel
    if len(sorted_hashes) == 1:
        return sorted_hashes, next(iter(sorted_hashes))
    if sorted_hashes and norm_cmd:
        for rel in sorted(sorted_hashes):
            parent_dir = Path(rel).parent.as_posix()
            if parent_dir and parent_dir != "." and parent_dir in norm_cmd:
                return sorted_hashes, rel
    return sorted_hashes, sorted(sorted_hashes)[0] if sorted_hashes else ""


def _parse_trial_rows_from_bytes(raw: bytes) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped.decode("utf-8", errors="replace"))
        except ValueError:
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return rows


def reconstruct_trial_brief_hashes(
    rows: Sequence[Mapping[str, Any]],
) -> list[dict[str, dict[str, str]] | None]:
    """Reconstruct the full brief_hashes mapping for every row in a trial ledger.

    Transparently resolves full keyframe rows, ``brief_hashes_unchanged`` rows, and
    ``brief_hashes_delta`` rows. Rows without a brief snapshot yield ``None``.
    """
    out: list[dict[str, dict[str, str]] | None] = []
    prev_map: dict[str, dict[str, str]] | None = None
    for row in rows:
        raw_full = row.get("brief_hashes")
        if isinstance(raw_full, Mapping):
            cur = _normalize_brief_hash_map(raw_full)
            prev_map = cur
            out.append({k: dict(v) for k, v in cur.items()})
            continue

        raw_delta = row.get("brief_hashes_delta")
        if isinstance(raw_delta, Mapping):
            cur = {k: dict(v) for k, v in (prev_map or {}).items()}
            removed = raw_delta.get("removed")
            if isinstance(removed, list):
                for rem_key in removed:
                    cur.pop(str(rem_key), None)
            added = raw_delta.get("added_or_changed")
            if not isinstance(added, Mapping):
                added = raw_delta.get("changed_or_added")
            if isinstance(added, Mapping):
                for rel, entry in added.items():
                    if entry is None:
                        cur.pop(str(rel), None)
                    elif isinstance(entry, Mapping):
                        cur[str(rel)] = {
                            "sha256": str(entry.get("sha256") or ""),
                            "git_blob": str(entry.get("git_blob") or ""),
                        }
            cur = dict(sorted(cur.items()))
            prev_map = cur
            out.append({k: dict(v) for k, v in cur.items()})
            continue

        if row.get("brief_hashes_unchanged") is True:
            if prev_map is not None:
                out.append({k: dict(v) for k, v in prev_map.items()})
            else:
                rec_path = str(row.get("brief_path") or "")
                rec_sha = str(row.get("brief_sha256") or "")
                rec_blob = str(row.get("brief_git_blob") or "")
                synth = (
                    {rec_path: {"sha256": rec_sha, "git_blob": rec_blob}}
                    if (rec_path and (rec_sha or rec_blob))
                    else {}
                )
                prev_map = synth
                out.append({k: dict(v) for k, v in synth.items()})
            continue

        if row.get("brief_snapshot_taken") is True:
            prev_map = {}
            out.append({})
            continue

        out.append(None)
    return out


def _encode_brief_snapshot_fields(
    brief_hashes: Mapping[str, Mapping[str, str]],
    prior_map: Mapping[str, Mapping[str, str]] | None,
) -> dict[str, Any]:
    """Encode brief_hashes as full keyframe, unchanged marker, or minimal delta."""
    cur_norm = _normalize_brief_hash_map(brief_hashes)
    manifest_sha = compute_brief_manifest_sha256(cur_norm)
    encoded: dict[str, Any] = {
        "brief_snapshot_taken": True,
        "brief_manifest_sha256": manifest_sha,
    }
    if prior_map is None:
        encoded["brief_hashes"] = cur_norm
        return encoded

    prior_norm = _normalize_brief_hash_map(prior_map)
    prior_sha = compute_brief_manifest_sha256(prior_norm)
    if manifest_sha == prior_sha and cur_norm == prior_norm:
        encoded["brief_hashes_unchanged"] = True
        return encoded

    added_or_changed = {
        k: v for k, v in cur_norm.items() if prior_norm.get(k) != v
    }
    removed = sorted(k for k in prior_norm if k not in cur_norm)
    delta_size = len(added_or_changed) + len(removed)
    if not cur_norm or not prior_norm or delta_size > (len(cur_norm) / 2.0):
        encoded["brief_hashes"] = cur_norm
    else:
        encoded["brief_hashes_delta"] = {
            "added_or_changed": added_or_changed,
            "removed": removed,
        }
    return encoded


def _count_trials_from_rows(rows: Sequence[Mapping[str, Any]]) -> int:
    max_index = 0
    valid_rows = 0
    for obj in rows:
        valid_rows += 1
        t_idx = obj.get("trial_index")
        if isinstance(t_idx, int) and not isinstance(t_idx, bool) and t_idx > max_index:
            max_index = t_idx
    return max(max_index, valid_rows)


def _count_trials_from_bytes(raw: bytes) -> int:
    return _count_trials_from_rows(_parse_trial_rows_from_bytes(raw))


def read_trial_records(ledger_path: Path) -> tuple[dict[str, Any], ...]:
    """Read all valid JSONL trial rows and transparently materialize full brief_hashes in memory."""
    if not ledger_path.is_file():
        return ()
    try:
        raw_rows = _parse_trial_rows_from_bytes(ledger_path.read_bytes())
    except OSError:
        return ()
    reconstructed = reconstruct_trial_brief_hashes(raw_rows)
    materialized: list[dict[str, Any]] = []
    for row, brief_map in zip(raw_rows, reconstructed):
        item = dict(row)
        if brief_map is not None and not isinstance(item.get("brief_hashes"), Mapping):
            item["brief_hashes"] = brief_map
        materialized.append(item)
    return tuple(materialized)


def read_trial_count(ledger_path: Path) -> int:
    """Return the monotonic cumulative trial count K from a JSONL trial ledger."""
    if not ledger_path.is_file():
        return 0
    try:
        return _count_trials_from_bytes(ledger_path.read_bytes())
    except OSError:
        return 0


def _infer_ledger_workspace_root(ledger_path: Path) -> Path | None:
    parent = ledger_path.parent
    if parent.name == "state" and parent.parent.name == ".agents":
        cand = parent.parent.parent
        return cand if cand.is_dir() else None
    if parent.name == ".agents":
        cand = parent.parent
        return cand if cand.is_dir() else None
    return None


def append_trial_record(
    ledger_path: Path,
    *,
    cmd: str = "",
    label: str = "",
    metric: str = "",
    status: str = "",
    z_stat: float | None = None,
    brief_path: Path | None = None,
    workspace_root: Path | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Atomically append one monotonic trial row to the JSONL ledger outside git reset scope."""
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    ts_dt = (now if now is not None else dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    ts_utc = ts_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    hash_input = cmd if cmd else f"manual:{label}:{metric}:{status}"
    cmd_sha256 = hashlib.sha256(hash_input.encode("utf-8")).hexdigest()
    cmd_preview = _format_cmd_preview(cmd)

    effective_ws = workspace_root if workspace_root is not None else _infer_ledger_workspace_root(ledger_path)
    brief_hashes: dict[str, dict[str, str]] | None = None
    primary_brief_rel = ""
    if effective_ws is not None or brief_path is not None:
        scan_root = (
            effective_ws
            if effective_ws is not None
            else (brief_path.parent if brief_path is not None else ledger_path.parent)
        )
        brief_hashes, primary_brief_rel = discover_prereg_brief_hashes(
            scan_root,
            explicit_brief=brief_path,
            cmd=cmd,
        )

    lock_path = ledger_path.parent / f".{ledger_path.name}.lock"
    with lock_path.open("a+b") as lock_fh:
        _lock_file(lock_fh.fileno())
        try:
            with ledger_path.open("a+b") as fh:
                fh.seek(0)
                existing_rows = _parse_trial_rows_from_bytes(fh.read())
                next_k = _count_trials_from_rows(existing_rows) + 1
                prior_map: dict[str, dict[str, str]] | None = None
                if brief_hashes is not None and existing_rows:
                    for candidate_map in reversed(reconstruct_trial_brief_hashes(existing_rows)):
                        if candidate_map is not None:
                            prior_map = candidate_map
                            break

                row: dict[str, Any] = {
                    "trial_index": next_k,
                    "timestamp_utc": ts_utc,
                    "cmd_sha256": cmd_sha256,
                }
                if cmd_preview:
                    row["cmd_preview"] = cmd_preview
                if label:
                    row["label"] = label
                if metric:
                    row["metric"] = metric
                if status:
                    row["status"] = status
                if z_stat is not None and math.isfinite(z_stat):
                    row["z_stat"] = float(z_stat)
                if brief_hashes is not None:
                    row.update(_encode_brief_snapshot_fields(brief_hashes, prior_map))
                    if primary_brief_rel and primary_brief_rel in brief_hashes:
                        row["brief_path"] = primary_brief_rel
                        row["brief_sha256"] = brief_hashes[primary_brief_rel]["sha256"]
                        row["brief_git_blob"] = brief_hashes[primary_brief_rel]["git_blob"]
                    else:
                        row["brief_sha256"] = ""
                        row["brief_git_blob"] = ""
                encoded = (json.dumps(row, separators=(",", ":")) + "\n").encode("utf-8")
                fh.seek(0, os.SEEK_END)
                fh.write(encoded)
                fh.flush()
                os.fsync(fh.fileno())
        finally:
            _unlock_file(lock_fh.fileno())
    return row


def _build_compacted_trial_rows(
    raw_rows: Sequence[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, dict[str, str]] | None]]:
    reconstructed = reconstruct_trial_brief_hashes(raw_rows)
    compacted: list[dict[str, Any]] = []
    prior_map: dict[str, dict[str, str]] | None = None
    for orig, brief_map in zip(raw_rows, reconstructed):
        new_row = {
            k: v
            for k, v in orig.items()
            if k
            not in (
                "brief_hashes",
                "brief_hashes_unchanged",
                "brief_hashes_delta",
                "brief_manifest_sha256",
            )
        }
        if brief_map is not None:
            new_row.update(_encode_brief_snapshot_fields(brief_map, prior_map))
            prior_map = brief_map
        compacted.append(new_row)
    return compacted, reconstructed


def _serialize_trial_rows(rows: Sequence[Mapping[str, Any]]) -> bytes:
    if not rows:
        return b""
    return (
        "\n".join(json.dumps(row, separators=(",", ":")) for row in rows) + "\n"
    ).encode("utf-8")


def audit_trial_ledger(
    ledger_path: Path,
    *,
    alpha: float = 0.05,
    burst_threshold_seconds: float = 15.0,
) -> dict[str, Any]:
    """Read-only diagnostic summary of a JSONL trial ledger."""
    if not (0.0 < alpha < 1.0):
        raise ValueError(f"alpha must lie strictly in (0, 1), got {alpha!r}")
    if not ledger_path.is_file():
        return {
            "ledger_path": str(ledger_path),
            "exists": False,
            "byte_size": 0,
            "row_count": 0,
            "effective_k": 0,
            "hurdle_alpha": float(alpha),
            "deflated_z_hurdle": 0.0,
            "rows_with_z_stat": 0,
            "rows_missing_z_stat": 0,
            "max_z_stat": None,
            "snapshot_row_count": 0,
            "full_brief_hash_rows": 0,
            "unchanged_brief_hash_rows": 0,
            "delta_brief_hash_rows": 0,
            "distinct_manifests": 0,
            "manifest_transitions": 0,
            "burst_threshold_seconds": float(burst_threshold_seconds),
            "burst_cluster_count": 0,
            "burst_row_count": 0,
            "burst_clusters": [],
            "estimated_compacted_bytes": 0,
            "estimated_savings_bytes": 0,
            "estimated_savings_pct": 0.0,
        }

    raw_bytes = ledger_path.read_bytes()
    raw_rows = _parse_trial_rows_from_bytes(raw_bytes)
    compacted_rows, reconstructed = _build_compacted_trial_rows(raw_rows)
    effective_k = _count_trials_from_rows(raw_rows)
    deflated_hurdle = (
        round(compute_deflated_z_hurdle(effective_k, alpha), 6) if effective_k > 0 else 0.0
    )

    rows_with_z = 0
    rows_missing_z = 0
    max_z: float | None = None
    full_rows = 0
    unchanged_rows = 0
    delta_rows = 0
    snapshot_rows = 0
    distinct_manifests: set[str] = set()
    manifest_transitions = 0
    prev_manifest: str | None = None

    parsed_ts_rows: list[tuple[dt.datetime, dict[str, Any]]] = []
    for row, brief_map in zip(raw_rows, reconstructed):
        z_val = row.get("z_stat")
        if isinstance(z_val, (int, float)) and not isinstance(z_val, bool) and math.isfinite(float(z_val)):
            zf = float(z_val)
            rows_with_z += 1
            if max_z is None or zf > max_z:
                max_z = zf
        else:
            rows_missing_z += 1

        if isinstance(row.get("brief_hashes"), Mapping):
            full_rows += 1
        elif row.get("brief_hashes_unchanged") is True:
            unchanged_rows += 1
        elif isinstance(row.get("brief_hashes_delta"), Mapping):
            delta_rows += 1

        if brief_map is not None:
            snapshot_rows += 1
            m_sha = compute_brief_manifest_sha256(brief_map)
            distinct_manifests.add(m_sha)
            if prev_manifest is not None and m_sha != prev_manifest:
                manifest_transitions += 1
            prev_manifest = m_sha

        raw_ts = row.get("timestamp_utc")
        if isinstance(raw_ts, str) and raw_ts.strip():
            parsed_dt = parse_iso_timestamp(raw_ts.strip(), default_tz=dt.timezone.utc)
            if parsed_dt is not None:
                parsed_ts_rows.append((parsed_dt.astimezone(dt.timezone.utc), row))

    burst_clusters: list[dict[str, Any]] = []
    cur_cluster: list[tuple[dt.datetime, dict[str, Any]]] = []

    def _flush_cluster() -> None:
        if len(cur_cluster) < 2:
            return
        indices = [
            int(r["trial_index"])
            if isinstance(r.get("trial_index"), int) and not isinstance(r.get("trial_index"), bool)
            else 0
            for _, r in cur_cluster
        ]
        missing_z_cnt = sum(
            1
            for _, r in cur_cluster
            if not (
                isinstance(r.get("z_stat"), (int, float))
                and not isinstance(r.get("z_stat"), bool)
                and math.isfinite(float(r["z_stat"]))
            )
        )
        span = max(0.0, (cur_cluster[-1][0] - cur_cluster[0][0]).total_seconds())
        burst_clusters.append(
            {
                "start_trial_index": indices[0],
                "end_trial_index": indices[-1],
                "trial_indices": indices,
                "count": len(cur_cluster),
                "span_seconds": round(span, 3),
                "start_utc": str(cur_cluster[0][1].get("timestamp_utc") or ""),
                "end_utc": str(cur_cluster[-1][1].get("timestamp_utc") or ""),
                "missing_z_stat_count": missing_z_cnt,
            }
        )

    for ts_dt, row in parsed_ts_rows:
        if not cur_cluster:
            cur_cluster.append((ts_dt, row))
            continue
        gap = abs((ts_dt - cur_cluster[-1][0]).total_seconds())
        if gap < burst_threshold_seconds:
            cur_cluster.append((ts_dt, row))
        else:
            _flush_cluster()
            cur_cluster = [(ts_dt, row)]
    _flush_cluster()

    byte_size = len(raw_bytes)
    compacted_bytes = len(_serialize_trial_rows(compacted_rows))
    savings_bytes = max(0, byte_size - compacted_bytes)
    savings_pct = round((100.0 * savings_bytes) / byte_size, 1) if byte_size > 0 else 0.0

    return {
        "ledger_path": str(ledger_path),
        "exists": True,
        "byte_size": byte_size,
        "row_count": len(raw_rows),
        "effective_k": effective_k,
        "hurdle_alpha": float(alpha),
        "deflated_z_hurdle": deflated_hurdle,
        "rows_with_z_stat": rows_with_z,
        "rows_missing_z_stat": rows_missing_z,
        "max_z_stat": max_z,
        "snapshot_row_count": snapshot_rows,
        "full_brief_hash_rows": full_rows,
        "unchanged_brief_hash_rows": unchanged_rows,
        "delta_brief_hash_rows": delta_rows,
        "distinct_manifests": len(distinct_manifests),
        "manifest_transitions": manifest_transitions,
        "burst_threshold_seconds": float(burst_threshold_seconds),
        "burst_cluster_count": len(burst_clusters),
        "burst_row_count": sum(int(c["count"]) for c in burst_clusters),
        "burst_clusters": burst_clusters,
        "estimated_compacted_bytes": compacted_bytes,
        "estimated_savings_bytes": savings_bytes,
        "estimated_savings_pct": savings_pct,
    }


def format_trial_audit(summary: Mapping[str, Any]) -> str:
    """Format an audit_trial_ledger summary as human-readable text."""
    lines = [
        "Epistemic Trial Ledger Audit",
        "----------------------------",
        f"Ledger path          : {summary.get('ledger_path', '')}",
        f"Exists               : {summary.get('exists', False)}",
        f"Effective K          : {summary.get('effective_k', 0)} ({summary.get('row_count', 0)} rows)",
        (
            f"Deflated z-hurdle    : {summary.get('deflated_z_hurdle', 0.0):.4f} "
            f"(alpha={summary.get('hurdle_alpha', 0.05)})"
        ),
        (
            f"Ledger size          : {summary.get('byte_size', 0):,} bytes "
            f"(compacted est: {summary.get('estimated_compacted_bytes', 0):,} bytes, "
            f"savings: {summary.get('estimated_savings_pct', 0.0):.1f}%)"
        ),
        (
            f"Brief snapshots      : {summary.get('snapshot_row_count', 0)} total "
            f"(full={summary.get('full_brief_hash_rows', 0)}, "
            f"unchanged={summary.get('unchanged_brief_hash_rows', 0)}, "
            f"delta={summary.get('delta_brief_hash_rows', 0)})"
        ),
        (
            f"Manifest transitions : {summary.get('manifest_transitions', 0)} "
            f"({summary.get('distinct_manifests', 0)} distinct manifests)"
        ),
        (
            f"z_stat coverage      : {summary.get('rows_with_z_stat', 0)} recorded, "
            f"{summary.get('rows_missing_z_stat', 0)} missing"
            + (
                f", max_z={summary['max_z_stat']}"
                if summary.get("max_z_stat") is not None
                else ""
            )
        ),
        (
            f"Burst clusters (<{summary.get('burst_threshold_seconds', 15.0):.0f}s): "
            f"{summary.get('burst_cluster_count', 0)} "
            f"({summary.get('burst_row_count', 0)} rows)"
        ),
    ]
    clusters = summary.get("burst_clusters")
    if isinstance(clusters, list):
        for cl in clusters[:10]:
            if isinstance(cl, Mapping):
                lines.append(
                    f"  - trials #{cl.get('start_trial_index')}..#{cl.get('end_trial_index')}: "
                    f"{cl.get('count')} rows in {cl.get('span_seconds')}s "
                    f"(missing_z={cl.get('missing_z_stat_count')})"
                )
    return "\n".join(lines)


def compact_trial_ledger(ledger_path: Path) -> dict[str, Any]:
    """Losslessly deduplicate brief_hashes in a JSONL trial ledger in-place.

    Preserves exact K, trial_index, cmd_sha256, z_stat, all metadata fields, and
    exact reconstructed brief_hashes on every row.
    """
    lock_path = ledger_path.parent / f".{ledger_path.name}.lock"
    if ledger_path.is_symlink() or lock_path.is_symlink():
        raise ValueError(f"Refusing to compact symlinked trial ledger: {ledger_path}")
    if not ledger_path.is_file():
        return {
            "ledger_path": str(ledger_path),
            "exists": False,
            "compacted": False,
            "row_count": 0,
            "effective_k": 0,
            "bytes_before": 0,
            "bytes_after": 0,
            "bytes_saved": 0,
            "savings_pct": 0.0,
            "full_brief_hash_rows_after": 0,
            "unchanged_brief_hash_rows_after": 0,
            "delta_brief_hash_rows_after": 0,
            "verified_lossless": True,
        }

    with lock_path.open("a+b") as lock_fh:
        _lock_file(lock_fh.fileno())
        try:
            raw_bytes = ledger_path.read_bytes()
            raw_rows = _parse_trial_rows_from_bytes(raw_bytes)
            compacted_rows, orig_reconstructed = _build_compacted_trial_rows(raw_rows)
            compacted_bytes = _serialize_trial_rows(compacted_rows)

            verify_rows = _parse_trial_rows_from_bytes(compacted_bytes)
            verify_reconstructed = reconstruct_trial_brief_hashes(verify_rows)
            if len(verify_rows) != len(raw_rows) or _count_trials_from_rows(
                verify_rows
            ) != _count_trials_from_rows(raw_rows):
                raise RuntimeError("Trial ledger compaction failed row count / K verification.")
            for orig, after, m_orig, m_after in zip(
                raw_rows, verify_rows, orig_reconstructed, verify_reconstructed
            ):
                if (
                    orig.get("trial_index") != after.get("trial_index")
                    or orig.get("cmd_sha256") != after.get("cmd_sha256")
                    or orig.get("z_stat") != after.get("z_stat")
                    or m_orig != m_after
                ):
                    raise RuntimeError("Trial ledger compaction failed lossless row verification.")

            did_compact = compacted_bytes != raw_bytes
            if did_compact:
                fd, tmp_name = tempfile.mkstemp(
                    prefix=".epistemic_trials_compact_",
                    suffix=".tmp",
                    dir=str(ledger_path.parent),
                )
                tmp_path = Path(tmp_name)
                try:
                    with os.fdopen(fd, "wb") as tmp_fh:
                        tmp_fh.write(compacted_bytes)
                        tmp_fh.flush()
                        os.fsync(tmp_fh.fileno())
                    os.replace(tmp_path, ledger_path)
                except BaseException:
                    with contextlib.suppress(OSError):
                        tmp_path.unlink()
                    raise
        finally:
            _unlock_file(lock_fh.fileno())

    bytes_before = len(raw_bytes)
    bytes_after = len(compacted_bytes)
    bytes_saved = max(0, bytes_before - bytes_after)
    savings_pct = round((100.0 * bytes_saved) / bytes_before, 1) if bytes_before > 0 else 0.0
    full_after = sum(1 for r in compacted_rows if isinstance(r.get("brief_hashes"), Mapping))
    unchanged_after = sum(1 for r in compacted_rows if r.get("brief_hashes_unchanged") is True)
    delta_after = sum(1 for r in compacted_rows if isinstance(r.get("brief_hashes_delta"), Mapping))

    return {
        "ledger_path": str(ledger_path),
        "exists": True,
        "compacted": did_compact,
        "row_count": len(compacted_rows),
        "effective_k": _count_trials_from_rows(compacted_rows),
        "bytes_before": bytes_before,
        "bytes_after": bytes_after,
        "bytes_saved": bytes_saved,
        "savings_pct": savings_pct,
        "full_brief_hash_rows_after": full_after,
        "unchanged_brief_hash_rows_after": unchanged_after,
        "delta_brief_hash_rows_after": delta_after,
        "verified_lossless": True,
    }


def format_trial_compact(result: Mapping[str, Any]) -> str:
    """Format a compact_trial_ledger result as human-readable text."""
    return "\n".join(
        [
            "Epistemic Trial Ledger Compaction",
            "---------------------------------",
            f"Ledger path       : {result.get('ledger_path', '')}",
            f"Compacted         : {result.get('compacted', False)}",
            f"Effective K       : {result.get('effective_k', 0)} ({result.get('row_count', 0)} rows)",
            (
                f"Size change       : {result.get('bytes_before', 0):,} -> "
                f"{result.get('bytes_after', 0):,} bytes "
                f"(saved {result.get('bytes_saved', 0):,} bytes / {result.get('savings_pct', 0.0):.1f}%)"
            ),
            (
                f"Snapshot layout   : full={result.get('full_brief_hash_rows_after', 0)}, "
                f"unchanged={result.get('unchanged_brief_hash_rows_after', 0)}, "
                f"delta={result.get('delta_brief_hash_rows_after', 0)}"
            ),
            f"Verified lossless : {result.get('verified_lossless', False)}",
        ]
    )


def compute_deflated_z_hurdle(
    k: int,
    alpha: float = 0.05,
    k_eff: float | None = None,
    rho: float = 0.0,
) -> float:
    """Compute the exact one-sided Sidak normal z-hurdle for k trials at FWER alpha.

    Under K independent standard normal trials, P(max_i Z_i > z) = 1 - Phi(z)^K = alpha,
    so z = Phi^{-1}((1 - alpha) ** (1 / k_eff)). When k_eff is omitted, the correlation-adjusted
    effective trial count is k_eff = 1 + (k - 1) * (1 - rho) for k > 1.
    """
    if not (0.0 < alpha < 1.0):
        raise ValueError(f"alpha must lie strictly in (0, 1), got {alpha!r}")
    if not (0.0 <= rho <= 1.0):
        raise ValueError(f"rho must lie in [0, 1], got {rho!r}")
    import statistics

    if k_eff is not None:
        if not math.isfinite(k_eff) or k_eff < 1.0:
            raise ValueError(f"k_eff must be a finite number >= 1.0, got {k_eff!r}")
        eff_k = float(k_eff)
    elif k <= 1:
        eff_k = 1.0
    else:
        eff_k = 1.0 + (k - 1) * (1.0 - rho)

    norm = statistics.NormalDist()
    if eff_k <= 1.0:
        return norm.inv_cdf(1.0 - alpha)
    sidak_p = (1.0 - alpha) ** (1.0 / eff_k)
    return norm.inv_cdf(sidak_p)


def parse_markdown_sections(text: str) -> tuple[MarkdownSection, ...]:
    """Parse Markdown headings and section bodies while ignoring fenced code blocks."""
    lines = text.splitlines()
    fence_char = ""
    fence_len = 0
    raw_sections: list[tuple[str, int, int, list[str]]] = [("", 0, 1, [])]

    for lineno, line in enumerate(lines, start=1):
        if not fence_char:
            fmatch = _FENCE_OPEN_RE.match(line)
            if fmatch:
                marker = fmatch.group(1)
                fence_char = marker[0]
                fence_len = len(marker)
                raw_sections[-1][3].append(line)
                continue
            hmatch = _HEADING_RE.match(line)
            if hmatch:
                level = len(hmatch.group(1))
                heading = hmatch.group(2).strip()
                raw_sections.append((heading, level, lineno, []))
                continue
            raw_sections[-1][3].append(line)
        else:
            stripped = line.strip()
            if len(stripped) >= fence_len and all(ch == fence_char for ch in stripped):
                fence_char = ""
                fence_len = 0
            raw_sections[-1][3].append(line)

    sections: list[MarkdownSection] = []
    for idx, (heading, level, start_line, body_lines) in enumerate(raw_sections):
        if idx == 0 and not heading and not any(ln.strip() for ln in body_lines):
            continue
        end_line = (
            raw_sections[idx + 1][2] - 1 if idx + 1 < len(raw_sections) else len(lines)
        )
        sections.append(
            MarkdownSection(
                heading=heading,
                level=level,
                start_line=start_line,
                end_line=max(start_line, end_line),
                body="\n".join(body_lines),
            )
        )
    return tuple(sections)


def _split_table_row(line: str) -> tuple[str, ...]:
    trimmed = line.strip()
    if trimmed.startswith("|"):
        trimmed = trimmed[1:]
    if trimmed.endswith("|"):
        trimmed = trimmed[:-1]
    return tuple(cell.strip() for cell in trimmed.split("|"))


def parse_markdown_tables(text: str) -> tuple[MarkdownTable, ...]:
    """Parse GFM Markdown tables while ignoring fenced code blocks."""
    lines = text.splitlines()
    tables: list[MarkdownTable] = []
    fence_char = ""
    fence_len = 0
    current_heading = ""
    idx = 0
    total = len(lines)

    while idx < total:
        line = lines[idx]
        if not fence_char:
            fmatch = _FENCE_OPEN_RE.match(line)
            if fmatch:
                marker = fmatch.group(1)
                fence_char = marker[0]
                fence_len = len(marker)
                idx += 1
                continue
            hmatch = _HEADING_RE.match(line)
            if hmatch:
                current_heading = hmatch.group(2).strip()
                idx += 1
                continue
            if (
                "|" in line
                and idx + 1 < total
                and _TABLE_SEP_RE.match(lines[idx + 1]) is not None
            ):
                start_line = idx + 1
                headers = _split_table_row(line)
                idx += 2
                rows: list[tuple[str, ...]] = []
                while idx < total:
                    row_line = lines[idx]
                    if not row_line.strip() or "|" not in row_line:
                        break
                    if _FENCE_OPEN_RE.match(row_line) or _HEADING_RE.match(row_line):
                        break
                    cells = _split_table_row(row_line)
                    if len(cells) < len(headers):
                        cells = (*cells, *("" for _ in range(len(headers) - len(cells))))
                    rows.append(cells[: len(headers)])
                    idx += 1
                end_line = idx
                tables.append(
                    MarkdownTable(
                        headers=headers,
                        rows=tuple(rows),
                        start_line=start_line,
                        end_line=end_line,
                        section_heading=current_heading,
                    )
                )
                continue
        else:
            stripped = line.strip()
            if len(stripped) >= fence_len and all(ch == fence_char for ch in stripped):
                fence_char = ""
                fence_len = 0
        idx += 1
    return tuple(tables)


def _run_git(repo_root: Path, args: list[str]) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(repo_root),
            text=True,
            capture_output=True,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except OSError as exc:
        return 127, "", str(exc)


def _git_first_commit(repo_root: Path, rel_path: str) -> tuple[str, int] | None:
    rc, out, _ = _run_git(
        repo_root,
        ["log", "--diff-filter=A", "--follow", "--format=%H:%ct", "--", rel_path],
    )
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()] if rc == 0 else []
    if not lines:
        rc2, out2, _ = _run_git(
            repo_root,
            ["log", "--reverse", "--format=%H:%ct", "--", rel_path],
        )
        lines = [ln.strip() for ln in out2.splitlines() if ln.strip()] if rc2 == 0 else []
        if not lines:
            return None
        chosen = lines[0]
    else:
        chosen = lines[-1]

    if ":" not in chosen:
        return None
    sha, ts_str = chosen.split(":", 1)
    try:
        return sha.strip(), int(ts_str.strip())
    except ValueError:
        return None


def _git_latest_commit(repo_root: Path, rel_path: str) -> tuple[str, int] | None:
    rc, out, _ = _run_git(
        repo_root,
        ["log", "-n", "1", "--format=%H:%ct", "--", rel_path],
    )
    if rc != 0:
        return None
    line = out.strip().splitlines()[0].strip() if out.strip() else ""
    if ":" not in line:
        return None
    sha, ts_str = line.split(":", 1)
    try:
        return sha.strip(), int(ts_str.strip())
    except ValueError:
        return None


def _git_is_ancestor(repo_root: Path, older_sha: str, newer_sha: str) -> bool:
    rc, _, _ = _run_git(repo_root, ["merge-base", "--is-ancestor", older_sha, newer_sha])
    return rc == 0


def _git_is_tracked(repo_root: Path, rel_path: str) -> bool:
    rc, _, _ = _run_git(repo_root, ["ls-files", "--error-unmatch", "--", rel_path])
    return rc == 0


def _extract_primary_question(brief_text: str, manifest: dict[str, Any]) -> str:
    exp = manifest.get("experiment")
    if isinstance(exp, dict):
        pq = exp.get("primary_question")
        if isinstance(pq, str) and pq.strip():
            return pq.strip()

    sections = parse_markdown_sections(brief_text)
    for sec in sections:
        if re.search(r"\b(?:primary\s+question|question|objective|hypothesis)\b", sec.heading, re.IGNORECASE):
            for line in strip_fenced_code_blocks(sec.body).splitlines():
                stripped = line.strip(" -*>\t")
                if stripped:
                    return stripped
    cleaned = strip_fenced_code_blocks(brief_text)
    qmatch = re.search(r"([^\n.!?]{12,}\?)", cleaned)
    if qmatch:
        return qmatch.group(1).strip()
    return ""


def _stem_token(token: str) -> str:
    """Lightweight inflectional stemmer for answer-first lexical overlap."""
    t = token.lower()
    if len(t) <= 3:
        return t
    if t.endswith("ies") and len(t) > 4:
        return t[:-3] + "y"
    if t.endswith("ied") and len(t) > 4:
        return t[:-3] + "y"
    if t.endswith("ing") and len(t) > 5:
        return t[:-3]
    if t.endswith("ed") and len(t) > 4:
        return t[:-2]
    if t.endswith("es") and len(t) > 4:
        return t[:-2]
    if t.endswith("e") and len(t) > 4:
        return t[:-1]
    if t.endswith("s") and len(t) > 4:
        return t[:-1]
    return t


def _tokens_match(q_tok: str, o_tokens: set[str], o_stems: set[str]) -> bool:
    if q_tok in o_tokens:
        return True
    q_stem = _stem_token(q_tok)
    if q_stem in o_stems:
        return True
    if len(q_stem) >= 4:
        return any(
            len(os_tok) >= 4 and (os_tok.startswith(q_stem) or q_stem.startswith(os_tok))
            for os_tok in o_stems
        )
    return False


def _check_answer_first(
    brief_text: str,
    report_text: str,
    sections: tuple[MarkdownSection, ...],
    manifest: dict[str, Any],
) -> CheckResult:
    opening_parts: list[str] = []
    opening_range = (1, 1)

    for sec in sections:
        if sec.level <= 1:
            body = strip_fenced_code_blocks(sec.body).strip()
            if body:
                opening_parts.append(body)
                opening_range = (sec.start_line, sec.end_line)
        else:
            if not opening_parts and re.search(
                r"\b(?:answer|summary|executive\s+summary|tl;?dr|verdict|key\s+finding|result)\b",
                sec.heading,
                re.IGNORECASE,
            ):
                body = strip_fenced_code_blocks(sec.body).strip()
                if body:
                    opening_parts.append(body)
                    opening_range = (sec.start_line, sec.end_line)
            break

    opening_text = "\n".join(opening_parts).strip()
    if len(opening_text) < 20:
        first_h2 = next((s for s in sections if s.level >= 2), None)
        where = f"L{first_h2.start_line} ('{first_h2.heading}')" if first_h2 else "L1"
        return CheckResult(
            name="answer_first",
            status="fail",
            summary="Report lacks an opening answer section before detailed body headings.",
            evidence=(f"First non-opening section starts at {where} with no opening answer prose.",),
        )

    question = _extract_primary_question(brief_text, manifest)
    q_tokens = {
        w.lower() for w in _WORD_RE.findall(question) if w.lower() not in _STOPWORDS
    }
    o_tokens = {w.lower() for w in _WORD_RE.findall(opening_text)}
    o_stems = {_stem_token(w) for w in o_tokens}
    overlap = sorted(qt for qt in q_tokens if _tokens_match(qt, o_tokens, o_stems))
    has_verdict = _ANSWER_VERDICT_RE.search(opening_text) is not None or bool(
        extract_decimal_figures(opening_text)
    )

    if q_tokens and not overlap:
        return CheckResult(
            name="answer_first",
            status="needs_reader",
            summary="Opening prose exists but has low lexical overlap with the brief's primary question.",
            evidence=(
                f"Opening lines L{opening_range[0]}-L{opening_range[1]}",
                f"Brief question: {question[:140]}",
            ),
        )
    if not has_verdict:
        return CheckResult(
            name="answer_first",
            status="fail",
            summary="Opening section does not state a concrete verdict or measured result.",
            evidence=(f"Opening lines L{opening_range[0]}-L{opening_range[1]}",),
        )

    ev = [f"Opening answer at L{opening_range[0]}-L{opening_range[1]}"]
    if overlap:
        ev.append(f"Matched question terms: {', '.join(overlap[:6])}")
    return CheckResult(
        name="answer_first",
        status="pass",
        summary="Opening section directly answers the brief's primary question.",
        evidence=tuple(ev),
    )


def _check_evidence_grades(
    report_text: str,
    tables: tuple[MarkdownTable, ...],
    manifest: dict[str, Any],
) -> CheckResult:
    valid_grades = _DEFAULT_VALID_GRADES
    ev_cfg = manifest.get("evidence")
    if isinstance(ev_cfg, dict) and isinstance(ev_cfg.get("valid_grades"), list):
        custom = tuple(
            str(g).strip().lower() for g in ev_cfg["valid_grades"] if isinstance(g, str) and g.strip()
        )
        if custom:
            valid_grades = custom
    valid_set = {g.lower() for g in valid_grades}

    graded_tables: list[tuple[MarkdownTable, int]] = []
    ungraded_ext_tables: list[MarkdownTable] = []

    for tbl in tables:
        grade_col = -1
        has_ref_col = False
        for idx, header in enumerate(tbl.headers):
            if _SOURCE_TABLE_HEADER_RE.search(header):
                grade_col = idx
            if _SOURCE_TABLE_REF_RE.search(header):
                has_ref_col = True
        is_ext_sec = _EXTERNAL_SECTION_RE.search(tbl.section_heading) is not None
        if grade_col != -1 and (has_ref_col or is_ext_sec):
            graded_tables.append((tbl, grade_col))
        elif is_ext_sec:
            ungraded_ext_tables.append(tbl)

    if ungraded_ext_tables:
        lines_str = ", ".join(f"L{t.start_line}-L{t.end_line}" for t in ungraded_ext_tables)
        return CheckResult(
            name="evidence_grades",
            status="fail",
            summary="External source table is missing an evidence grade column.",
            evidence=(f"Ungraded external source table(s) at {lines_str}",),
        )

    bad_rows: list[str] = []
    checked_rows = 0
    for tbl, grade_col in graded_tables:
        for row_idx, row in enumerate(tbl.rows):
            checked_rows += 1
            raw_grade = row[grade_col] if grade_col < len(row) else ""
            norm_grade = raw_grade.strip(" `*_\t").lower()
            lineno = tbl.start_line + 2 + row_idx
            if not norm_grade or norm_grade not in valid_set:
                bad_rows.append(
                    f"L{lineno}: invalid grade {raw_grade!r} (allowed: {', '.join(valid_grades)})"
                )

    if bad_rows:
        return CheckResult(
            name="evidence_grades",
            status="fail",
            summary=f"{len(bad_rows)} external source row(s) have missing or invalid evidence grades.",
            evidence=tuple(bad_rows[:10]),
        )

    if graded_tables:
        return CheckResult(
            name="evidence_grades",
            status="pass",
            summary=f"All {checked_rows} external source table row(s) carry valid evidence grades.",
            evidence=(
                f"Checked {len(graded_tables)} table(s); allowed grades: {', '.join(valid_grades)}",
            ),
        )

    # Check if external URLs exist under an External Sources / References section without a table.
    sections = parse_markdown_sections(report_text)
    for sec in sections:
        if _EXTERNAL_SECTION_RE.search(sec.heading) and "http" in sec.body:
            return CheckResult(
                name="evidence_grades",
                status="needs_reader",
                summary="External sources section lists URLs without a graded evidence table.",
                evidence=(f"Section '{sec.heading}' at L{sec.start_line}-L{sec.end_line}",),
            )

    return CheckResult(
        name="evidence_grades",
        status="pass",
        summary="No ungraded external source tables present.",
        evidence=(),
    )


def _extract_baseline_metrics(brief_text: str, manifest: dict[str, Any]) -> tuple[str, ...]:
    exp = manifest.get("experiment")
    if isinstance(exp, dict) and isinstance(exp.get("baseline_metrics"), list):
        explicit = tuple(
            str(m).strip() for m in exp["baseline_metrics"] if str(m).strip()
        )
        if explicit:
            return explicit

    found: list[str] = []
    cleaned = strip_fenced_code_blocks(brief_text)
    in_baseline_section = False
    for line in cleaned.splitlines():
        hmatch = _HEADING_RE.match(line)
        if hmatch:
            in_baseline_section = "baseline" in hmatch.group(2).lower()
            continue
        if in_baseline_section or "baseline" in line.lower():
            for fig in extract_decimal_figures(line, include_inline_code=True):
                if fig not in found:
                    found.append(fig)
    return tuple(found)


def _check_baseline_reproduced(
    brief_text: str,
    report_text: str,
    manifest: dict[str, Any],
) -> CheckResult:
    metrics = _extract_baseline_metrics(brief_text, manifest)
    if not metrics:
        return CheckResult(
            name="baseline_reproduced",
            status="needs_reader",
            summary="No numeric baseline metric was found in the brief or manifest.",
            evidence=(),
        )

    cleaned_report = strip_fenced_code_blocks(report_text)
    report_lines = cleaned_report.splitlines()
    matched_ev: list[str] = []
    missing: list[str] = []

    for metric in metrics:
        raw = metric.replace(",", "")
        found_line = 0
        for lineno, line in enumerate(report_lines, start=1):
            if _contains_figure_with_boundary(line, metric) or _contains_figure_with_boundary(line, raw):
                found_line = lineno
                break
        if found_line:
            matched_ev.append(f"Baseline {metric} reproduced at L{found_line}")
        else:
            missing.append(metric)

    if missing:
        return CheckResult(
            name="baseline_reproduced",
            status="fail",
            summary=f"Baseline metric(s) missing at printed precision in report: {', '.join(missing)}.",
            evidence=tuple(matched_ev + [f"Missing baseline metric: {m}" for m in missing]),
        )

    return CheckResult(
        name="baseline_reproduced",
        status="pass",
        summary=f"All {len(metrics)} baseline metric(s) reproduced to exact printed precision.",
        evidence=tuple(matched_ev),
    )


def _matches_any_glob(name: str, patterns: tuple[str, ...]) -> bool:
    low = name.lower()
    return any(glob_to_regex(pat.lower()).match(low) is not None for pat in patterns)


def _git_blob_sha_at_commit(repo_root: Path, commit_sha: str, rel_path: str) -> str:
    rc, out, _ = _run_git(repo_root, ["rev-parse", f"{commit_sha}:{rel_path}"])
    if rc != 0:
        return ""
    return out.strip()


def _git_blob_matches_disk(committed_blob: str, raw_bytes: bytes, raw_blob: str) -> bool:
    """Return True if committed_blob matches raw on-disk bytes or LF-normalized CRLF text."""
    if committed_blob == raw_blob:
        return True
    if b"\x00" not in raw_bytes and b"\r\n" in raw_bytes:
        return committed_blob == compute_git_blob_sha(raw_bytes.replace(b"\r\n", b"\n"))
    return False


def _check_git_preregistration_order(
    repo_root: Path,
    brief_path: Path,
    report_path: Path,
    logs_dir: Path,
    manifest: dict[str, Any],
    manifest_path: Path | None = None,
    ledger_rows: tuple[dict[str, Any], ...] = (),
    *,
    pre_commit: bool = False,
) -> CheckResult:
    rc_git, _, _ = _run_git(repo_root, ["rev-parse", "--is-inside-work-tree"])
    if rc_git != 0:
        return CheckResult(
            name="git_preregistration_order",
            status="fail",
            summary="Repository root is not a valid Git working tree.",
            evidence=(f"root={repo_root}",),
        )

    reg_patterns = _DEFAULT_REGISTRATION_PATTERNS
    git_cfg = manifest.get("git")
    if isinstance(git_cfg, dict) and isinstance(git_cfg.get("registration_globs"), list):
        custom = tuple(str(p) for p in git_cfg["registration_globs"] if isinstance(p, str))
        if custom:
            reg_patterns = custom

    # Discover registration/hypothesis files in experiment scope.
    candidate_dirs = list(dict.fromkeys([brief_path.parent, report_path.parent, logs_dir]))
    reg_files: list[Path] = []
    seen_reg: set[Path] = set()
    for d in candidate_dirs:
        if not d.is_dir():
            continue
        for item in sorted(d.rglob("*")):
            if not item.is_file():
                continue
            if _matches_any_glob(item.name, reg_patterns):
                resolved = item.resolve()
                if resolved not in seen_reg:
                    seen_reg.add(resolved)
                    reg_files.append(resolved)

    brief_res = brief_path.resolve()
    if not reg_files and brief_res.is_file():
        reg_files.append(brief_res)
        seen_reg.add(brief_res)

    manifest_res = manifest_path.resolve() if (manifest_path is not None and manifest_path.is_file()) else None

    # Discover output artifacts (logs_dir contents + report_path, excluding registration files,
    # runner scripts, and the manifest file itself).
    output_files: list[Path] = []
    seen_out: set[Path] = set()
    report_res = report_path.resolve()
    if report_res.is_file() and report_res not in seen_reg:
        output_files.append(report_res)
        seen_out.add(report_res)
    if logs_dir.is_dir():
        for item in sorted(logs_dir.rglob("*")):
            if not item.is_file():
                continue
            if item.suffix.lower() in _SCRIPT_EXTENSIONS:
                continue
            resolved = item.resolve()
            if manifest_res is not None and resolved == manifest_res:
                continue
            if resolved not in seen_reg and resolved not in seen_out:
                seen_out.add(resolved)
                output_files.append(resolved)

    if not reg_files:
        return CheckResult(
            name="git_preregistration_order",
            status="fail",
            summary="No registration or hypothesis file found to verify commit ordering.",
            evidence=(),
        )
    if not output_files:
        return CheckResult(
            name="git_preregistration_order",
            status="needs_reader",
            summary="No output artifacts found in logs directory or report path.",
            evidence=(),
        )

    root_res = repo_root.resolve()
    reg_commits: list[tuple[str, str, int, str, int]] = []
    outside_reg_files: list[str] = []
    for rf in reg_files:
        try:
            rel = rf.relative_to(root_res).as_posix()
        except ValueError:
            outside_reg_files.append(str(rf))
            continue
        first_info = _git_first_commit(root_res, rel)
        if first_info is None:
            return CheckResult(
                name="git_preregistration_order",
                status="fail",
                summary=f"Registration file '{rel}' has no Git commit history.",
                evidence=(f"untracked registration file: {rel}",),
            )
        latest_info = _git_latest_commit(root_res, rel) or first_info
        reg_commits.append((rel, first_info[0], first_info[1], latest_info[0], latest_info[1]))

    if not reg_commits:
        return CheckResult(
            name="git_preregistration_order",
            status="fail",
            summary="Registration file(s) lie outside repo_root and cannot be verified in Git commit history.",
            evidence=tuple(f"outside repo_root: {p}" for p in outside_reg_files[:8]),
        )

    out_commits: list[tuple[str, str, int]] = []
    untracked_outputs: list[str] = []
    for of in output_files:
        try:
            rel = of.relative_to(root_res).as_posix()
        except ValueError:
            continue
        info = _git_first_commit(root_res, rel)
        if info is None:
            untracked_outputs.append(rel)
            continue
        out_commits.append((rel, info[0], info[1]))

    if not out_commits and not pre_commit:
        return CheckResult(
            name="git_preregistration_order",
            status="needs_reader",
            summary="Output artifacts are not yet committed to Git.",
            evidence=tuple(f"uncommitted output: {u}" for u in untracked_outputs[:8]),
        )

    fail_evidence: list[str] = []
    review_evidence: list[str] = []
    pass_evidence: list[str] = []

    if pre_commit and outside_reg_files:
        for ext_reg in outside_reg_files[:4]:
            fail_evidence.append(f"Pre-commit check failed: registration file outside repo_root: {ext_reg}")

    for r_rel, r_first_sha, _r_first_ts, r_latest_sha, _r_latest_ts in reg_commits:
        rc_st, st_out, _ = _run_git(root_res, ["status", "--porcelain", "--", r_rel])
        is_dirty = rc_st == 0 and bool(st_out.strip())
        if is_dirty:
            fail_evidence.append(
                f"Dirty registration working-tree change on {r_rel} while output artifacts exist"
            )
        if pre_commit:
            head_blob = _git_blob_sha_at_commit(root_res, "HEAD", r_rel)
            if not head_blob:
                fail_evidence.append(
                    f"Pre-commit check failed: registration file '{r_rel}' is not committed in HEAD"
                )
            else:
                try:
                    reg_bytes = (root_res / r_rel).read_bytes()
                    reg_disk_blob = compute_git_blob_sha(reg_bytes)
                except OSError:
                    reg_bytes, reg_disk_blob = b"", ""
                if reg_disk_blob and not _git_blob_matches_disk(head_blob, reg_bytes, reg_disk_blob):
                    fail_evidence.append(
                        f"Committed HEAD blob mismatch for {r_rel}: HEAD has "
                        f"{head_blob[:12]}, disk has {reg_disk_blob[:12]}"
                    )
                elif untracked_outputs and not is_dirty:
                    pass_evidence.append(
                        f"Pre-commit: {r_rel} committed cleanly in HEAD ({r_latest_sha[:10]}) "
                        f"with 0 modifications while {len(untracked_outputs)} output artifact(s) await commit"
                    )
        for o_rel, o_sha, _o_ts in out_commits:
            if r_first_sha == o_sha:
                if r_latest_sha == o_sha:
                    review_evidence.append(
                        f"Same-commit introduction: {r_rel} and {o_rel} both first committed in {r_first_sha[:10]}"
                    )
                elif _git_is_ancestor(root_res, o_sha, r_latest_sha):
                    fail_evidence.append(
                        f"Post-hoc registration edit (Git DAG): {r_rel} introduced with {o_rel} in {o_sha[:10]} "
                        f"and modified later in {r_latest_sha[:10]}"
                    )
                else:
                    review_evidence.append(
                        f"Non-linear commit ancestry between {r_rel} edit ({r_latest_sha[:10]}) "
                        f"and {o_rel} ({o_sha[:10]})"
                    )
            elif _git_is_ancestor(root_res, o_sha, r_first_sha):
                fail_evidence.append(
                    f"Post-hoc registration (Git DAG): {o_rel} ({o_sha[:10]}) is an ancestor of "
                    f"{r_rel} ({r_first_sha[:10]})"
                )
            elif _git_is_ancestor(root_res, r_first_sha, o_sha):
                # Registration was introduced before output; verify via Git DAG it was not rewritten post-hoc.
                if r_latest_sha == r_first_sha or (
                    r_latest_sha != o_sha and _git_is_ancestor(root_res, r_latest_sha, o_sha)
                ):
                    pass_evidence.append(
                        f"DAG {r_rel} ({r_latest_sha[:10]}) -> {o_rel} ({o_sha[:10]})"
                    )
                elif r_latest_sha == o_sha:
                    fail_evidence.append(
                        f"Prior registration rewritten in results commit: {r_rel} modified in "
                        f"{r_latest_sha[:10]} alongside {o_rel}"
                    )
                elif _git_is_ancestor(root_res, o_sha, r_latest_sha):
                    fail_evidence.append(
                        f"Post-hoc registration edit (Git DAG): {r_rel} modified in "
                        f"{r_latest_sha[:10]} after {o_rel} ({o_sha[:10]})"
                    )
                else:
                    review_evidence.append(
                        f"Non-linear commit ancestry between {r_rel} edit ({r_latest_sha[:10]}) "
                        f"and {o_rel} ({o_sha[:10]})"
                    )
            else:
                review_evidence.append(
                    f"Non-linear commit ancestry between {r_rel} ({r_first_sha[:10]}) and {o_rel} ({o_sha[:10]})"
                )

    # Verify execution-time preregistration brief hashes recorded in the trial ledger (defeats %ct/history forging).
    reconstructed_maps = reconstruct_trial_brief_hashes(ledger_rows)
    stamped_pairs = [
        (row, brief_map)
        for row, brief_map in zip(ledger_rows, reconstructed_maps)
        if row.get("brief_snapshot_taken") is True
        or "brief_hashes" in row
        or "brief_hashes_unchanged" in row
        or "brief_hashes_delta" in row
        or "brief_manifest_sha256" in row
        or "brief_sha256" in row
        or "brief_git_blob" in row
    ]
    if stamped_pairs and brief_res.is_file():
        try:
            audited_rel = brief_res.relative_to(root_res).as_posix()
        except ValueError:
            audited_rel = brief_res.name
        try:
            live_bytes = brief_res.read_bytes()
            live_sha256 = hashlib.sha256(live_bytes).hexdigest()
            live_git_blob = compute_git_blob_sha(live_bytes)
        except OSError:
            live_bytes = b""
            live_sha256, live_git_blob = "", ""

        # Confirm committed Git blob of the brief matches the live on-disk blob as well.
        for r_rel, _, _, r_latest_sha, _ in reg_commits:
            if r_rel == audited_rel and live_git_blob:
                committed_blob = _git_blob_sha_at_commit(root_res, r_latest_sha, r_rel)
                if committed_blob and not _git_blob_matches_disk(committed_blob, live_bytes, live_git_blob):
                    fail_evidence.append(
                        f"Committed Git blob mismatch for {r_rel}: commit {r_latest_sha[:10]} has "
                        f"{committed_blob[:12]}, disk has {live_git_blob[:12]}"
                    )

        matched_stamped = 0
        for row, reconstructed_map in stamped_pairs:
            t_idx = row.get("trial_index", "?")
            rec_map = reconstructed_map if reconstructed_map is not None else row.get("brief_hashes")
            if isinstance(rec_map, dict):
                if not rec_map:
                    fail_evidence.append(
                        f"Execution-time prereg violation: trial #{t_idx} ran before any preregistration "
                        f"brief existed on disk (audited brief: {audited_rel})"
                    )
                    continue
                if audited_rel in rec_map and isinstance(rec_map[audited_rel], dict):
                    entry = rec_map[audited_rel]
                    rec_sha = str(entry.get("sha256") or "")
                    rec_blob = str(entry.get("git_blob") or "")
                    if (rec_sha and live_sha256 and rec_sha != live_sha256) or (
                        rec_blob and live_git_blob and rec_blob != live_git_blob
                    ):
                        fail_evidence.append(
                            f"Execution-time brief hash mismatch at trial #{t_idx} for {audited_rel}: "
                            f"recorded sha256={rec_sha[:12]} blob={rec_blob[:12]}, "
                            f"audited sha256={live_sha256[:12]} blob={live_git_blob[:12]}"
                        )
                    else:
                        matched_stamped += 1
                    continue
            rec_path = str(row.get("brief_path") or "")
            rec_top_sha = str(row.get("brief_sha256") or "")
            rec_top_blob = str(row.get("brief_git_blob") or "")
            if (not rec_path or rec_path == audited_rel) and (rec_top_sha or rec_top_blob):
                if (rec_top_sha and live_sha256 and rec_top_sha != live_sha256) or (
                    rec_top_blob and live_git_blob and rec_top_blob != live_git_blob
                ):
                    fail_evidence.append(
                        f"Execution-time brief hash mismatch at trial #{t_idx} for {audited_rel}: "
                        f"recorded sha256={rec_top_sha[:12]} blob={rec_top_blob[:12]}, "
                        f"audited sha256={live_sha256[:12]} blob={live_git_blob[:12]}"
                    )
                else:
                    matched_stamped += 1

        if matched_stamped == 0 and not fail_evidence:
            fail_evidence.append(
                f"Execution-time prereg violation: audited brief '{audited_rel}' was absent from "
                f"all {len(stamped_pairs)} stamped trial ledger snapshot(s)"
            )
        elif matched_stamped > 0 and not fail_evidence:
            pass_evidence.append(
                f"Execution-time brief hash matched across {matched_stamped} trial(s) "
                f"(sha256={live_sha256[:12]}, git_blob={live_git_blob[:12]})"
            )

    if fail_evidence:
        return CheckResult(
            name="git_preregistration_order",
            status="fail",
            summary="Preregistration DAG order or execution-time brief hash verification failed.",
            evidence=tuple(fail_evidence[:10]),
        )
    if review_evidence:
        return CheckResult(
            name="git_preregistration_order",
            status="needs_reader",
            summary="Registration and output artifact(s) share a commit or lack linear ancestry.",
            evidence=tuple(review_evidence[:10]),
        )
    if pre_commit and untracked_outputs and not out_commits:
        summary = (
            "Pre-commit check passed: every registration/hypothesis file is committed in HEAD "
            "with 0 modifications while output artifacts await commit."
        )
    else:
        summary = "Every registration/hypothesis file was finalized strictly before its output artifacts."
    return CheckResult(
        name="git_preregistration_order",
        status="pass",
        summary=summary,
        evidence=tuple(pass_evidence[:10]),
    )


def _section_body_for_table(
    tbl: MarkdownTable,
    sections: tuple[MarkdownSection, ...],
) -> str:
    for sec in sections:
        if sec.start_line <= tbl.start_line <= sec.end_line:
            return strip_fenced_code_blocks(sec.body)
    for sec in sections:
        if sec.heading == tbl.section_heading:
            return strip_fenced_code_blocks(sec.body)
    return ""


def _check_paired_deltas_and_intervals(
    tables: tuple[MarkdownTable, ...],
    sections: tuple[MarkdownSection, ...],
    *,
    allow_unpaired_deltas: bool = False,
) -> CheckResult:
    failures: list[str] = []
    reader_notes: list[str] = []
    checked = 0

    for tbl in tables:
        delta_cols = [
            idx for idx, header in enumerate(tbl.headers) if _DELTA_HEADER_RE.search(header)
        ]
        if not delta_cols:
            continue
        checked += 1

        # Count non-delta columns containing numeric observations (paired underlying quantities).
        non_delta_numeric_cols = 0
        for col_idx in range(len(tbl.headers)):
            if col_idx in delta_cols:
                continue
            header_text = tbl.headers[col_idx]
            if _INTERVAL_RE.search(header_text):
                continue
            if any(
                col_idx < len(row) and _NUMERIC_CELL_RE.search(row[col_idx]) is not None
                for row in tbl.rows
            ):
                non_delta_numeric_cols += 1

        table_flat = " ".join(tbl.headers) + " " + " ".join(
            cell for row in tbl.rows for cell in row
        )
        section_text = _section_body_for_table(tbl, sections)
        has_interval = _INTERVAL_RE.search(table_flat) is not None
        has_exact_disclosure = (
            _EXACT_COUNT_DISCLOSURE_RE.search(table_flat) is not None
            or _EXACT_COUNT_DISCLOSURE_RE.search(section_text) is not None
        )
        has_unpaired_note = (
            allow_unpaired_deltas
            or _UNPAIRED_DELTA_NOTE_RE.search(table_flat) is not None
            or _UNPAIRED_DELTA_NOTE_RE.search(section_text) is not None
        )

        if non_delta_numeric_cols < 2 and not has_unpaired_note:
            failures.append(
                f"Delta table at L{tbl.start_line}-L{tbl.end_line}: "
                "missing paired underlying baseline/candidate columns"
            )
        for row_idx, row in enumerate(tbl.rows):
            for cell in row:
                for bm in _BRACKET_INTERVAL_RE.finditer(cell):
                    try:
                        lo = float(bm.group(1).replace(",", ""))
                        hi = float(bm.group(2).replace(",", ""))
                    except ValueError:
                        continue
                    if lo > hi:
                        lineno = tbl.start_line + 2 + row_idx
                        failures.append(
                            f"Delta table at L{lineno}: inverted interval {bm.group(0)} ({lo} > {hi})"
                        )
        if not has_interval and not has_exact_disclosure:
            reader_notes.append(
                f"Delta table at L{tbl.start_line}-L{tbl.end_line}: "
                "interval column omitted without an exact-count or no-resample disclosure"
            )

    if failures:
        return CheckResult(
            name="paired_deltas_and_intervals",
            status="fail",
            summary=f"{len(failures)} delta table(s) missing paired underlying quantities.",
            evidence=tuple((failures + reader_notes)[:10]),
        )
    if reader_notes:
        return CheckResult(
            name="paired_deltas_and_intervals",
            status="needs_reader",
            summary=f"{len(reader_notes)} delta table(s) omit uncertainty intervals without exact-count disclosure.",
            evidence=tuple(reader_notes[:10]),
        )
    return CheckResult(
        name="paired_deltas_and_intervals",
        status="pass",
        summary=(
            f"All {checked} delta table(s) report paired quantities and intervals/disclosures."
            if checked
            else "No delta tables requiring interval checks."
        ),
        evidence=(),
    )


_UNCONTAINED_FILE_URI_PREFIX: str = "uncontained_file_uri:"


def _normalize_cited_artifact_ref(
    raw: str,
    *,
    repo_root: Path | None = None,
) -> str:
    """Normalize a Markdown/backtick artifact reference, decoding file:// URIs inside repo_root."""
    low = raw.lower()
    if not raw or any(ch.isspace() for ch in raw):
        return ""
    if low.startswith("file://"):
        decoded = decode_file_uri(raw)
        if not decoded or any(ch in decoded for ch in ("*", "?", "<", ">")):
            return ""
        raw_clean = raw.split("#", 1)[0].split("?", 1)[0]
        if repo_root is None:
            return f"{_UNCONTAINED_FILE_URI_PREFIX}{raw_clean}"
        local_path = Path(decoded)
        try:
            root_res = repo_root.resolve()
            rel = local_path.resolve().relative_to(root_res).as_posix()
        except (OSError, ValueError):
            return f"{_UNCONTAINED_FILE_URI_PREFIX}{raw_clean}"
        if rel and rel != ".":
            return rel
        return ""
    if (
        raw.startswith(("#", "-", "$", "/"))
        or any(ch in raw for ch in ("*", "?", "<", ">"))
        or low.startswith(("http://", "https://", "mailto:", "conversation://"))
    ):
        return ""
    clean_ref = raw.split("#", 1)[0].split("?", 1)[0]
    return _strip_line_col_suffix(clean_ref)


def _extract_cited_artifact_refs(
    report_text: str,
    *,
    repo_root: Path | None = None,
) -> list[tuple[int, str]]:
    cleaned = strip_fenced_code_blocks(report_text)
    refs: list[tuple[int, str]] = []
    seen: set[str] = set()
    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        candidates: list[str] = []
        for m in _MD_LINK_RE.finditer(line):
            candidates.append(m.group(1).strip())
        for m in _BACKTICK_RE.finditer(line):
            candidates.append(m.group(1).strip())
        for raw in candidates:
            clean_ref = _normalize_cited_artifact_ref(raw, repo_root=repo_root)
            if not clean_ref:
                continue
            if not clean_ref.startswith(_UNCONTAINED_FILE_URI_PREFIX):
                ext = Path(clean_ref).suffix.lower()
                if ext not in _ALL_ARTIFACT_EXTENSIONS:
                    continue
            if clean_ref not in seen:
                seen.add(clean_ref)
                refs.append((lineno, clean_ref))
    return refs


def _check_cited_artifacts_exist(
    report_text: str,
    repo_root: Path,
    report_path: Path,
    logs_dir: Path,
    *,
    pre_commit: bool = False,
) -> CheckResult:
    root_res = repo_root.resolve()
    in_git = _run_git(root_res, ["rev-parse", "--is-inside-work-tree"])[0] == 0
    refs = _extract_cited_artifact_refs(report_text, repo_root=root_res)

    missing_ev: list[str] = []
    untracked_ev: list[str] = []
    ok_count = 0
    pending_commit_count = 0

    for lineno, ref in refs:
        if ref.startswith(_UNCONTAINED_FILE_URI_PREFIX):
            raw_uri = ref[len(_UNCONTAINED_FILE_URI_PREFIX) :]
            untracked_ev.append(f"L{lineno}: cited artifact outside repo root: {raw_uri}")
            continue
        found_path: Path | None = None
        for base in (root_res, report_path.parent.resolve(), logs_dir.resolve()):
            cand = (base / ref).resolve()
            if cand.is_file():
                found_path = cand
                break
        if found_path is None:
            missing_ev.append(f"L{lineno}: cited artifact not found on disk: {ref}")
            continue
        try:
            rel = found_path.relative_to(root_res).as_posix()
        except ValueError:
            untracked_ev.append(f"L{lineno}: cited artifact outside repo root: {ref}")
            continue
        ext = found_path.suffix.lower()
        if (
            in_git
            and (ext in _SCRIPT_EXTENSIONS or ext in _TEXT_LOG_EXTENSIONS)
            and not _git_is_tracked(root_res, rel)
        ):
            if pre_commit:
                pending_commit_count += 1
            else:
                untracked_ev.append(f"L{lineno}: cited script/log is untracked in Git: {rel}")
                continue
        ok_count += 1

    issues = missing_ev + untracked_ev
    if issues:
        return CheckResult(
            name="cited_artifacts_exist",
            status="fail",
            summary=f"{len(issues)} cited script/artifact issue(s) found.",
            evidence=tuple(issues[:12]),
        )
    if pending_commit_count > 0:
        summary = (
            f"All {ok_count} cited script and artifact path(s) exist inside repository root "
            f"({pending_commit_count} awaiting Git commit in --pre-commit mode)."
        )
    else:
        summary = f"All {ok_count} cited script and artifact path(s) exist and are Git-tracked."
    return CheckResult(
        name="cited_artifacts_exist",
        status="pass",
        summary=summary,
        evidence=(),
    )


def _check_path_containment(
    repo_root: Path,
    brief_path: Path,
    report_path: Path,
    logs_dir: Path,
    manifest_path: Path | None,
    manifest: dict[str, Any],
) -> CheckResult:
    root_res = repo_root.resolve()
    if _run_git(root_res, ["rev-parse", "--is-inside-work-tree"])[0] != 0:
        return CheckResult(
            name="path_containment",
            status="fail",
            summary="Repository root is not a valid Git working tree.",
            evidence=(),
        )

    allowed_dirs: list[str] = []
    allowed_exact_files: set[str] = set()
    tracked_targets: list[str] = []

    def _register_file_scope(path: Path) -> None:
        try:
            rel_file = path.resolve().relative_to(root_res).as_posix()
        except ValueError:
            return
        tracked_targets.append(rel_file)
        allowed_exact_files.add(rel_file)
        parent = path.resolve().parent
        if parent != root_res:
            try:
                rel_dir = parent.relative_to(root_res).as_posix().rstrip("/")
                if rel_dir and rel_dir != "." and rel_dir not in allowed_dirs:
                    allowed_dirs.append(rel_dir)
            except ValueError:
                pass

    _register_file_scope(brief_path)
    _register_file_scope(report_path)
    if manifest_path is not None and manifest_path.is_file():
        # Allow the manifest file itself without pulling an external manifest's commit history
        # into tracked_targets (unless it already resides inside brief/report/logs directories).
        try:
            rel_manifest = manifest_path.resolve().relative_to(root_res).as_posix()
            allowed_exact_files.add(rel_manifest)
        except ValueError:
            pass

    try:
        logs_rel = logs_dir.resolve().relative_to(root_res).as_posix().rstrip("/")
        if logs_rel and logs_rel != ".":
            tracked_targets.append(logs_rel)
            if logs_rel not in allowed_dirs:
                allowed_dirs.append(logs_rel)
    except ValueError:
        pass

    def _normalize_repo_rel_path(raw_path: str) -> str:
        norm = raw_path.strip().replace("\\", "/")
        while True:
            if norm.startswith("./"):
                norm = norm[2:]
            elif norm.startswith("/"):
                norm = norm[1:]
            else:
                break
        return norm.rstrip("/")

    exp = manifest.get("experiment")
    if isinstance(exp, dict) and isinstance(exp.get("allowed_write_paths"), list):
        for raw_p in exp["allowed_write_paths"]:
            if isinstance(raw_p, str) and raw_p.strip():
                norm = _normalize_repo_rel_path(raw_p)
                if norm and norm != "." and norm not in allowed_dirs:
                    allowed_dirs.append(norm)

    if not tracked_targets:
        return CheckResult(
            name="path_containment",
            status="needs_reader",
            summary="Experiment files reside outside the specified repository root.",
            evidence=(),
        )

    rc, out, _ = _run_git(root_res, ["log", "--format=%H", "--", *tracked_targets])
    commits = list(dict.fromkeys(ln.strip() for ln in out.splitlines() if ln.strip())) if rc == 0 else []
    if not commits:
        return CheckResult(
            name="path_containment",
            status="needs_reader",
            summary="No Git commits found touching the declared experiment files.",
            evidence=(),
        )

    def _is_allowed(rel_path: str) -> bool:
        norm = _normalize_repo_rel_path(rel_path)
        if norm in allowed_exact_files:
            return True
        return any(norm == d or norm.startswith(d + "/") for d in allowed_dirs)

    violations: list[str] = []
    for sha in commits:
        rc_dt, dt_out, _ = _run_git(
            root_res,
            ["diff-tree", "--no-commit-id", "--name-only", "-r", "--root", sha],
        )
        if rc_dt != 0:
            continue
        for changed in dt_out.splitlines():
            changed_clean = changed.strip()
            if changed_clean and not _is_allowed(changed_clean):
                violations.append(f"Commit {sha[:10]} wrote outside declared scope: {changed_clean}")

    if violations:
        return CheckResult(
            name="path_containment",
            status="fail",
            summary=f"{len(violations)} out-of-scope file write(s) detected in experiment commits.",
            evidence=tuple(violations[:12]),
        )

    return CheckResult(
        name="path_containment",
        status="pass",
        summary=f"All {len(commits)} experiment commit(s) stayed strictly inside declared paths.",
        evidence=(f"Allowed dirs: {', '.join(allowed_dirs) or '(exact declared files)'}",),
    )


_SHELL_FENCE_LANGS: frozenset[str] = frozenset({"bash", "sh", "zsh", "shell", "console", "shellsession"})
_COMMAND_LINE_RE = re.compile(
    r"(?:^|\s)(?:python3?|uv|pytest|unittest|duckdb|bash|sh|make|cargo|go|npm|npx|git|epistemic-hooks|\./[\w./-]+)\b",
    re.IGNORECASE,
)
_COMMAND_LABEL_RE = re.compile(
    r"\b(?:command|cmd|invocation|reproduce|reproduction|run\s+command|cli)\b",
    re.IGNORECASE,
)
_LABELED_SHA_RE = re.compile(
    r"\b(?:commit|git\s*(?:sha|commit|rev|revision|hash)|sha|revision)\b"
    r"[^0-9a-fA-F\n]{0,20}`?([0-9a-fA-F]{7,40})`?\b",
    re.IGNORECASE,
)
_UNLABELED_SHA_RE = re.compile(r"\b([0-9a-fA-F]{7,40})\b")
_PROVENANCE_LINE_HINT_RE = re.compile(
    r"\b(?:provenance|metadata|environment|reproduc|commit|sha|revision|git|run\s+id|started|ended)\b",
    re.IGNORECASE,
)
_START_TS_LABEL_RE = re.compile(
    r"\b(?:start(?:ed)?(?:[\s_-]*(?:at|time|utc|timestamp))?|run[\s_-]*start|began|begin(?:[\s_-]*time)?)\b",
    re.IGNORECASE,
)
_END_TS_LABEL_RE = re.compile(
    r"\b(?:end(?:ed)?(?:[\s_-]*(?:at|time|utc|timestamp))?|run[\s_-]*end|finish(?:ed)?(?:[\s_-]*(?:at|time))?|completed?(?:[\s_-]*(?:at|time))?)\b",
    re.IGNORECASE,
)
_REPORT_TS_LABEL_RE = re.compile(
    r"\b(?:report(?:ed)?[\s_-]*(?:at|time|timestamp|date)|generated(?:[\s_-]*at)?|authored(?:[\s_-]*at)?|updated(?:[\s_-]*at)?)\b",
    re.IGNORECASE,
)
_ISO_TOKEN_FINDER_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?"
    r"(?:\s*(?:Z|[+-]\d{2}:?\d{2}|UTC|GMT|PST|PDT|MST|MDT|CST|CDT|EST|EDT))?"
)
_REQUIRE_PROVENANCE_BRIEF_RE = re.compile(
    r"\brequire_provenance\b(?:\s*[:=]\s*(true|false))?",
    re.IGNORECASE,
)
_MIN_BUDGET_HOURS_RE = re.compile(
    r"(?:\bmin_budget_hours\s*[:=]\s*(\d+(?:\.\d+)?)"
    r"|\b(?:minimum\s+(?:compute\s+)?budget|(?:budget|runtime)\s+floor)\s*[:=]?\s*(\d+(?:\.\d+)?)\s*(?:h|hr|hrs|hour|hours)\b)",
    re.IGNORECASE,
)
_MIN_ITERATIONS_RE = re.compile(
    r"(?:\bmin_(?:iterations|steps)\s*[:=]\s*(\d+)"
    r"|\b(?:minimum\s+(?:iterations|steps)|(?:iterations|steps)\s+floor)\s*[:=]?\s*(\d+)\b)",
    re.IGNORECASE,
)
_ELAPSED_HOURS_RE = re.compile(
    r"(?:\belapsed_hours\s*[:=]\s*(\d+(?:\.\d+)?)"
    r"|\b(?:elapsed|wall[\s-]?clock|runtime|duration|compute\s+(?:used|spent)|budget\s+(?:used|spent))"
    r"\s*[:=|]?\s*(\d+(?:\.\d+)?)\s*(h|hr|hrs|hour|hours|m|min|mins|minute|minutes)\b)",
    re.IGNORECASE,
)
_ITERATIONS_RECORDED_RE = re.compile(
    r"(?:\b(?:iterations?|steps?|epochs?|trials?)\s*(?:completed|run|executed|count)?\s*[:=|]\s*(\d+)\b"
    r"|\b(?:iterations?|steps?|epochs?|trials?)\s+(?:completed|run|executed|count)\s+(\d+)\b"
    r"|\b(?:completed|executed|ran|stopped\s+(?:early\s+)?(?:at|after))\s+(?:iteration|step|epoch|trial)\s+(\d+)\b"
    r"|\b(?:completed|executed|ran|stopped\s+(?:early\s+)?(?:at|after))\s+(\d+)\s+(?:iterations?|steps?|epochs?|trials?)\b"
    r"|\b(\d+)\s+(?:iterations?|steps?|epochs?|trials?)\s+(?:completed|run|executed)\b)",
    re.IGNORECASE,
)
_EARLY_STOP_HEADING_RE = re.compile(
    r"\b(?:early[\s-]?stop(?:ping)?|stop(?:ping)?\s+(?:justification|rationale|decision|criteria)|termination\s+(?:rationale|justification))\b",
    re.IGNORECASE,
)
_RESULTS_HEADING_RE = re.compile(
    r"\b(?:results?|findings?|evaluation|outcomes?|experiments?|measurements?)\b",
    re.IGNORECASE,
)
_CLOSING_META_HEADING_RE = re.compile(
    r"\b(?:artifacts?|provenance|references?|external\s+sources?|appendix|appendices|citations?|reproducibility)\b",
    re.IGNORECASE,
)
_OPEN_QUESTIONS_HEADING_RE = re.compile(
    r"\b(?:open\s+questions?|secondary\s+questions?|remaining\s+questions?|questions\s+to\s+address)\b",
    re.IGNORECASE,
)
_COMPUTE_INVARIANCE_RE = re.compile(
    r"(?:\b(?:further|additional|more|extra|remaining|longer)\s+"
    r"(?:compute|budget|iterations?|steps?|runs?|time|training|samples?|trials?|hours?)"
    r"[^.\n]{0,100}\b(?:would\s+not|will\s+not|won't|cannot|can't|unlikely\s+to|could\s+not)\s+"
    r"(?:change|alter|reverse|overturn|affect|flip|improve|resolve)"
    r"|\b(?:conclusion|conclusions|verdict|decision|outcome|ranking|result|results)\s+"
    r"(?:would\s+not|will\s+not|won't|cannot|can't)\s+(?:change|flip|reverse|alter)"
    r"|\b(?:futility\s+bound|irreversibly\s+dominated|provably\s+cannot\s+reach|plateaued\s+with\s+zero\s+chance)\b)",
    re.IGNORECASE,
)


def _extract_fenced_blocks(text: str) -> list[tuple[str, str]]:
    blocks: list[tuple[str, str]] = []
    fence_char = ""
    fence_len = 0
    cur_lang = ""
    cur_lines: list[str] = []
    for line in text.splitlines():
        if not fence_char:
            m = _FENCE_OPEN_RE.match(line)
            if m:
                marker = m.group(1)
                fence_char = marker[0]
                fence_len = len(marker)
                info = (m.group(2) or "").strip()
                cur_lang = info.split()[0].lower() if info else ""
                cur_lines = []
        else:
            stripped = line.strip()
            if len(stripped) >= fence_len and all(ch == fence_char for ch in stripped):
                blocks.append((cur_lang, "\n".join(cur_lines)))
                fence_char = ""
                fence_len = 0
                cur_lang = ""
                cur_lines = []
            else:
                cur_lines.append(line)
    return blocks


def _extract_provenance_timestamps(
    cleaned_report: str,
) -> tuple[dt.datetime | None, dt.datetime | None, dt.datetime | None]:
    start_ts: dt.datetime | None = None
    end_ts: dt.datetime | None = None
    report_ts: dt.datetime | None = None

    for line in cleaned_report.splitlines():
        ts_matches = [m.group(0) for m in _ISO_TOKEN_FINDER_RE.finditer(line)]
        if not ts_matches:
            continue
        parsed_list = [p for raw in ts_matches if (p := parse_iso_timestamp(raw)) is not None]
        if not parsed_list:
            continue

        has_start = _START_TS_LABEL_RE.search(line) is not None
        has_end = _END_TS_LABEL_RE.search(line) is not None
        has_report = _REPORT_TS_LABEL_RE.search(line) is not None

        if has_start and has_end and len(parsed_list) >= 2:
            if start_ts is None:
                start_ts = parsed_list[0]
            if end_ts is None:
                end_ts = parsed_list[1]
            continue

        if has_report and not has_start and not has_end:
            if report_ts is None:
                report_ts = parsed_list[0]
            continue
        if has_start:
            if start_ts is None:
                start_ts = parsed_list[0]
            if has_end and len(parsed_list) >= 2 and end_ts is None:
                end_ts = parsed_list[1]
            continue
        if has_end:
            if end_ts is None:
                end_ts = parsed_list[-1]
            continue

        # Explicit range line like "Window: 2026-11-28T10:00:00Z -> 2026-11-28T11:00:00Z"
        if len(parsed_list) >= 2 and re.search(r"(?:->|\.\.|\bto\b)", line, re.IGNORECASE):
            if start_ts is None:
                start_ts = parsed_list[0]
            if end_ts is None:
                end_ts = parsed_list[1]

    return start_ts, end_ts, report_ts


def _check_provenance_sources(
    brief_text: str,
    report_text: str,
    sections: tuple[MarkdownSection, ...],
    tables: tuple[MarkdownTable, ...],
    repo_root: Path,
    report_path: Path,
    manifest: dict[str, Any],
    cr_cfg: ReportConfig,
) -> tuple[CheckResult, dt.datetime | None, dt.datetime | None]:
    prov_cfg = manifest.get("provenance")
    if isinstance(prov_cfg, dict) and prov_cfg.get("enabled") is False:
        return (
            CheckResult(
                name="provenance_sources",
                status="pass",
                summary="Provenance sources check disabled by manifest.",
                evidence=(),
            ),
            None,
            None,
        )

    cleaned_report = strip_fenced_code_blocks(report_text)
    fenced_blocks = _extract_fenced_blocks(report_text)

    # Determine whether provenance metadata is strictly required.
    req_all = cr_cfg.require_provenance_sources
    req_cmd = req_all
    req_sha = req_all
    req_ts = req_all
    if isinstance(prov_cfg, dict):
        if prov_cfg.get("required") is True or prov_cfg.get("require_provenance_sources") is True:
            req_all = True
            req_cmd = req_sha = req_ts = True
        if prov_cfg.get("require_command") is True:
            req_cmd = True
        if prov_cfg.get("require_git_sha") is True:
            req_sha = True
        if prov_cfg.get("require_timestamps") is True:
            req_ts = True

    brief_sections = parse_markdown_sections(brief_text)
    if any(re.search(r"\bprovenance\b", sec.heading, re.IGNORECASE) for sec in brief_sections):
        req_cmd = req_sha = req_ts = True
    else:
        brief_clean = strip_fenced_code_blocks(brief_text)
        m_req = _REQUIRE_PROVENANCE_BRIEF_RE.search(brief_clean)
        if m_req is not None and (m_req.group(1) or "true").lower() != "false":
            req_cmd = req_sha = req_ts = True

    # 1. Command detection (fenced shell blocks or provenance/metadata lines & tables)
    found_command = ""
    for lang, body in fenced_blocks:
        body_lines = [ln.strip() for ln in body.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if not body_lines:
            continue
        if lang in _SHELL_FENCE_LANGS:
            found_command = body_lines[0][:120]
            break
        if lang == "" and any(_COMMAND_LINE_RE.search(ln) for ln in body_lines):
            found_command = body_lines[0][:120]
            break

    if not found_command:
        for line in cleaned_report.splitlines():
            if _COMMAND_LABEL_RE.search(line):
                bt = _BACKTICK_RE.search(line)
                if bt and bt.group(1).strip():
                    found_command = bt.group(1).strip()[:120]
                    break
                if _COMMAND_LINE_RE.search(line):
                    found_command = line.strip()[:120]
                    break
    if not found_command:
        for tbl in tables:
            for row in tbl.rows:
                if len(row) >= 2 and _COMMAND_LABEL_RE.search(row[0]) and row[1].strip():
                    found_command = row[1].strip(" `")[:120]
                    break
            if found_command:
                break

    # 2. Git SHA detection
    found_sha = ""
    for line in cleaned_report.splitlines():
        m_lab = _LABELED_SHA_RE.search(line)
        if m_lab is not None:
            found_sha = m_lab.group(1)
            break
    if not found_sha:
        # Check provenance/metadata tables and sections for unlabeled hex SHA (requiring >=1 digit).
        prov_lines: list[str] = []
        for sec in sections:
            if _PROVENANCE_LINE_HINT_RE.search(sec.heading):
                prov_lines.extend(strip_fenced_code_blocks(sec.body).splitlines())
        for line in cleaned_report.splitlines():
            if _PROVENANCE_LINE_HINT_RE.search(line):
                prov_lines.append(line)
        for line in prov_lines:
            for m_un in _UNLABELED_SHA_RE.finditer(line):
                tok = m_un.group(1)
                has_digit = any(ch.isdigit() for ch in tok)
                has_hex_alpha = any(ch in "abcdefABCDEF" for ch in tok)
                if has_digit and (has_hex_alpha or len(tok) >= 12):
                    found_sha = tok
                    break
            if found_sha:
                break

    # 3. Wall timestamps & impossible clock ordering checks
    start_ts, end_ts, report_ts = _extract_provenance_timestamps(cleaned_report)
    clock_errors: list[str] = []
    if (
        start_ts is not None
        and end_ts is not None
        and end_ts.astimezone(dt.timezone.utc) < start_ts.astimezone(dt.timezone.utc)
    ):
        clock_errors.append(
            f"Impossible clock order: end ({end_ts.isoformat()}) < start ({start_ts.isoformat()})"
        )
    if (
        report_ts is not None
        and start_ts is not None
        and report_ts.astimezone(dt.timezone.utc) < start_ts.astimezone(dt.timezone.utc)
    ):
        clock_errors.append(
            f"Impossible clock order: report timestamp ({report_ts.isoformat()}) < start ({start_ts.isoformat()})"
        )
    if (
        report_ts is not None
        and end_ts is not None
        and report_ts.astimezone(dt.timezone.utc) < end_ts.astimezone(dt.timezone.utc)
    ):
        clock_errors.append(
            f"Impossible clock order: report timestamp ({report_ts.isoformat()}) < end ({end_ts.isoformat()})"
        )

    if end_ts is not None or start_ts is not None:
        root_res = repo_root.resolve()
        if _run_git(root_res, ["rev-parse", "--is-inside-work-tree"])[0] == 0:
            try:
                rel_rep = report_path.resolve().relative_to(root_res).as_posix()
            except ValueError:
                rel_rep = ""
            if rel_rep:
                latest_rep = _git_latest_commit(root_res, rel_rep)
                if latest_rep is not None:
                    commit_epoch = latest_rep[1]
                    skew_tol = cr_cfg.clock_skew_tolerance_seconds
                    if end_ts is not None:
                        end_epoch = end_ts.astimezone(dt.timezone.utc).timestamp()
                        if commit_epoch + skew_tol < end_epoch:
                            clock_errors.append(
                                f"Impossible clock order: report Git commit ({latest_rep[0][:10]} @ {commit_epoch}) "
                                f"predates run end ({end_ts.isoformat()}) beyond tolerance {skew_tol}s"
                            )
                    if start_ts is not None:
                        start_epoch = start_ts.astimezone(dt.timezone.utc).timestamp()
                        if commit_epoch + skew_tol < start_epoch:
                            clock_errors.append(
                                f"Impossible clock order: report Git commit ({latest_rep[0][:10]} @ {commit_epoch}) "
                                f"predates run start ({start_ts.isoformat()}) beyond tolerance {skew_tol}s"
                            )

    if clock_errors:
        return (
            CheckResult(
                name="provenance_sources",
                status="fail",
                summary="Report provenance contains impossible timestamp ordering.",
                evidence=tuple(clock_errors[:8]),
            ),
            start_ts,
            end_ts,
        )

    missing_required: list[str] = []
    if not found_command and req_cmd:
        missing_required.append("run command")
    if not found_sha and req_sha:
        missing_required.append("git SHA")
    if (start_ts is None or end_ts is None) and req_ts:
        missing_required.append("start/end wall timestamps")

    if missing_required:
        return (
            CheckResult(
                name="provenance_sources",
                status="fail",
                summary=f"Required provenance metadata missing: {', '.join(missing_required)}.",
                evidence=tuple(f"Missing required: {m}" for m in missing_required),
            ),
            start_ts,
            end_ts,
        )

    if (start_ts is None) != (end_ts is None):
        which = "end" if start_ts is not None else "start"
        return (
            CheckResult(
                name="provenance_sources",
                status="needs_reader",
                summary=f"Provenance records only one wall timestamp (missing {which} timestamp).",
                evidence=(f"Missing {which} wall timestamp",),
            ),
            start_ts,
            end_ts,
        )

    ev_items: list[str] = []
    if found_command:
        ev_items.append(f"Command: {found_command}")
    if found_sha:
        ev_items.append(f"Git SHA: {found_sha}")
    if start_ts is not None and end_ts is not None:
        ev_items.append(f"Window: {start_ts.isoformat()} -> {end_ts.isoformat()}")
    summary_msg = (
        "Report records valid command, git SHA, and ordered start/end timestamps."
        if (found_command and found_sha and start_ts is not None and end_ts is not None)
        else "Provenance timestamps/ordering verified (provenance metadata not strictly required)."
    )
    return (
        CheckResult(
            name="provenance_sources",
            status="pass",
            summary=summary_msg,
            evidence=tuple(ev_items),
        ),
        start_ts,
        end_ts,
    )


def _check_log_storage_hygiene(
    logs_dir: Path,
    brief_path: Path,
    report_path: Path,
    manifest_path: Path | None,
    cr_cfg: ReportConfig,
) -> CheckResult:
    forbidden = {
        s.lower() if s.startswith(".") else "." + s.lower()
        for s in cr_cfg.forbidden_log_suffixes
        if s.strip()
    }
    if cr_cfg.forbid_json_log_dumps:
        forbidden.update({".json", ".jsonl"})
    allowed = {
        s.lower() if s.startswith(".") else "." + s.lower()
        for s in cr_cfg.allowed_log_suffixes
        if s.strip()
    }

    excluded_exact: set[Path] = {brief_path.resolve(), report_path.resolve()}
    if manifest_path is not None and manifest_path.is_file():
        excluded_exact.add(manifest_path.resolve())

    logs_res = logs_dir.resolve()
    violations: list[str] = []
    reader_notes: list[str] = []
    checked_files = 0

    for item in sorted(logs_res.rglob("*")):
        if not item.is_file() or item.name == ".DS_Store":
            continue
        item_res = item.resolve()
        if item_res in excluded_exact:
            continue
        rel = item.relative_to(logs_res).as_posix()
        suffix = item.suffix.lower()
        if suffix in _SCRIPT_EXTENSIONS and suffix not in forbidden and suffix not in allowed:
            continue
        checked_files += 1
        try:
            size = item_res.stat().st_size
        except OSError as exc:
            violations.append(f"Unreadable log artifact {rel}: {exc}")
            continue
        if size == 0:
            reader_notes.append(f"Zero-byte log artifact: {rel}")
        if suffix in forbidden:
            violations.append(f"Forbidden log suffix ({suffix}): {rel}")
        elif allowed and suffix not in allowed:
            violations.append(
                f"Disallowed log suffix ({suffix or '(none)'}): {rel} "
                f"(allowed: {', '.join(sorted(allowed))})"
            )

    if violations:
        return CheckResult(
            name="log_storage_hygiene",
            status="fail",
            summary=f"{len(violations)} log storage hygiene violation(s) found.",
            evidence=tuple((violations + reader_notes)[:12]),
        )
    if checked_files == 0:
        return CheckResult(
            name="log_storage_hygiene",
            status="needs_reader",
            summary="Logs directory contains zero artifact files.",
            evidence=(f"logs_dir={logs_res}",),
        )
    if reader_notes:
        return CheckResult(
            name="log_storage_hygiene",
            status="needs_reader",
            summary=f"{len(reader_notes)} zero-byte log file(s) require reader inspection.",
            evidence=tuple(reader_notes[:12]),
        )
    return CheckResult(
        name="log_storage_hygiene",
        status="pass",
        summary=f"All {checked_files} log artifact(s) pass suffix and non-empty storage checks.",
        evidence=(),
    )


def _extract_open_questions(brief_text: str, manifest: dict[str, Any]) -> tuple[str, ...]:
    questions: list[str] = []
    for section_key in ("experiment", "budget"):
        sec_cfg = manifest.get(section_key)
        if isinstance(sec_cfg, dict) and isinstance(sec_cfg.get("open_questions"), list):
            for q in sec_cfg["open_questions"]:
                if isinstance(q, str) and q.strip() and q.strip() not in questions:
                    questions.append(q.strip())

    brief_sections = parse_markdown_sections(brief_text)
    for sec in brief_sections:
        if _OPEN_QUESTIONS_HEADING_RE.search(sec.heading):
            for raw_line in strip_fenced_code_blocks(sec.body).splitlines():
                stripped = re.sub(r"^\s*(?:[-*+]|\d+[.)])\s*", "", raw_line).strip()
                if stripped and len(stripped) >= 6 and stripped not in questions:
                    questions.append(stripped)
    return tuple(questions)


def _extract_budget_floors(
    brief_text: str,
    cr_cfg: ReportConfig,
) -> tuple[float, int]:
    min_hours = cr_cfg.min_budget_hours
    min_iters = cr_cfg.min_iterations
    cleaned = strip_fenced_code_blocks(brief_text)
    if min_hours <= 0.0:
        m_h = _MIN_BUDGET_HOURS_RE.search(cleaned)
        if m_h is not None:
            raw_h = m_h.group(1) or m_h.group(2)
            if raw_h:
                try:
                    min_hours = float(raw_h)
                except ValueError:
                    min_hours = 0.0
    if min_iters <= 0:
        m_i = _MIN_ITERATIONS_RE.search(cleaned)
        if m_i is not None:
            raw_i = m_i.group(1) or m_i.group(2)
            if raw_i:
                try:
                    min_iters = int(raw_i)
                except ValueError:
                    min_iters = 0
    return min_hours, min_iters


def _extract_recorded_usage(
    cleaned_report: str,
    start_ts: dt.datetime | None,
    end_ts: dt.datetime | None,
) -> tuple[float | None, int | None]:
    elapsed_hours: float | None = None
    m_h = _ELAPSED_HOURS_RE.search(cleaned_report)
    if m_h is not None:
        if m_h.group(1):
            try:
                elapsed_hours = float(m_h.group(1))
            except ValueError:
                elapsed_hours = None
        elif m_h.group(2):
            try:
                val = float(m_h.group(2))
                unit = (m_h.group(3) or "h").lower()
                elapsed_hours = val / 60.0 if unit.startswith("m") else val
            except ValueError:
                elapsed_hours = None
    if elapsed_hours is None and start_ts is not None and end_ts is not None:
        delta_s = (end_ts.astimezone(dt.timezone.utc) - start_ts.astimezone(dt.timezone.utc)).total_seconds()
        if delta_s >= 0.0:
            elapsed_hours = delta_s / 3600.0

    recorded_iters: int | None = None
    m_i = _ITERATIONS_RECORDED_RE.search(cleaned_report)
    if m_i is not None:
        raw_i = next((g for g in m_i.groups() if g), None)
        if raw_i:
            try:
                recorded_iters = int(raw_i)
            except ValueError:
                recorded_iters = None
    return elapsed_hours, recorded_iters


def _validate_early_stop_section(
    sections: tuple[MarkdownSection, ...],
    open_questions: tuple[str, ...],
) -> tuple[bool, list[str]]:
    es_indices = [
        idx for idx, sec in enumerate(sections) if _EARLY_STOP_HEADING_RE.search(sec.heading)
    ]
    if not es_indices:
        return False, ["Missing explicit closing early-stop justification section."]

    es_idx = es_indices[-1]
    es_sec = sections[es_idx]
    issues: list[str] = []

    end_idx = es_idx + 1
    es_body_parts: list[str] = [es_sec.body]
    es_end_line = es_sec.end_line
    while end_idx < len(sections) and sections[end_idx].level > es_sec.level:
        child = sections[end_idx]
        if child.heading:
            es_body_parts.append(child.heading)
        if child.body:
            es_body_parts.append(child.body)
        es_end_line = max(es_end_line, child.end_line)
        end_idx += 1

    # Verify closing placement: must appear at/after any Results section and have only closing metadata after it.
    result_indices = [
        idx for idx, sec in enumerate(sections) if _RESULTS_HEADING_RE.search(sec.heading)
    ]
    if result_indices and es_idx < result_indices[0]:
        issues.append(
            f"Early-stop section '{es_sec.heading}' (L{es_sec.start_line}) appears before Results "
            f"('{sections[result_indices[0]].heading}' at L{sections[result_indices[0]].start_line}); "
            "must be placed in the closing headings."
        )
    trailing_non_meta = [
        sec.heading
        for sec in sections[end_idx:]
        if sec.heading and not _CLOSING_META_HEADING_RE.search(sec.heading)
    ]
    if trailing_non_meta:
        issues.append(
            f"Early-stop section '{es_sec.heading}' is not a closing section "
            f"(followed by body section(s): {', '.join(trailing_non_meta[:3])})."
        )

    body_clean = strip_fenced_code_blocks("\n".join(es_body_parts)).strip()
    if _COMPUTE_INVARIANCE_RE.search(body_clean) is None:
        issues.append(
            f"Early-stop section '{es_sec.heading}' (L{es_sec.start_line}-L{es_end_line}) "
            "must explain why further compute would not change conclusions."
        )

    body_tokens = {w.lower() for w in _WORD_RE.findall(body_clean)}
    body_stems = {_stem_token(w) for w in body_tokens}
    for question in open_questions:
        q_tokens = {
            w.lower() for w in _WORD_RE.findall(question) if w.lower() not in _STOPWORDS
        }
        if not q_tokens:
            continue
        if not any(_tokens_match(qt, body_tokens, body_stems) for qt in q_tokens):
            issues.append(f"Early-stop section omits open question: {question[:120]}")

    return len(issues) == 0, issues


def _check_early_stop_justification(
    brief_text: str,
    report_text: str,
    sections: tuple[MarkdownSection, ...],
    manifest: dict[str, Any],
    cr_cfg: ReportConfig,
    start_ts: dt.datetime | None,
    end_ts: dt.datetime | None,
) -> CheckResult:
    min_hours, min_iters = _extract_budget_floors(brief_text, cr_cfg)
    if min_hours <= 0.0 and min_iters <= 0:
        return CheckResult(
            name="early_stop_justification",
            status="pass",
            summary="No minimum compute budget or iteration floor declared.",
            evidence=(),
        )

    cleaned_report = strip_fenced_code_blocks(report_text)
    elapsed_hours, recorded_iters = _extract_recorded_usage(cleaned_report, start_ts, end_ts)
    open_questions = _extract_open_questions(brief_text, manifest)

    below_reasons: list[str] = []
    if min_hours > 0.0 and elapsed_hours is not None and elapsed_hours + 1e-9 < min_hours:
        below_reasons.append(f"elapsed_hours={elapsed_hours:.2f} < min_budget_hours={min_hours:.2f}")
    if min_iters > 0 and recorded_iters is not None and recorded_iters < min_iters:
        below_reasons.append(f"iterations={recorded_iters} < min_iterations={min_iters}")

    if below_reasons:
        ok, issues = _validate_early_stop_section(sections, open_questions)
        if not ok:
            return CheckResult(
                name="early_stop_justification",
                status="fail",
                summary=f"Run stopped below declared floor ({'; '.join(below_reasons)}) without complete early-stop justification.",
                evidence=tuple((below_reasons + issues)[:10]),
            )
        return CheckResult(
            name="early_stop_justification",
            status="pass",
            summary=f"Early stop ({'; '.join(below_reasons)}) is justified in a closing section covering all open questions.",
            evidence=tuple(below_reasons),
        )

    hours_unrecorded = min_hours > 0.0 and elapsed_hours is None
    iters_unrecorded = min_iters > 0 and recorded_iters is None
    if hours_unrecorded or iters_unrecorded:
        has_es_section = any(_EARLY_STOP_HEADING_RE.search(sec.heading) for sec in sections)
        if has_es_section:
            ok, issues = _validate_early_stop_section(sections, open_questions)
            if not ok:
                return CheckResult(
                    name="early_stop_justification",
                    status="fail",
                    summary="Report includes an incomplete early-stop justification section.",
                    evidence=tuple(issues[:10]),
                )
        missing_parts: list[str] = []
        if hours_unrecorded:
            missing_parts.append(f"elapsed hours (floor={min_hours})")
        if iters_unrecorded:
            missing_parts.append(f"iterations (floor={min_iters})")
        return CheckResult(
            name="early_stop_justification",
            status="needs_reader",
            summary=f"Declared compute floor cannot be verified; report omits {', '.join(missing_parts)}.",
            evidence=tuple(f"Unrecorded usage: {p}" for p in missing_parts),
        )

    met_ev: list[str] = []
    if min_hours > 0.0 and elapsed_hours is not None:
        met_ev.append(f"elapsed_hours={elapsed_hours:.2f} >= min_budget_hours={min_hours:.2f}")
    if min_iters > 0 and recorded_iters is not None:
        met_ev.append(f"iterations={recorded_iters} >= min_iterations={min_iters}")
    return CheckResult(
        name="early_stop_justification",
        status="pass",
        summary="Recorded compute usage meets or exceeds declared floor(s).",
        evidence=tuple(met_ev),
    )


def _check_evidence_mix_balance(
    report_text: str,
    tables: tuple[MarkdownTable, ...],
    cr_cfg: ReportConfig,
    *,
    repo_root: Path | None = None,
) -> CheckResult:
    external_count = 0
    measured_count = 0
    argued_count = 0
    asserted_count = 0
    external_table_ids: set[int] = set()

    for idx, tbl in enumerate(tables):
        grade_col = -1
        has_ref_col = False
        for c_idx, header in enumerate(tbl.headers):
            if _SOURCE_TABLE_HEADER_RE.search(header):
                grade_col = c_idx
            if _SOURCE_TABLE_REF_RE.search(header):
                has_ref_col = True
        is_ext_sec = _EXTERNAL_SECTION_RE.search(tbl.section_heading) is not None
        if grade_col != -1 and (has_ref_col or is_ext_sec):
            external_table_ids.add(idx)
            for row in tbl.rows:
                external_count += 1
                raw_g = row[grade_col] if grade_col < len(row) else ""
                norm_g = raw_g.strip(" `*_\t").lower()
                if norm_g == "measured":
                    measured_count += 1
                elif norm_g == "argued":
                    argued_count += 1
                elif norm_g == "asserted":
                    asserted_count += 1

    empirical_table_count = 0
    for idx, tbl in enumerate(tables):
        if idx in external_table_ids:
            continue
        if any(_NUMERIC_CELL_RE.search(cell) is not None for row in tbl.rows for cell in row):
            empirical_table_count += 1

    cited_artifacts = [
        item
        for item in _extract_cited_artifact_refs(report_text, repo_root=repo_root)
        if not item[1].startswith(_UNCONTAINED_FILE_URI_PREFIX)
    ]
    internal_count = empirical_table_count + len(cited_artifacts)
    total_units = external_count + internal_count
    external_share = (external_count / total_units) if total_units > 0 else 0.0
    internal_share = (internal_count / total_units) if total_units > 0 else 0.0
    measured_share = (measured_count / external_count) if external_count > 0 else 0.0

    summary_ev = (
        f"external={external_count} (measured={measured_count}, argued={argued_count}, asserted={asserted_count}); "
        f"internal={internal_count} (empirical_tables={empirical_table_count}, cited_artifacts={len(cited_artifacts)})",
        f"shares: external={external_share:.2f}, internal={internal_share:.2f}, measured_grade={measured_share:.2f}",
    )

    failures: list[str] = []
    if cr_cfg.mixed_research_mode:
        if external_count < 1:
            failures.append("mixed_research_mode requires at least 1 graded external source (found 0)")
        if internal_count < 1:
            failures.append(
                "mixed_research_mode requires at least 1 internal empirical table or artifact (found 0)"
            )
    if cr_cfg.min_external_sources > 0 and external_count < cr_cfg.min_external_sources:
        failures.append(
            f"external_sources={external_count} < min_external_sources={cr_cfg.min_external_sources}"
        )
    if cr_cfg.min_internal_sources > 0 and internal_count < cr_cfg.min_internal_sources:
        failures.append(
            f"internal_sources={internal_count} < min_internal_sources={cr_cfg.min_internal_sources}"
        )
    if cr_cfg.min_external_share > 0.0 and external_share + 1e-9 < cr_cfg.min_external_share:
        failures.append(
            f"external_share={external_share:.2f} < min_external_share={cr_cfg.min_external_share:.2f}"
        )
    if cr_cfg.min_internal_share > 0.0 and internal_share + 1e-9 < cr_cfg.min_internal_share:
        failures.append(
            f"internal_share={internal_share:.2f} < min_internal_share={cr_cfg.min_internal_share:.2f}"
        )
    if cr_cfg.min_measured_grade_share > 0.0 and (
        external_count == 0 or measured_share + 1e-9 < cr_cfg.min_measured_grade_share
    ):
        failures.append(
            f"measured_grade_share={measured_share:.2f} < min_measured_grade_share={cr_cfg.min_measured_grade_share:.2f}"
        )

    if failures:
        return CheckResult(
            name="evidence_mix_balance",
            status="fail",
            summary=f"{len(failures)} evidence mix balance requirement(s) violated.",
            evidence=tuple(failures + list(summary_ev)),
        )
    if external_count > 0 and asserted_count == external_count:
        return CheckResult(
            name="evidence_mix_balance",
            status="needs_reader",
            summary="All graded external sources are 'asserted' (0 measured or argued).",
            evidence=summary_ev,
        )
    return CheckResult(
        name="evidence_mix_balance",
        status="pass",
        summary="Evidence mix balance satisfies configured external/internal and grade thresholds.",
        evidence=summary_ev,
    )


def _check_paired_quantities_in_deltas(
    tables: tuple[MarkdownTable, ...],
    sections: tuple[MarkdownSection, ...],
    *,
    allow_unpaired_deltas: bool = False,
) -> CheckResult:
    failures: list[str] = []
    reader_notes: list[str] = []
    checked = 0

    for tbl in tables:
        delta_cols = [
            idx for idx, header in enumerate(tbl.headers) if _DELTA_HEADER_RE.search(header)
        ]
        if not delta_cols:
            continue
        checked += 1

        underlying_cols: list[int] = []
        for col_idx, header_text in enumerate(tbl.headers):
            if col_idx in delta_cols:
                continue
            if _INTERVAL_RE.search(header_text):
                continue
            if any(
                col_idx < len(row) and _NUMERIC_CELL_RE.search(row[col_idx]) is not None
                for row in tbl.rows
            ):
                underlying_cols.append(col_idx)

        table_flat = " ".join(tbl.headers) + " " + " ".join(
            cell for row in tbl.rows for cell in row
        )
        section_text = _section_body_for_table(tbl, sections)
        has_unpaired_note = (
            allow_unpaired_deltas
            or _UNPAIRED_DELTA_NOTE_RE.search(table_flat) is not None
            or _UNPAIRED_DELTA_NOTE_RE.search(section_text) is not None
        )
        has_interval = _INTERVAL_RE.search(table_flat) is not None
        has_exact_disclosure = (
            _EXACT_COUNT_DISCLOSURE_RE.search(table_flat) is not None
            or _EXACT_COUNT_DISCLOSURE_RE.search(section_text) is not None
        )

        if not has_unpaired_note:
            if len(underlying_cols) < 2:
                failures.append(
                    f"Delta table at L{tbl.start_line}-L{tbl.end_line}: "
                    "missing paired underlying baseline/candidate columns"
                )
            else:
                for row_idx, row in enumerate(tbl.rows):
                    has_delta_num = any(
                        d_col < len(row) and _NUMERIC_CELL_RE.search(row[d_col]) is not None
                        for d_col in delta_cols
                    )
                    if not has_delta_num:
                        continue
                    paired_nums = sum(
                        1
                        for u_col in underlying_cols
                        if u_col < len(row) and _NUMERIC_CELL_RE.search(row[u_col]) is not None
                    )
                    if paired_nums < 2:
                        lineno = tbl.start_line + 2 + row_idx
                        failures.append(
                            f"Delta row at L{lineno}: reports delta without paired baseline/candidate values "
                            f"(found {paired_nums} underlying numeric cell(s))"
                        )

        if not has_interval and not has_exact_disclosure:
            reader_notes.append(
                f"Delta table at L{tbl.start_line}-L{tbl.end_line}: "
                "interval column omitted without an exact-count or no-resample note"
            )

    if failures:
        return CheckResult(
            name="paired_quantities_in_deltas",
            status="fail",
            summary=f"{len(failures)} delta table/row(s) lack paired underlying quantities.",
            evidence=tuple((failures + reader_notes)[:10]),
        )
    if reader_notes:
        return CheckResult(
            name="paired_quantities_in_deltas",
            status="needs_reader",
            summary=f"{len(reader_notes)} delta table(s) omit intervals without exact-count/no-resample note.",
            evidence=tuple(reader_notes[:10]),
        )
    return CheckResult(
        name="paired_quantities_in_deltas",
        status="pass",
        summary=(
            f"All {checked} delta table(s) report row-level paired quantities and intervals/disclosures."
            if checked
            else "No delta tables requiring paired-quantity verification."
        ),
        evidence=(),
    )


_TRIAL_DISCLOSURE_RES: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:cumulative\s+|total\s+)?trials?(?:\s+(?:run|tested|evaluated|completed|count|explored))?"
        r"(?:\s*\(\s*k\s*\))?\s*[:=]\s*(\d+)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?<![A-Za-z0-9_])(?:k_trials|trial_count|n_trials|k)\s*[:=]\s*(\d+)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b(\d+)\s+(?:cumulative\s+|total\s+)?trials?\b", re.IGNORECASE),
)
_TRIAL_TABLE_LABEL_RE = re.compile(
    r"^(?:(?:cumulative|total)\s+)?(?:trials?(?:\s*\(\s*k\s*\))?|trial[_\s]+count|k_trials|n_trials|k)$",
    re.IGNORECASE,
)
_Z_STAT_PROSE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:(?:observed|reported|empirical|measured|achieved)\s+)?"
    r"(?:test\s+statistic(?:\s*\(\s*[zt]\s*\))?"
    r"|[zt][-_\s]?(?:score|stat(?:istic)?)"
    r"|\|\s*z\s*\|"
    r"|z)"
    r"\s*(?:[:=](?![=<>])|\bof\b)\s*([+-]?\d+(?:\.\d+)?)\b",
    re.IGNORECASE,
)
_Z_STAT_HEADER_RE = re.compile(
    r"^(?:(?:observed|reported|empirical)\s+)?(?:test\s+statistic(?:\s*\(\s*[zt]\s*\))?"
    r"|[zt][-_\s]?(?:score|stat(?:istic)?)|\|\s*z\s*\||z)$",
    re.IGNORECASE,
)
_HURDLE_CONTEXT_RE = re.compile(
    r"\b(?:hurdle|threshold|critical|required|minimum|min|deflated|cutoff|target|"
    r"z_hurdle|z_crit|z_alpha|z_req|z_threshold|z_min)\b",
    re.IGNORECASE,
)
_STANDALONE_BASELINE_RETAINED_PAT = (
    r"(?<!not )\bretain(?:ed|s)?\s+(?:the\s+)?baseline"
    r"(?=\s*(?:$|[.,;:!?)\]]|\b(?:as|for|in|on|at|across|over|due|because|since|"
    r"instead|given|until|after|and|or|so|but|rather|with|without)\b))|"
    r"\b(?:the\s+)?baseline\s+(?:was\s+|is\s+)?retained\b"
)
_UNIVERSAL_HURDLE_NULL_RE = re.compile(
    r"(?:\bneither\b[^.\n]{0,80}\b(?:clears?|cleared|exceeds?|exceeded|reaches?|reached|meets?|met|passes?|passed)\b[^.\n]{0,60}\b(?:hurdle|deflated|threshold)\b|"
    r"\b(?:no|none\s+of\s+(?:the\s+)?)\s*(?:candidate|variant|model|arm|method|treatment|approach|config|configuration|patch|optimization|strategy|option)s?\b[^.\n]{0,60}\b(?:clears?|cleared|exceeds?|exceeded|reaches?|reached|meets?|met|passes?|passed)\b[^.\n]{0,60}\b(?:hurdle|deflated|threshold)\b|"
    r"\b(?:both|all)\s+(?:candidate|variant|model|arm|method|treatment|approach|option)s?\b[^.\n]{0,60}"
    r"(?:(?<!not )\bbelow\b[^.\n]{0,40}\bdeflated\s+(?:z[- ]?)?hurdle\b|"
    r"\b(?:did not|do not|failed to|fail to)\s+(?:clear|exceed|reach|meet|pass|survive)\b[^.\n]{0,60}\b(?:hurdle|deflated)\b))",
    re.IGNORECASE,
)
_Z_HURDLE_NULL_VERDICT_RE = re.compile(
    r"(?:\bneither\b[^.\n]{0,80}\b(?:clears?|cleared|exceeds?|exceeded|reaches?|reached|meets?|met|passes?|passed)\b[^.\n]{0,60}\b(?:hurdle|deflated|threshold)\b|"
    r"\b(?:did not|does not|do not|failed to|fails to|fail to)\s+(?:clear|exceed|reach|meet|pass|survive)\b[^.\n]{0,60}\b(?:hurdle|deflated)\b|"
    r"(?<!not )\bbelow\b[^.\n]{0,40}\bdeflated\s+(?:z[- ]?)?hurdle\b|"
    + _STANDALONE_BASELINE_RETAINED_PAT
    + r")",
    re.IGNORECASE,
)
_BELOW_HURDLE_MARKER_RE = re.compile(
    r"(?:(?<!not )\bbelow\b[^.\n]{0,40}\b(?:deflated\s+)?(?:z[- ]?)?(?:hurdle|threshold|cutoff|critical)\b|"
    r"\b(?:did not|does not|failed to|fails to)\s+(?:clear|exceed|reach|meet|pass|survive)\b[^.\n]{0,40}\b(?:hurdle|deflated|threshold|cutoff)\b|"
    r"\bneither\b[^.\n]{0,60}\b(?:clears?|cleared|exceeds?|exceeded|reaches?|reached|meets?|met|passes?|passed)\b[^.\n]{0,40}\b(?:hurdle|deflated|threshold)\b|"
    r"(?<!not )\b(?:under|short of)\b[^.\n]{0,30}\b(?:deflated\s+)?(?:z[- ]?)?(?:hurdle|threshold)\b|"
    r"\bfails?\s+(?:the\s+)?(?:deflated\s+)?(?:z[- ]?)?hurdle\b|"
    r"<\s*(?:deflated\s+)?(?:z[-_\s]?(?:hurdle|crit|alpha|req|threshold)|hurdle)\b)",
    re.IGNORECASE,
)
_LT_NUM_RE = re.compile(r"<\s*([+-]?\d+(?:\.\d+)?)\b")
_OVERALL_NULL_DECISION_RE = re.compile(
    r"(?:"
    + _STANDALONE_BASELINE_RETAINED_PAT
    + r"|\b(?:(?<!not a )(?<!no )null (?:result|verdict|finding|outcome|effect)|"
    r"negative (?:result|verdict|finding|outcome)|"
    r"verdict\s*[:=-]\s*(?:no|null|negative|fail|failed|reject|rejected|falsified|inconclusive|not supported)|"
    r"(?<!null )hypothesis (?:was )?(?:rejected|falsified|not supported|refuted)|"
    r"no (?:statistically )?significant (?:improvement|gain|lift|effect|difference|reduction)|"
    r"not statistically significant|"
    r"insufficient evidence to (?:reject the null|claim|adopt|promote)|"
    r"do not (?:adopt|promote|ship|deploy))\b|"
    r"(?:^|\n)[ \t]*(?:no|null|negative)[ \t]*[:,])",
    re.IGNORECASE,
)
_NULL_OR_NEGATIVE_VERDICT_RE = re.compile(
    r"(?:\b(?:(?<!not a )(?<!no )null (?:result|verdict|finding|outcome|effect)|"
    r"negative (?:result|verdict|finding|outcome)|"
    r"verdict\s*[:=-]\s*(?:no|null|negative|fail|failed|reject|rejected|falsified|inconclusive|not supported)|"
    r"(?<!null )hypothesis (?:was )?(?:rejected|falsified|not supported|refuted)|"
    r"(?:did not|does not|do not|failed to|fails to|fail to) (?:clear|exceed|reach|meet|pass|survive)\b|"
    r"neither\b[^.\n]{0,80}\b(?:clears?|cleared|exceeds?|exceeded|reaches?|reached|meets?|met|passes?|passed)\b[^.\n]{0,60}\b(?:hurdle|deflated|threshold)\b|"
    r"(?<!not )below\b[^.\n]{0,40}\bdeflated\s+(?:z[- ]?)?hurdle\b|"
    r"no (?:statistically )?significant (?:improvement|gain|lift|effect|difference|reduction)|"
    r"not statistically significant|"
    r"insufficient evidence to (?:reject the null|claim|adopt|promote)|"
    r"do not (?:adopt|promote|ship|deploy))\b|"
    + _STANDALONE_BASELINE_RETAINED_PAT
    + r"|(?:^|\n)[ \t]*(?:no|null|negative)[ \t]*[:,])",
    re.IGNORECASE,
)
_AFFIRMATIVE_PRIMARY_VERDICT_RE = re.compile(
    r"(?:(?:^|\n)[ \t]*yes[ \t]*[:,]|"
    r"\bverdict\s*[:=-]\s*(?:yes|pass|passed|positive|confirmed|supported|adopt|adopted|promote|promoted|ship|deploy)\b)",
    re.IGNORECASE,
)
_ADOPTION_VERB_RE = re.compile(
    r"\b(?:adopt|adopted|adopts|adopting|promote|promoted|promotes|promoting|"
    r"ship|shipped|ships|shipping|deploy|deployed|deploys|deploying)\b",
    re.IGNORECASE,
)
_PRENOMINAL_BASELINE_ADOPTION_SUFFIX_RE = re.compile(
    r"^\s+(?:baseline|control|reference|legacy|prior|previous|existing|current|"
    r"threshold|hurdle|methodology|protocol)\b",
    re.IGNORECASE,
)
_ADOPTION_NEGATION_PREFIX_RE = re.compile(
    r"(?:\b(?:do\s+not|does\s+not|did\s+not|will\s+not|should\s+not|cannot|can't|"
    r"won't|don't|didn't|doesn't|shouldn't|not|never|no|neither|nor|without|"
    r"reject(?:ed|s|ing)?|decline(?:d|s|ing)?|refuse(?:d|s|ing)?|avoid(?:ed|s|ing)?|"
    r"defer(?:red|s|ring)?|withhold(?:s|ing)?|withheld|block(?:ed|s|ing)?|"
    r"insufficient\s+evidence|fail(?:ed|s)?|unable|whether|before|prior\s+to|"
    r"criteria\s+to|threshold\s+to|required\s+to|hurdle\s+to|gate\s+to)"
    r"\b[^.,;:\n]{0,24})\s*$",
    re.IGNORECASE,
)
_CONTRASTIVE_OVERRIDE_RE = re.compile(
    r"(?:[;,.]\s*|\n\s*|\s+)(?:however|but|yet|nevertheless|nonetheless)\b[,:]?\s*",
    re.IGNORECASE,
)
_SUBORDINATE_CONTRAST_CLAUSE_RE = re.compile(
    r"(?<=[A-Za-z0-9)%\]])(?:\s*[,;]\s*|\s+)(?:whereas|while|whilst)\b[^.;\n]*",
    re.IGNORECASE,
)
_NAMED_ARM_RE = re.compile(
    r"\b(?i:candidate|variant|model|arm|method|treatment|option|config|patch|policy)\s+"
    r"(?:[A-Z](?:\d+)?\b|[vV]?\d+[A-Za-z]?\b)"
)
_PRIMARY_CONCLUSION_HEADING_RE = re.compile(
    r"^\s*(?:(?:final|overall|primary)\s+)?(?:verdict|conclusion|conclusions|decision|"
    r"recommendation|recommendations|outcome|executive\s+summary|tl;?dr)\b",
    re.IGNORECASE,
)
_OPENING_ANSWER_HEADING_RE = re.compile(
    r"\b(?:answer|summary|executive\s+summary|tl;?dr|verdict|conclusion|key\s+finding|result)\b",
    re.IGNORECASE,
)
_LEDGER_METRIC_Z_RE = re.compile(
    r"(?<![A-Za-z0-9_])z(?:[-_]?(?:stat|score))?\s*[:=]\s*([+-]?\d+(?:\.\d+)?)\b",
    re.IGNORECASE,
)
_NEGATIVE_TRIAL_STATUSES: frozenset[str] = frozenset(
    {"discard", "discarded", "fail", "failed", "reject", "rejected", "null"}
)
_RAW_EXTERNAL_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`\)\]]+", re.IGNORECASE)
_DOI_URI_RE = re.compile(r"\bdoi:\s*10\.\d{4,9}/[^\s<>\"'`\)\]]+", re.IGNORECASE)
_ARXIV_URI_RE = re.compile(r"\barxiv:\s*\d{4}\.\d{4,5}(?:v\d+)?\b", re.IGNORECASE)
_MULTI_PART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "me.uk",
        "net.uk",
        "com.au",
        "org.au",
        "edu.au",
        "gov.au",
        "net.au",
        "co.jp",
        "or.jp",
        "ne.jp",
        "ac.jp",
        "go.jp",
        "com.br",
        "org.br",
        "gov.br",
        "com.cn",
        "org.cn",
        "co.nz",
        "co.in",
        "co.za",
        "co.kr",
        "com.sg",
        "com.mx",
        "github.io",
        "gitlab.io",
        "readthedocs.io",
        "pages.dev",
        "netlify.app",
        "vercel.app",
        "blogspot.com",
        "wordpress.com",
        "substack.com",
    }
)
_ISO_DATE_OR_TS_RE = re.compile(
    r"(?<!\d)(\d{4}-\d{2}-\d{2}"
    r"(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?"
    r"(?:\s*(?:Z|[+-]\d{2}:?\d{2}|UTC|GMT|PST|PDT|MST|MDT|CST|CDT|EST|EDT))?)?)(?!\d)"
)
_ISO_DATE_ONLY_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_TEMPORAL_SCAN_EXTENSIONS: frozenset[str] = _TEXT_LOG_EXTENSIONS | frozenset({".md"})


def _extract_disclosed_trial_counts(
    cleaned_report: str,
    tables: tuple[MarkdownTable, ...],
) -> list[int]:
    counts: list[int] = []
    for rx in _TRIAL_DISCLOSURE_RES:
        for match in rx.finditer(cleaned_report):
            try:
                val = int(match.group(1))
            except ValueError:
                continue
            if val > 0:
                counts.append(val)
    for tbl in tables:
        for row in tbl.rows:
            if len(row) < 2:
                continue
            label = row[0].strip(" `*_")
            if _TRIAL_TABLE_LABEL_RE.match(label):
                m_num = re.search(r"\b(\d+)\b", row[1])
                if m_num is not None:
                    val = int(m_num.group(1))
                    if val > 0:
                        counts.append(val)
    return counts


def _context_marks_below_hurdle(
    context_text: str,
    *,
    header_mentions_hurdle: bool = False,
) -> tuple[bool, float | None]:
    """Check whether a prose line or table row explicitly marks its z-statistic below the deflated hurdle."""
    if _BELOW_HURDLE_MARKER_RE.search(context_text) is not None:
        return True, None
    if header_mentions_hurdle or _HURDLE_CONTEXT_RE.search(context_text) is not None:
        m_lt = _LT_NUM_RE.search(context_text)
        if m_lt is not None:
            try:
                return True, float(m_lt.group(1))
            except ValueError:
                pass
    return False, None


def _extract_reported_z_entries(
    cleaned_report: str,
    tables: tuple[MarkdownTable, ...],
) -> list[tuple[float, bool, float | None]]:
    """Extract (z_value, marked_below_hurdle, comparison_bound) entries from prose and tables."""
    entries: list[tuple[float, bool, float | None]] = []
    for line in cleaned_report.splitlines():
        marked_below, cmp_bound = _context_marks_below_hurdle(line)
        for match in _Z_STAT_PROSE_RE.finditer(line):
            start = match.start()
            # Inspect the current clause preceding the match for hurdle/threshold labels.
            clause_start = max(0, start - 48)
            prefix = line[clause_start:start]
            for sep in (";", ",", "(", "|"):
                sep_idx = prefix.rfind(sep)
                if sep_idx != -1:
                    prefix = prefix[sep_idx + 1 :]
            if _HURDLE_CONTEXT_RE.search(prefix) is not None:
                continue
            try:
                entries.append((float(match.group(1)), marked_below, cmp_bound))
            except ValueError:
                continue

    for tbl in tables:
        header_mentions_hurdle = any(_HURDLE_CONTEXT_RE.search(h) is not None for h in tbl.headers)
        z_cols: list[int] = []
        for c_idx, header in enumerate(tbl.headers):
            clean_h = header.strip(" `*_")
            if _HURDLE_CONTEXT_RE.search(clean_h) is not None:
                continue
            if _Z_STAT_HEADER_RE.match(clean_h) is not None:
                z_cols.append(c_idx)
        for row in tbl.rows:
            row_text = " | ".join(row)
            marked_below, cmp_bound = _context_marks_below_hurdle(
                row_text,
                header_mentions_hurdle=header_mentions_hurdle,
            )
            for c_idx in z_cols:
                if c_idx < len(row):
                    m_num = re.search(r"([+-]?\d+(?:\.\d+)?)", row[c_idx])
                    if m_num is not None:
                        try:
                            entries.append((float(m_num.group(1)), marked_below, cmp_bound))
                        except ValueError:
                            continue
            if len(row) >= 2:
                label = row[0].strip(" `*_")
                if (
                    _HURDLE_CONTEXT_RE.search(label) is None
                    and _Z_STAT_HEADER_RE.match(label) is not None
                ):
                    m_num = re.search(r"([+-]?\d+(?:\.\d+)?)", row[1])
                    if m_num is not None:
                        try:
                            entries.append((float(m_num.group(1)), marked_below, cmp_bound))
                        except ValueError:
                            continue
    return entries


def _extract_reported_z_stats(
    cleaned_report: str,
    tables: tuple[MarkdownTable, ...],
) -> list[float]:
    return [val for val, _, _ in _extract_reported_z_entries(cleaned_report, tables)]


def _normalize_verdict_spaces(text: str) -> str:
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in text.splitlines()]
    return "\n".join(ln for ln in lines if ln)


def _has_unnegated_adoption_claim(text: str) -> bool:
    for m in _ADOPTION_VERB_RE.finditer(text):
        if (
            m.group(0).lower() in ("deployed", "shipped", "adopted", "promoted")
            and _PRENOMINAL_BASELINE_ADOPTION_SUFFIX_RE.match(text[m.end() :]) is not None
        ):
            continue
        start = m.start()
        clause_start = max(
            text.rfind(".", 0, start),
            text.rfind(",", 0, start),
            text.rfind(";", 0, start),
            text.rfind(":", 0, start),
            text.rfind("\n", 0, start),
        )
        prefix = text[clause_start + 1 : start]
        if _ADOPTION_NEGATION_PREFIX_RE.search(prefix) is None:
            return True
    return False


def _section_declares_null_verdict(norm_text: str) -> bool | None:
    """Classify a primary verdict section as explicit null/compound-null-z (True), affirmative-only (False), or neutral (None)."""
    if not norm_text:
        return None
    if _has_unnegated_adoption_claim(norm_text):
        return False

    named_arms = {m.group(0).lower() for m in _NAMED_ARM_RE.finditer(norm_text)}
    multi_arm_context = len(named_arms) >= 2

    if _AFFIRMATIVE_PRIMARY_VERDICT_RE.search(norm_text) is not None:
        contrast = _CONTRASTIVE_OVERRIDE_RE.search(norm_text)
        if contrast is None:
            return False
        pre_contrast = norm_text[: contrast.start()]
        post_contrast = norm_text[contrast.end() :]
        post_primary = _SUBORDINATE_CONTRAST_CLAUSE_RE.sub("", post_contrast)
        pre_arms = {m.group(0).lower() for m in _NAMED_ARM_RE.finditer(pre_contrast)}
        post_arms = {m.group(0).lower() for m in _NAMED_ARM_RE.finditer(post_contrast)}
        has_post_overall = _OVERALL_NULL_DECISION_RE.search(post_primary) is not None
        if pre_arms and (pre_arms - post_arms) and not has_post_overall:
            return False
        if _UNIVERSAL_HURDLE_NULL_RE.search(post_primary) is not None:
            return True
        return (
            not multi_arm_context
            and _Z_HURDLE_NULL_VERDICT_RE.search(post_primary) is not None
            and has_post_overall
        )

    primary_text = _SUBORDINATE_CONTRAST_CLAUSE_RE.sub("", norm_text)
    if _UNIVERSAL_HURDLE_NULL_RE.search(primary_text) is not None:
        return True
    if _OVERALL_NULL_DECISION_RE.search(primary_text) is not None:
        return True

    has_hurdle_null = (
        _Z_HURDLE_NULL_VERDICT_RE.search(primary_text) is not None
        or _NULL_OR_NEGATIVE_VERDICT_RE.search(primary_text) is not None
    )
    if has_hurdle_null:
        return not multi_arm_context
    if multi_arm_context and (
        _Z_HURDLE_NULL_VERDICT_RE.search(norm_text) is not None
        or _NULL_OR_NEGATIVE_VERDICT_RE.search(norm_text) is not None
    ):
        return False
    return None


def _has_primary_null_verdict(sections: tuple[MarkdownSection, ...]) -> bool:
    """Scope null-verdict waivers strictly to the primary opening verdict or conclusion section."""
    opening_parts: list[str] = []
    for sec in sections:
        if sec.level <= 1:
            body = strip_fenced_code_blocks(sec.body).strip()
            if body:
                opening_parts.append(body)
        else:
            if not opening_parts and _OPENING_ANSWER_HEADING_RE.search(sec.heading):
                body = strip_fenced_code_blocks(sec.body).strip()
                if body:
                    opening_parts.append(body)
            break

    opening_norm = _normalize_verdict_spaces("\n".join(opening_parts))
    opening_verdict = _section_declares_null_verdict(opening_norm)
    if opening_verdict is not None:
        return opening_verdict

    for sec in sections:
        if sec.heading and _PRIMARY_CONCLUSION_HEADING_RE.search(sec.heading):
            body_norm = _normalize_verdict_spaces(strip_fenced_code_blocks(sec.body))
            sec_verdict = _section_declares_null_verdict(body_norm)
            if sec_verdict is not None:
                return sec_verdict
    return False


def _extract_ledger_z_stats(ledger_rows: tuple[dict[str, Any], ...]) -> list[float]:
    values: list[float] = []
    for row in ledger_rows:
        for key in ("z_stat", "z_score", "z", "observed_z", "test_statistic"):
            raw = row.get(key)
            if isinstance(raw, (int, float)) and not isinstance(raw, bool):
                val = float(raw)
                if math.isfinite(val):
                    values.append(val)
            elif isinstance(raw, str) and raw.strip():
                try:
                    val = float(raw.strip())
                    if math.isfinite(val):
                        values.append(val)
                except ValueError:
                    continue
        metric_val = row.get("metric")
        if isinstance(metric_val, str) and metric_val:
            for m in _LEDGER_METRIC_Z_RE.finditer(metric_val):
                try:
                    val = float(m.group(1))
                    if math.isfinite(val):
                        values.append(val)
                except ValueError:
                    continue
        elif isinstance(metric_val, dict):
            for key in ("z_stat", "z_score", "z", "observed_z", "test_statistic"):
                raw = metric_val.get(key)
                if isinstance(raw, (int, float)) and not isinstance(raw, bool) and math.isfinite(float(raw)):
                    values.append(float(raw))
    return values


def _check_deflated_trial_hurdle(
    report_text: str,
    sections: tuple[MarkdownSection, ...],
    tables: tuple[MarkdownTable, ...],
    cr_cfg: ReportConfig,
    ledger_trial_count: int,
    ledger_rows: tuple[dict[str, Any], ...] = (),
) -> CheckResult:
    cleaned_report = strip_fenced_code_blocks(report_text)
    disclosed_counts = _extract_disclosed_trial_counts(cleaned_report, tables)
    resolved_k = max(cr_cfg.trial_count, ledger_trial_count)
    if resolved_k <= 0:
        if disclosed_counts:
            resolved_k = max(disclosed_counts)
        else:
            return CheckResult(
                name="deflated_trial_hurdle",
                status="fail",
                summary="Deflated trial hurdle required, but no cumulative trial count K was recorded or disclosed.",
                evidence=(
                    f"config_trial_count={cr_cfg.trial_count}",
                    f"ledger_trial_count={ledger_trial_count}",
                ),
            )

    hurdle = compute_deflated_z_hurdle(resolved_k, cr_cfg.hurdle_alpha)
    max_disclosed = max(disclosed_counts) if disclosed_counts else 0
    k_disclosed_ok = max_disclosed >= resolved_k
    z_entries = _extract_reported_z_entries(cleaned_report, tables)
    z_values = [val for val, _, _ in z_entries]
    best_z = max(z_values) if z_values else None
    has_null_verdict = _has_primary_null_verdict(sections)
    clears_hurdle = best_z is not None and best_z + 1e-9 >= hurdle

    ledger_z_values = _extract_ledger_z_stats(ledger_rows)
    ledger_max_z = max(ledger_z_values) if ledger_z_values else None
    all_ledger_discarded = bool(ledger_rows) and all(
        isinstance(r.get("status"), str) and r["status"].strip().lower() in _NEGATIVE_TRIAL_STATUSES
        for r in ledger_rows
    )

    failures: list[str] = []
    if not disclosed_counts:
        failures.append(f"Report does not disclose cumulative trial count K={resolved_k}.")
    elif not k_disclosed_ok:
        failures.append(
            f"Report discloses K={max_disclosed}, below cumulative recorded K={resolved_k} "
            f"(config={cr_cfg.trial_count}, ledger={ledger_trial_count})."
        )

    if ledger_max_z is not None and z_entries:
        unsupported_z: list[float] = []
        for z_val, marked_below, cmp_bound in z_entries:
            if z_val <= ledger_max_z + 1e-6:
                continue
            if (
                has_null_verdict
                and z_val + 1e-9 < hurdle
                and marked_below
                and (cmp_bound is None or cmp_bound + 1e-2 >= hurdle)
            ):
                continue
            unsupported_z.append(z_val)
        if unsupported_z:
            max_unsupported = max(unsupported_z)
            failures.append(
                f"Reported test statistic z={max_unsupported:.4f} exceeds maximum trial-ledger recorded "
                f"z={ledger_max_z:.4f} (unsupported by ledger outcomes)."
            )

    if not has_null_verdict:
        if all_ledger_discarded:
            failures.append(
                f"All {len(ledger_rows)} recorded trial ledger outcome(s) have discarded/failed "
                "status; report cannot claim a positive verdict unsupported by ledger outcomes."
            )
        if not clears_hurdle:
            if best_z is None:
                failures.append(
                    f"No reported test statistic z found to compare against deflated hurdle "
                    f"{hurdle:.4f} (K={resolved_k}, alpha={cr_cfg.hurdle_alpha}), and no explicit "
                    "primary null/negative verdict declared."
                )
            else:
                failures.append(
                    f"Reported test statistic z={best_z:.4f} < deflated hurdle {hurdle:.4f} "
                    f"(K={resolved_k}, alpha={cr_cfg.hurdle_alpha}) without explicit primary null/negative verdict."
                )

    meta_ev = (
        f"K={resolved_k} (config={cr_cfg.trial_count}, ledger={ledger_trial_count}, disclosed_max={max_disclosed})",
        f"deflated_z_hurdle={hurdle:.4f} (alpha={cr_cfg.hurdle_alpha})",
        f"reported_z={best_z:.4f}" if best_z is not None else "reported_z=(none)",
        f"ledger_max_z={ledger_max_z:.4f}" if ledger_max_z is not None else "ledger_max_z=(unrecorded)",
        f"explicit_null_verdict={has_null_verdict}",
    )

    if failures:
        return CheckResult(
            name="deflated_trial_hurdle",
            status="fail",
            summary=failures[0],
            evidence=tuple(failures + list(meta_ev)),
        )

    if clears_hurdle and best_z is not None:
        summary = (
            f"Reported z={best_z:.4f} clears deflated hurdle {hurdle:.4f} "
            f"with cumulative K={resolved_k} disclosed."
        )
    else:
        summary = (
            f"Explicit primary null/negative verdict recorded with cumulative K={resolved_k} disclosed "
            f"(deflated hurdle={hurdle:.4f})."
        )
    return CheckResult(
        name="deflated_trial_hurdle",
        status="pass",
        summary=summary,
        evidence=meta_ev,
    )


def _canonical_source_origin(raw_uri: str) -> str:
    cleaned = raw_uri.strip().strip("<>\"'`").rstrip(".,;:!?)]}'\"")
    if not cleaned:
        return ""
    low = cleaned.lower()
    if low.startswith("doi:"):
        return "doi.org"
    if low.startswith("arxiv:"):
        return "arxiv.org"
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in ("http", "https", "ftp"):
        return ""
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or host in ("localhost", "127.0.0.1", "0.0.0.0", "::1"):
        return ""
    if ":" in host or all(ch.isdigit() or ch == "." for ch in host):
        return host
    for prefix in ("www.", "m.", "mobile.", "amp."):
        while host.startswith(prefix):
            host = host[len(prefix) :]
    labels = [part for part in host.split(".") if part]
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in _MULTI_PART_PUBLIC_SUFFIXES:
        return ".".join(labels[-3:])
    return last_two


def _check_source_independence(
    report_text: str,
    cr_cfg: ReportConfig,
) -> CheckResult:
    cleaned_report = strip_fenced_code_blocks(report_text)
    raw_uris: list[str] = []
    for m_link in _MD_LINK_RE.finditer(cleaned_report):
        raw_uris.append(m_link.group(1))
    for m_url in _RAW_EXTERNAL_URL_RE.finditer(cleaned_report):
        raw_uris.append(m_url.group(0))
    for m_doi in _DOI_URI_RE.finditer(cleaned_report):
        raw_uris.append(m_doi.group(0))
    for m_arx in _ARXIV_URI_RE.finditer(cleaned_report):
        raw_uris.append(m_arx.group(0))

    origins = sorted({orig for uri in raw_uris if (orig := _canonical_source_origin(uri))})
    ev = (
        f"Distinct origins ({len(origins)}): {', '.join(origins[:15]) or '(none)'}",
        f"Required min_distinct_sources={cr_cfg.min_distinct_sources}",
    )
    if len(origins) < cr_cfg.min_distinct_sources:
        return CheckResult(
            name="source_independence",
            status="fail",
            summary=(
                f"External citations span {len(origins)} distinct canonical origin(s); "
                f"required >= {cr_cfg.min_distinct_sources}."
            ),
            evidence=ev,
        )
    return CheckResult(
        name="source_independence",
        status="pass",
        summary=(
            f"External citations span {len(origins)} distinct canonical origin(s) "
            f"(>= {cr_cfg.min_distinct_sources})."
        ),
        evidence=ev,
    )


def _parse_cutoff_utc(raw_cutoff: str) -> dt.datetime | None:
    cleaned = raw_cutoff.strip()
    if not cleaned:
        return None
    m_date = _ISO_DATE_ONLY_RE.match(cleaned)
    if m_date is not None:
        try:
            return dt.datetime(
                int(m_date.group(1)),
                int(m_date.group(2)),
                int(m_date.group(3)),
                23,
                59,
                59,
                999999,
                tzinfo=dt.timezone.utc,
            )
        except ValueError:
            return None
    parsed = parse_iso_timestamp(cleaned, default_tz=dt.timezone.utc)
    if parsed is None:
        return None
    return parsed.astimezone(dt.timezone.utc)


def _scan_text_against_cutoff(
    text: str,
    label: str,
    cutoff_utc: dt.datetime,
    cutoff_raw: str,
) -> tuple[int, list[str]]:
    checked = 0
    violations: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for match in _ISO_DATE_OR_TS_RE.finditer(line):
            token = match.group(1).strip()
            m_date = _ISO_DATE_ONLY_RE.match(token)
            if m_date is not None:
                try:
                    ts_utc = dt.datetime(
                        int(m_date.group(1)),
                        int(m_date.group(2)),
                        int(m_date.group(3)),
                        0,
                        0,
                        0,
                        tzinfo=dt.timezone.utc,
                    )
                except ValueError:
                    continue
            else:
                parsed = parse_iso_timestamp(token, default_tz=dt.timezone.utc)
                if parsed is None:
                    continue
                ts_utc = parsed.astimezone(dt.timezone.utc)
            checked += 1
            if ts_utc > cutoff_utc:
                violations.append(f"{label}:L{lineno}: {token} exceeds temporal_cutoff_utc ({cutoff_raw})")
    return checked, violations


def _check_temporal_cutoff(
    report_text: str,
    logs_dir: Path,
    brief_path: Path,
    report_path: Path,
    manifest_path: Path | None,
    cr_cfg: ReportConfig,
) -> CheckResult:
    cutoff_raw = cr_cfg.temporal_cutoff_utc.strip()
    cutoff_utc = _parse_cutoff_utc(cutoff_raw)
    if cutoff_utc is None:
        return CheckResult(
            name="temporal_cutoff",
            status="fail",
            summary=f"Invalid temporal_cutoff_utc value: {cutoff_raw!r}.",
            evidence=(f"Unparseable ISO-8601 temporal cutoff: {cutoff_raw}",),
        )

    total_checked = 0
    violations: list[str] = []

    rep_checked, rep_vios = _scan_text_against_cutoff(
        strip_fenced_code_blocks(report_text),
        report_path.name,
        cutoff_utc,
        cutoff_raw,
    )
    total_checked += rep_checked
    violations.extend(rep_vios)

    excluded_exact: set[Path] = {brief_path.resolve(), report_path.resolve()}
    if manifest_path is not None and manifest_path.is_file():
        excluded_exact.add(manifest_path.resolve())

    if logs_dir.is_dir():
        logs_res = logs_dir.resolve()
        for item in sorted(logs_res.rglob("*")):
            if not item.is_file():
                continue
            item_res = item.resolve()
            if item_res in excluded_exact:
                continue
            if item.suffix.lower() not in _TEMPORAL_SCAN_EXTENSIONS:
                continue
            try:
                if item_res.stat().st_size > _MAX_EVIDENCE_SCAN_BYTES:
                    continue
                text = item_res.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel_label = item.relative_to(logs_res).as_posix()
            ev_checked, ev_vios = _scan_text_against_cutoff(
                text,
                f"logs/{rel_label}",
                cutoff_utc,
                cutoff_raw,
            )
            total_checked += ev_checked
            violations.extend(ev_vios)

    if violations:
        return CheckResult(
            name="temporal_cutoff",
            status="fail",
            summary=f"{len(violations)} ISO-8601 timestamp(s) exceed temporal_cutoff_utc ({cutoff_raw}).",
            evidence=tuple(violations[:12]),
        )
    return CheckResult(
        name="temporal_cutoff",
        status="pass",
        summary=f"All {total_checked} ISO-8601 timestamp(s) are at or before temporal_cutoff_utc ({cutoff_raw}).",
        evidence=(f"temporal_cutoff_utc={cutoff_raw}",),
    )


def _normalize_manifest_suffixes(raw: Any, fallback: tuple[str, ...]) -> tuple[str, ...]:
    if not isinstance(raw, list):
        return fallback
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            continue
        norm = item.strip().lower()
        if not norm.startswith("."):
            norm = "." + norm
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return tuple(out)


def _resolve_check_report_settings(
    base: ReportConfig,
    top_strict_reader: bool,
    manifest: dict[str, Any],
    strict_reader_override: bool | None,
) -> ReportConfig:
    strict_reader = base.strict_reader or top_strict_reader
    require_provenance_sources = base.require_provenance_sources
    clock_skew_tolerance_seconds = base.clock_skew_tolerance_seconds
    forbidden_log_suffixes = base.forbidden_log_suffixes
    allowed_log_suffixes = base.allowed_log_suffixes
    forbid_json_log_dumps = base.forbid_json_log_dumps
    min_budget_hours = base.min_budget_hours
    min_iterations = base.min_iterations
    mixed_research_mode = base.mixed_research_mode
    min_external_share = base.min_external_share
    min_internal_share = base.min_internal_share
    min_external_sources = base.min_external_sources
    min_internal_sources = base.min_internal_sources
    min_measured_grade_share = base.min_measured_grade_share
    allow_unpaired_deltas = base.allow_unpaired_deltas
    trial_count = base.trial_count
    require_deflated_hurdle = base.require_deflated_hurdle
    hurdle_alpha = base.hurdle_alpha
    min_distinct_sources = base.min_distinct_sources
    temporal_cutoff_utc = base.temporal_cutoff_utc

    for key in ("report", "check_report", "experiment"):
        sec = manifest.get(key)
        if isinstance(sec, dict):
            if isinstance(sec.get("strict_reader"), bool):
                strict_reader = sec["strict_reader"]
            if isinstance(sec.get("allow_unpaired_deltas"), bool):
                allow_unpaired_deltas = sec["allow_unpaired_deltas"]
            raw_tc = sec.get("trial_count")
            if isinstance(raw_tc, int) and not isinstance(raw_tc, bool) and raw_tc >= 0:
                trial_count = raw_tc
            if isinstance(sec.get("require_deflated_hurdle"), bool):
                require_deflated_hurdle = sec["require_deflated_hurdle"]
            raw_alpha = sec.get("hurdle_alpha")
            if isinstance(raw_alpha, (int, float)) and not isinstance(raw_alpha, bool) and 0.0 < float(raw_alpha) < 1.0:
                hurdle_alpha = float(raw_alpha)
            raw_mds = sec.get("min_distinct_sources")
            if isinstance(raw_mds, int) and not isinstance(raw_mds, bool) and raw_mds >= 0:
                min_distinct_sources = raw_mds
            raw_cut = sec.get("temporal_cutoff_utc")
            if isinstance(raw_cut, str) and raw_cut.strip():
                temporal_cutoff_utc = raw_cut.strip()

    prov_cfg = manifest.get("provenance")
    if isinstance(prov_cfg, dict):
        if isinstance(prov_cfg.get("required"), bool):
            require_provenance_sources = prov_cfg["required"]
        elif isinstance(prov_cfg.get("require_provenance_sources"), bool):
            require_provenance_sources = prov_cfg["require_provenance_sources"]
        raw_skew = prov_cfg.get("clock_skew_tolerance_seconds")
        if isinstance(raw_skew, int) and not isinstance(raw_skew, bool) and raw_skew >= 0:
            clock_skew_tolerance_seconds = raw_skew
        raw_cut = prov_cfg.get("temporal_cutoff_utc")
        if isinstance(raw_cut, str) and raw_cut.strip():
            temporal_cutoff_utc = raw_cut.strip()

    logs_cfg = manifest.get("logs")
    if isinstance(logs_cfg, dict):
        if "forbidden_suffixes" in logs_cfg:
            forbidden_log_suffixes = _normalize_manifest_suffixes(
                logs_cfg["forbidden_suffixes"], forbidden_log_suffixes
            )
        elif "forbidden_log_suffixes" in logs_cfg:
            forbidden_log_suffixes = _normalize_manifest_suffixes(
                logs_cfg["forbidden_log_suffixes"], forbidden_log_suffixes
            )
        if isinstance(logs_cfg.get("forbid_json_log_dumps"), bool):
            forbid_json_log_dumps = logs_cfg["forbid_json_log_dumps"]
        elif isinstance(logs_cfg.get("forbid_json_dumps"), bool):
            forbid_json_log_dumps = logs_cfg["forbid_json_dumps"]
        elif isinstance(logs_cfg.get("forbid_json_logs"), bool):
            forbid_json_log_dumps = logs_cfg["forbid_json_logs"]
        if "allowed_suffixes" in logs_cfg:
            allowed_log_suffixes = _normalize_manifest_suffixes(
                logs_cfg["allowed_suffixes"], allowed_log_suffixes
            )
        elif "allowed_log_suffixes" in logs_cfg:
            allowed_log_suffixes = _normalize_manifest_suffixes(
                logs_cfg["allowed_log_suffixes"], allowed_log_suffixes
            )

    for key in ("experiment", "budget"):
        sec = manifest.get(key)
        if isinstance(sec, dict):
            raw_h = sec.get("min_budget_hours", sec.get("min_hours"))
            if isinstance(raw_h, (int, float)) and not isinstance(raw_h, bool) and float(raw_h) >= 0.0:
                min_budget_hours = float(raw_h)
            raw_i = sec.get("min_iterations", sec.get("min_steps"))
            if isinstance(raw_i, int) and not isinstance(raw_i, bool) and raw_i >= 0:
                min_iterations = raw_i

    for key in ("experiment", "research", "evidence"):
        sec = manifest.get(key)
        if isinstance(sec, dict):
            if isinstance(sec.get("mixed_research_mode"), bool):
                mixed_research_mode = sec["mixed_research_mode"]
            raw_ext = sec.get("min_external_sources")
            if isinstance(raw_ext, int) and not isinstance(raw_ext, bool) and raw_ext >= 0:
                min_external_sources = raw_ext
            raw_int = sec.get("min_internal_sources")
            if isinstance(raw_int, int) and not isinstance(raw_int, bool) and raw_int >= 0:
                min_internal_sources = raw_int
            raw_esh = sec.get("min_external_share")
            if isinstance(raw_esh, (int, float)) and not isinstance(raw_esh, bool) and 0.0 <= float(raw_esh) <= 1.0:
                min_external_share = float(raw_esh)
            raw_ish = sec.get("min_internal_share")
            if isinstance(raw_ish, (int, float)) and not isinstance(raw_ish, bool) and 0.0 <= float(raw_ish) <= 1.0:
                min_internal_share = float(raw_ish)
            raw_msh = sec.get("min_measured_grade_share")
            if isinstance(raw_msh, (int, float)) and not isinstance(raw_msh, bool) and 0.0 <= float(raw_msh) <= 1.0:
                min_measured_grade_share = float(raw_msh)
            raw_mds = sec.get("min_distinct_sources")
            if isinstance(raw_mds, int) and not isinstance(raw_mds, bool) and raw_mds >= 0:
                min_distinct_sources = raw_mds

    for key in ("trials", "hurdle"):
        sec = manifest.get(key)
        if isinstance(sec, dict):
            raw_tc = sec.get("trial_count")
            if isinstance(raw_tc, int) and not isinstance(raw_tc, bool) and raw_tc >= 0:
                trial_count = raw_tc
            if isinstance(sec.get("require_deflated_hurdle"), bool):
                require_deflated_hurdle = sec["require_deflated_hurdle"]
            raw_alpha = sec.get("hurdle_alpha")
            if isinstance(raw_alpha, (int, float)) and not isinstance(raw_alpha, bool) and 0.0 < float(raw_alpha) < 1.0:
                hurdle_alpha = float(raw_alpha)

    temp_cfg = manifest.get("temporal")
    if isinstance(temp_cfg, dict):
        raw_cut = temp_cfg.get("temporal_cutoff_utc", temp_cfg.get("cutoff_utc"))
        if isinstance(raw_cut, str) and raw_cut.strip():
            temporal_cutoff_utc = raw_cut.strip()

    deltas_cfg = manifest.get("deltas")
    if isinstance(deltas_cfg, dict) and isinstance(deltas_cfg.get("allow_unpaired_deltas"), bool):
        allow_unpaired_deltas = deltas_cfg["allow_unpaired_deltas"]

    if strict_reader_override is not None:
        strict_reader = strict_reader_override

    return ReportConfig(
        strict_reader=strict_reader,
        require_provenance_sources=require_provenance_sources,
        clock_skew_tolerance_seconds=clock_skew_tolerance_seconds,
        forbidden_log_suffixes=forbidden_log_suffixes,
        allowed_log_suffixes=allowed_log_suffixes,
        forbid_json_log_dumps=forbid_json_log_dumps,
        min_budget_hours=min_budget_hours,
        min_iterations=min_iterations,
        mixed_research_mode=mixed_research_mode,
        min_external_share=min_external_share,
        min_internal_share=min_internal_share,
        min_external_sources=min_external_sources,
        min_internal_sources=min_internal_sources,
        min_measured_grade_share=min_measured_grade_share,
        allow_unpaired_deltas=allow_unpaired_deltas,
        trial_count=trial_count,
        require_deflated_hurdle=require_deflated_hurdle,
        hurdle_alpha=hurdle_alpha,
        min_distinct_sources=min_distinct_sources,
        temporal_cutoff_utc=temporal_cutoff_utc,
    )


def audit_report(
    *,
    brief_path: Path,
    report_path: Path,
    logs_dir: Path,
    repo_root: Path | None = None,
    manifest_path: Path | None = None,
    config: EpistemicConfig | None = None,
    strict_reader: bool | None = None,
    pre_commit: bool = False,
) -> ReportAudit:
    """Run all 12 triaged preregistered experiment & report integrity checks."""
    resolved_brief = brief_path.resolve()
    resolved_report = report_path.resolve()
    resolved_logs = logs_dir.resolve()
    resolved_root = repo_root.resolve() if repo_root is not None else _infer_repo_root(resolved_report)

    manifest: dict[str, Any] = {}
    if manifest_path is not None and manifest_path.is_file():
        manifest = load_toml_text(manifest_path.read_text(encoding="utf-8"))

    effective_config = config if config is not None else load_config(cwd=str(resolved_root))
    cr_cfg = _resolve_check_report_settings(
        effective_config.check_report,
        effective_config.strict_reader,
        manifest,
        strict_reader,
    )

    brief_text = resolved_brief.read_text(encoding="utf-8", errors="replace")
    report_text = resolved_report.read_text(encoding="utf-8", errors="replace")
    sections = parse_markdown_sections(report_text)
    tables = parse_markdown_tables(report_text)

    prov_check, start_ts, end_ts = _check_provenance_sources(
        brief_text,
        report_text,
        sections,
        tables,
        resolved_root,
        resolved_report,
        manifest,
        cr_cfg,
    )

    ledger_cfg_path = Path(effective_config.trial_ledger_path)
    ledger_path = (
        ledger_cfg_path
        if ledger_cfg_path.is_absolute()
        else (resolved_root / ledger_cfg_path)
    )
    ledger_rows = read_trial_records(ledger_path)
    ledger_trial_count = _count_trials_from_rows(ledger_rows)

    git_prereg_check = _check_git_preregistration_order(
        resolved_root,
        resolved_brief,
        resolved_report,
        resolved_logs,
        manifest,
        manifest_path=manifest_path,
        ledger_rows=ledger_rows,
        pre_commit=pre_commit,
    )
    allow_untracked_citations = pre_commit and git_prereg_check.status == "pass"

    checks_list: list[CheckResult] = [
        _check_answer_first(brief_text, report_text, sections, manifest),
        _check_evidence_grades(report_text, tables, manifest),
        _check_baseline_reproduced(brief_text, report_text, manifest),
        git_prereg_check,
        _check_paired_deltas_and_intervals(
            tables,
            sections,
            allow_unpaired_deltas=cr_cfg.allow_unpaired_deltas,
        ),
        _check_cited_artifacts_exist(
            report_text,
            resolved_root,
            resolved_report,
            resolved_logs,
            pre_commit=allow_untracked_citations,
        ),
        _check_path_containment(
            resolved_root,
            resolved_brief,
            resolved_report,
            resolved_logs,
            manifest_path,
            manifest,
        ),
        prov_check,
        _check_log_storage_hygiene(
            resolved_logs,
            resolved_brief,
            resolved_report,
            manifest_path,
            cr_cfg,
        ),
        _check_early_stop_justification(
            brief_text,
            report_text,
            sections,
            manifest,
            cr_cfg,
            start_ts,
            end_ts,
        ),
        _check_evidence_mix_balance(report_text, tables, cr_cfg, repo_root=resolved_root),
        _check_paired_quantities_in_deltas(
            tables,
            sections,
            allow_unpaired_deltas=cr_cfg.allow_unpaired_deltas,
        ),
    ]

    if cr_cfg.require_deflated_hurdle or cr_cfg.trial_count > 0 or ledger_trial_count > 0:
        checks_list.append(
            _check_deflated_trial_hurdle(
                report_text,
                sections,
                tables,
                cr_cfg,
                ledger_trial_count,
                ledger_rows=ledger_rows,
            )
        )

    if cr_cfg.min_distinct_sources > 0:
        checks_list.append(_check_source_independence(report_text, cr_cfg))

    if cr_cfg.temporal_cutoff_utc.strip():
        checks_list.append(
            _check_temporal_cutoff(
                report_text,
                resolved_logs,
                resolved_brief,
                resolved_report,
                manifest_path,
                cr_cfg,
            )
        )

    return ReportAudit(
        brief_path=str(resolved_brief),
        report_path=str(resolved_report),
        logs_dir=str(resolved_logs),
        repo_root=str(resolved_root),
        checks=tuple(checks_list),
        strict_reader=cr_cfg.strict_reader,
    )


def _infer_repo_root(start: Path) -> Path:
    cur = start.parent if start.is_file() else start
    for cand in (cur, *cur.parents):
        if (cand / ".git").exists():
            return cand
    return cur


def format_report_audit(audit: ReportAudit) -> str:
    """Render a human-readable multi-line check-report summary."""
    counts = audit.to_dict()["counts"]
    lines = [
        "Epistemic Hooks - Preregistered Report Audit",
        "--------------------------------------------",
        f"Brief        : {audit.brief_path}",
        f"Report       : {audit.report_path}",
        f"Logs         : {audit.logs_dir}",
        f"Root         : {audit.repo_root}",
        f"Strict reader: {audit.strict_reader}",
        "",
    ]
    for chk in audit.checks:
        lines.append(f"[{chk.status:12s}] {chk.name}: {chk.summary}")
        for ev in chk.evidence:
            lines.append(f"               - {ev}")
    verdict = "pass" if audit.passed else "fail"
    lines.append("")
    lines.append(
        f"Counts : pass={counts['pass']} fail={counts['fail']} needs_reader={counts['needs_reader']}"
    )
    lines.append(f"Overall: {verdict} (strict_reader={audit.strict_reader}, exit_code={audit.exit_code})")
    return "\n".join(lines)
