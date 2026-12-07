"""Layered configuration loading, validation, and Python 3.9-safe glob matching."""
from __future__ import annotations

import functools
import json
import os
import posixpath
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

VALID_PROVENANCE_MODES: frozenset[str] = frozenset({"advisory", "strict", "off"})

VALID_STOP_SCAN_MODES: frozenset[str] = frozenset({"touched_only", "all_governed"})

DEFAULT_FORBIDDEN_LOG_SUFFIXES: tuple[str, ...] = (".pkl", ".pickle", ".joblib", ".dill")

DEFAULT_IGNORED_URI_SCHEMES: tuple[str, ...] = (
    "http://",
    "https://",
    "mailto:",
    "tel:",
    "data:",
    "javascript:",
    "conversation://",
    "sidecar://",
    "customization://",
    "command:",
    "vscode:",
    "vscode-insiders:",
    "cursor:",
    "antigravity:",
    "jetbrains:",
)

DEFAULT_GOVERNED_DOC_GLOBS: tuple[str, ...] = (
    "docs/**/*.md",
    "STATUS.md",
    "DECISIONS.md",
    "CHANGELOG.md",
    "REPORT.md",
)

DEFAULT_QUERY_COMMAND_PATTERNS: tuple[str, ...] = (
    r"\.parquet\b",
    r"\.duckdb\b",
    r"\.sqlite\b",
    r"\.csv\b",
    r"read_parquet",
    r"scan_parquet",
    r"duckdb",
    r"psql\b",
    r"sqlite3\b",
    r"jq\b",
    r"grep\b",
    r"rg\b",
    r"pytest\b",
    r"unittest\b",
)

DEFAULT_QUERY_TOOL_NAMES: tuple[str, ...] = (
    "grep_search",
    "find_by_name",
    "read_file",
    "Grep",
    "Glob",
    "Read",
)

DEFAULT_ABSENCE_CLAIM_PATTERNS: tuple[str, ...] = (
    r"\b(?:unobservable|not observable|cannot be (?:observed|measured)|"
    r"not in the (?:data|logs|table|schema)|"
    r"no (?:data|records|signal|evidence|rows|metrics) (?:for|in|on|at))\b",
)

DEFAULT_SOURCE_CITATION_PATTERNS: tuple[str, ...] = (
    r"\.(?:parquet|csv|tsv|log|json|toml|yaml|yml|sql|py|md)\b",
)

_KNOWN_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "provenance_mode",
        "governed_doc_globs",
        "exclude_doc_globs",
        "check_doc_citations",
        "citation_sentinel",
        "ignored_uri_schemes",
        "allow_external_existing_file_uris",
        "stop_scan_mode",
        "forbid_placeholder_times",
        "max_clock_skew_seconds",
        "transcript_scan_bytes",
        "transcript_max_rows",
        "strict_transcript",
        "strict_reader",
        "query_command_patterns",
        "query_tool_names",
        "absence_claim_patterns",
        "empirical_recall_patterns",
        "source_citation_patterns",
        "require_owner_quotes_on_attribution",
        "routes_ledger_heading",
        "vault_globs",
        "vault_unlock_receipt",
        "eval_command_patterns",
        "trial_ledger_path",
        "enabled_guards",
        "guards",
        "check_report",
    }
)

_KNOWN_GUARD_KEYS: frozenset[str] = frozenset(
    {
        "numeric_provenance",
        "clock_sanity",
        "doc_citations",
        "absence_claims",
        "empirical_recall",
        "attribution_quotes",
        "unreachable_routes",
        "holdout_vault",
    }
)

_KNOWN_CHECK_REPORT_KEYS: frozenset[str] = frozenset(
    {
        "strict_reader",
        "require_provenance_sources",
        "clock_skew_tolerance_seconds",
        "forbidden_log_suffixes",
        "allowed_log_suffixes",
        "forbid_json_log_dumps",
        "forbid_json_logs",
        "min_budget_hours",
        "min_iterations",
        "mixed_research_mode",
        "min_external_share",
        "min_internal_share",
        "min_external_sources",
        "min_internal_sources",
        "min_measured_grade_share",
        "allow_unpaired_deltas",
        "trial_count",
        "require_deflated_hurdle",
        "hurdle_alpha",
        "min_distinct_sources",
        "temporal_cutoff_utc",
    }
)

_ISO_CUTOFF_HINT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?"
    r"(?:\s*(?:Z|[+-]\d{2}:?\d{2}|UTC|GMT))?)?$"
)


@dataclass(frozen=True)
class EnabledGuards:
    """Boolean switches for each deterministic epistemic guard."""

    numeric_provenance: bool = True
    clock_sanity: bool = True
    doc_citations: bool = True
    absence_claims: bool = True
    empirical_recall: bool = True
    attribution_quotes: bool = True
    unreachable_routes: bool = True
    holdout_vault: bool = True

    def to_dict(self) -> dict[str, bool]:
        return {
            "numeric_provenance": self.numeric_provenance,
            "clock_sanity": self.clock_sanity,
            "doc_citations": self.doc_citations,
            "absence_claims": self.absence_claims,
            "empirical_recall": self.empirical_recall,
            "attribution_quotes": self.attribution_quotes,
            "unreachable_routes": self.unreachable_routes,
            "holdout_vault": self.holdout_vault,
        }


@dataclass(frozen=True)
class ReportConfig:
    """Configuration knobs for standalone check-report validation."""

    strict_reader: bool = False
    require_provenance_sources: bool = False
    clock_skew_tolerance_seconds: int = 0
    forbidden_log_suffixes: tuple[str, ...] = DEFAULT_FORBIDDEN_LOG_SUFFIXES
    allowed_log_suffixes: tuple[str, ...] = ()
    forbid_json_log_dumps: bool = False
    min_budget_hours: float = 0.0
    min_iterations: int = 0
    mixed_research_mode: bool = False
    min_external_share: float = 0.0
    min_internal_share: float = 0.0
    min_external_sources: int = 0
    min_internal_sources: int = 0
    min_measured_grade_share: float = 0.0
    allow_unpaired_deltas: bool = False
    trial_count: int = 0
    require_deflated_hurdle: bool = False
    hurdle_alpha: float = 0.05
    min_distinct_sources: int = 0
    temporal_cutoff_utc: str = ""

    @property
    def forbid_json_logs(self) -> bool:
        return self.forbid_json_log_dumps

    def to_dict(self) -> dict[str, Any]:
        return {
            "strict_reader": self.strict_reader,
            "require_provenance_sources": self.require_provenance_sources,
            "clock_skew_tolerance_seconds": self.clock_skew_tolerance_seconds,
            "forbidden_log_suffixes": list(self.forbidden_log_suffixes),
            "allowed_log_suffixes": list(self.allowed_log_suffixes),
            "forbid_json_log_dumps": self.forbid_json_log_dumps,
            "min_budget_hours": self.min_budget_hours,
            "min_iterations": self.min_iterations,
            "mixed_research_mode": self.mixed_research_mode,
            "min_external_share": self.min_external_share,
            "min_internal_share": self.min_internal_share,
            "min_external_sources": self.min_external_sources,
            "min_internal_sources": self.min_internal_sources,
            "min_measured_grade_share": self.min_measured_grade_share,
            "allow_unpaired_deltas": self.allow_unpaired_deltas,
            "trial_count": self.trial_count,
            "require_deflated_hurdle": self.require_deflated_hurdle,
            "hurdle_alpha": self.hurdle_alpha,
            "min_distinct_sources": self.min_distinct_sources,
            "temporal_cutoff_utc": self.temporal_cutoff_utc,
        }


CheckReportConfig = ReportConfig


@dataclass(frozen=True)
class EpistemicConfig:
    """Immutable merged configuration for epistemic-hooks."""

    provenance_mode: str = "advisory"
    governed_doc_globs: tuple[str, ...] = DEFAULT_GOVERNED_DOC_GLOBS
    exclude_doc_globs: tuple[str, ...] = ()
    check_doc_citations: bool = True
    citation_sentinel: str = "<!-- epistemic_citations -->"
    ignored_uri_schemes: tuple[str, ...] = DEFAULT_IGNORED_URI_SCHEMES
    allow_external_existing_file_uris: bool = True
    stop_scan_mode: str = "touched_only"
    forbid_placeholder_times: bool = True
    max_clock_skew_seconds: int = 300
    transcript_scan_bytes: int = 524288
    transcript_max_rows: int = 4000
    strict_transcript: bool = False
    strict_reader: bool = False
    query_command_patterns: tuple[str, ...] = DEFAULT_QUERY_COMMAND_PATTERNS
    query_tool_names: tuple[str, ...] = DEFAULT_QUERY_TOOL_NAMES
    absence_claim_patterns: tuple[str, ...] = DEFAULT_ABSENCE_CLAIM_PATTERNS
    empirical_recall_patterns: tuple[str, ...] = ()
    source_citation_patterns: tuple[str, ...] = DEFAULT_SOURCE_CITATION_PATTERNS
    require_owner_quotes_on_attribution: bool = True
    routes_ledger_heading: str = ""
    vault_globs: tuple[str, ...] = ()
    vault_unlock_receipt: str = ".agents/state/vault_unlock.json"
    eval_command_patterns: tuple[re.Pattern[str], ...] = ()
    trial_ledger_path: str = ".agents/state/epistemic_trials.jsonl"
    enabled_guards: EnabledGuards = EnabledGuards()
    check_report: ReportConfig = ReportConfig()
    source: str = "defaults"
    sources: tuple[str, ...] = ("defaults",)
    config_warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        raw_patterns: Sequence[Any] = self.eval_command_patterns
        if any(isinstance(item, str) for item in raw_patterns):
            compiled: list[re.Pattern[str]] = []
            for item in raw_patterns:
                if isinstance(item, re.Pattern):
                    compiled.append(item)
                elif isinstance(item, str):
                    try:
                        compiled.append(re.compile(item, re.IGNORECASE))
                    except re.error:
                        continue
            object.__setattr__(self, "eval_command_patterns", tuple(compiled))

    @property
    def guards(self) -> EnabledGuards:
        """Alias for enabled_guards."""
        return self.enabled_guards

    @classmethod
    def default(cls) -> EpistemicConfig:
        """Return a fresh copy of built-in defaults."""
        return cls()


@functools.lru_cache(maxsize=256)
def glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX-style glob into a regex compatible with Python 3.9+."""
    norm = pattern.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]

    out: list[str] = [r"\A"]
    i = 0
    n = len(norm)
    while i < n:
        ch = norm[i]
        if ch == "*":
            if i + 2 < n and norm[i + 1] == "*" and norm[i + 2] == "/":
                out.append("(?:.+/)?")
                i += 3
                continue
            if i + 1 < n and norm[i + 1] == "*":
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
            i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        elif ch == "[":
            end = norm.find("]", i + 1)
            if end == -1:
                out.append(re.escape(ch))
                i += 1
            else:
                body = norm[i + 1 : end]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body + "]")
                i = end + 1
        else:
            out.append(re.escape(ch))
            i += 1
    out.append(r"\Z")
    return re.compile("".join(out))


@functools.lru_cache(maxsize=128)
def compile_regex_tuple(
    patterns: tuple[str, ...],
    flags: int = re.IGNORECASE,
) -> tuple[re.Pattern[str], ...]:
    """Compile a tuple of regex strings, silently skipping invalid entries."""
    compiled: list[re.Pattern[str]] = []
    for raw in patterns:
        try:
            compiled.append(re.compile(raw, flags))
        except re.error:
            continue
    return tuple(compiled)


def canonicalize_posix_path(path_str: str) -> str:
    """Canonicalize a path string using posixpath.normpath, collapsing dot segments."""
    raw = path_str.strip()
    if not raw:
        return ""
    norm = raw.replace("\\", "/")
    drive = ""
    if len(norm) >= 2 and norm[1] == ":" and norm[0].isalpha():
        drive = norm[:2]
        norm = norm[2:] or "/"
    collapsed = posixpath.normpath(norm)
    if drive:
        if not collapsed.startswith("/"):
            collapsed = "/" + collapsed
        return drive + collapsed
    if collapsed == ".":
        return "."
    while collapsed.startswith("./"):
        collapsed = collapsed[2:]
    return collapsed


def normalize_rel_path(path_str: str, cwd: str = "") -> tuple[str, bool]:
    """Normalize a file path to canonical POSIX style relative to cwd when possible.

    Returns (normalized_path, is_relative_to_cwd).
    """
    raw = path_str.strip()
    if not raw:
        return "", False

    p = Path(raw)
    if cwd:
        try:
            base = Path(cwd).resolve()
            candidate = p.resolve() if p.is_absolute() else (base / p).resolve()
            rel = candidate.relative_to(base)
            return canonicalize_posix_path(rel.as_posix()), True
        except (OSError, ValueError):
            pass

    norm = canonicalize_posix_path(raw)
    is_abs = norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":")
    return norm, not is_abs


def _matches_any_glob(norm: str, is_rel: bool, globs: Sequence[str]) -> bool:
    if not globs:
        return False
    if is_rel and not norm.startswith("../") and norm != "..":
        return any(glob_to_regex(g).match(norm) is not None for g in globs)

    # Absolute or parent-escaped path: check progressively shorter suffixes.
    parts = [part for part in norm.split("/") if part and part != ".." and not part.endswith(":")]
    for idx in range(len(parts)):
        suffix = "/".join(parts[idx:])
        if any(glob_to_regex(g).match(suffix) is not None for g in globs):
            return True
    return False


def matches_path_globs(
    path_str: str,
    globs: Sequence[str],
    cwd: str = "",
    *,
    match_dir_prefix: bool = False,
) -> bool:
    """Return True if canonicalized lexical or resolved path_str matches any glob."""
    raw = path_str.strip()
    if not raw or not globs:
        return False

    candidates: list[tuple[str, bool]] = []
    seen: set[tuple[str, bool]] = set()

    def _add_candidate(norm: str, is_rel: bool) -> None:
        if not norm:
            return
        key = (norm, is_rel)
        if key not in seen:
            seen.add(key)
            candidates.append(key)

    lex = canonicalize_posix_path(raw)
    lex_is_abs = lex.startswith("/") or (len(lex) >= 2 and lex[1] == ":")
    if cwd:
        cwd_lex = canonicalize_posix_path(cwd)
        if lex_is_abs:
            prefix = cwd_lex.rstrip("/") + "/"
            if lex.startswith(prefix):
                _add_candidate(lex[len(prefix) :], True)
            elif lex == cwd_lex.rstrip("/"):
                _add_candidate(".", True)
            else:
                _add_candidate(lex, False)
        else:
            joined = canonicalize_posix_path(posixpath.join(cwd_lex, lex))
            prefix = cwd_lex.rstrip("/") + "/"
            if joined.startswith(prefix):
                _add_candidate(joined[len(prefix) :], True)
            elif joined == cwd_lex.rstrip("/"):
                _add_candidate(".", True)
            else:
                _add_candidate(joined, False)
    _add_candidate(lex, not lex_is_abs)

    res_norm, res_is_rel = normalize_rel_path(raw, cwd=cwd)
    _add_candidate(res_norm, res_is_rel)

    for norm, is_rel in candidates:
        if _matches_any_glob(norm, is_rel, globs):
            return True
        if (
            match_dir_prefix
            and norm not in ("", ".", "/")
            and not norm.endswith("/")
            and _matches_any_glob(norm + "/", is_rel, globs)
        ):
            return True
    return False


def matches_governed_doc(
    path_str: str,
    globs: Sequence[str],
    cwd: str = "",
    *,
    exclude_globs: Sequence[str] = (),
) -> bool:
    """Return True if path_str matches governed_doc_globs and not exclude_globs."""
    norm, is_rel = normalize_rel_path(path_str, cwd=cwd)
    if not norm:
        return False

    if exclude_globs and _matches_any_glob(norm, is_rel, exclude_globs):
        return False
    return _matches_any_glob(norm, is_rel, globs)


def resolve_shared_state_root(cwd: str) -> Path | None:
    """Resolve the shared main repository root for state files across linked git worktrees."""
    cleaned = cwd.strip()
    if not cleaned:
        return None
    start = Path(cleaned)
    repo_root, main_repo = _resolve_git_worktree_roots(start)
    if main_repo is not None:
        return main_repo
    if repo_root is not None:
        return repo_root
    return start


def _resolve_git_worktree_roots(start_dir: Path) -> tuple[Path | None, Path | None]:
    """Return (worktree_or_repo_root, main_repo_root_if_linked_worktree)."""
    try:
        current = start_dir.resolve()
    except OSError:
        return None, None
    if current.is_file():
        current = current.parent

    for candidate in (current, *current.parents):
        dot_git = candidate / ".git"
        if dot_git.is_dir():
            return candidate, None
        if dot_git.is_file():
            main_repo = _parse_gitdir_main_repo(candidate, dot_git)
            return candidate, main_repo
    return None, None


def _parse_gitdir_main_repo(worktree_root: Path, dot_git_file: Path) -> Path | None:
    """Resolve the main repository root from a linked git worktree .git file."""
    try:
        text = dot_git_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    gitdir_val = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("gitdir:"):
            gitdir_val = stripped.split(":", 1)[1].strip()
            break
    if not gitdir_val:
        return None

    gitdir_path = Path(gitdir_val)
    if not gitdir_path.is_absolute():
        gitdir_path = worktree_root / gitdir_path
    try:
        gitdir_resolved = gitdir_path.resolve()
    except OSError:
        return None

    commondir_file = gitdir_resolved / "commondir"
    common_git_dir: Path | None = None
    if commondir_file.is_file():
        try:
            common_raw = commondir_file.read_text(encoding="utf-8", errors="replace").strip()
            if common_raw:
                common_candidate = Path(common_raw)
                if not common_candidate.is_absolute():
                    common_candidate = gitdir_resolved / common_candidate
                common_git_dir = common_candidate.resolve()
        except OSError:
            common_git_dir = None

    if common_git_dir is None and gitdir_resolved.parent.name == "worktrees":
        common_git_dir = gitdir_resolved.parent.parent

    if common_git_dir is None:
        return None

    main_repo = common_git_dir.parent if common_git_dir.name == ".git" else common_git_dir
    try:
        if main_repo.resolve() == worktree_root.resolve():
            return None
        return main_repo.resolve()
    except OSError:
        return None


def _strip_toml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _split_toml_items(body: str) -> list[str]:
    items: list[str] = []
    cur: list[str] = []
    depth = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in body:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            cur.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            cur.append(ch)
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            cur.append(ch)
            continue
        if not in_single and not in_double:
            if ch in ("[", "{"):
                depth += 1
            elif ch in ("]", "}"):
                depth -= 1
            elif ch == "," and depth == 0:
                piece = "".join(cur).strip()
                if piece:
                    items.append(piece)
                cur = []
                continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        items.append(tail)
    return items


def _parse_toml_value(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        try:
            return json.loads(val)
        except ValueError:
            return val[1:-1]
    if val.startswith("'") and val.endswith("'") and len(val) >= 2:
        return val[1:-1]
    if val == "true":
        return True
    if val == "false":
        return False
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_toml_value(part) for part in _split_toml_items(inner)]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        tbl: dict[str, Any] = {}
        if inner:
            for item in _split_toml_items(inner):
                if "=" in item:
                    k, v = item.split("=", 1)
                    tbl[k.strip().strip('"').strip("'")] = _parse_toml_value(v)
        return tbl
    clean_num = val.replace("_", "")
    if re.fullmatch(r"[+-]?\d+", clean_num):
        return int(clean_num)
    if re.fullmatch(r"[+-]?\d+\.\d+(?:[eE][+-]?\d+)?", clean_num):
        return float(clean_num)
    return val


def parse_toml_subset(text: str) -> dict[str, Any]:
    """Pure-stdlib Python 3.9+ TOML subset parser supporting tables, arrays, strings, and scalars."""
    root: dict[str, Any] = {}
    current: dict[str, Any] = root
    lines = text.splitlines()
    idx = 0
    total = len(lines)
    while idx < total:
        cleaned = _strip_toml_comment(lines[idx]).strip()
        idx += 1
        if not cleaned:
            continue
        if cleaned.startswith("[[") and cleaned.endswith("]]"):
            # Isolate array-of-tables keys from the previous table section.
            current = {}
            continue
        if cleaned.startswith("[") and cleaned.endswith("]"):
            section_path = [seg.strip().strip('"').strip("'") for seg in cleaned[1:-1].split(".")]
            target = root
            for seg in section_path:
                if not seg:
                    continue
                nxt = target.get(seg)
                if not isinstance(nxt, dict):
                    nxt = {}
                    target[seg] = nxt
                target = nxt
            current = target
            continue
        if "=" not in cleaned:
            continue
        key_raw, val_raw = cleaned.split("=", 1)
        key = key_raw.strip().strip('"').strip("'")
        val_buf = val_raw.strip()
        while val_buf.startswith("[") and val_buf.count("[") > val_buf.count("]") and idx < total:
            next_line = _strip_toml_comment(lines[idx]).strip()
            idx += 1
            if next_line:
                val_buf = val_buf + " " + next_line
        current[key] = _parse_toml_value(val_buf)
    return root


def load_toml_text(text: str) -> dict[str, Any]:
    """Load TOML using stdlib tomllib when available, else pure-stdlib parse_toml_subset."""
    if sys.version_info >= (3, 11):
        try:
            import tomllib
        except ModuleNotFoundError:
            return parse_toml_subset(text)
        return dict(tomllib.loads(text))
    return parse_toml_subset(text)


def _validate_regex_list(
    raw_list: Any,
    field_name: str,
    origin: str,
    warnings: list[str],
    fallback: tuple[str, ...],
) -> tuple[str, ...]:
    if not isinstance(raw_list, list):
        warnings.append(f"{origin}: '{field_name}' must be a list of strings")
        return fallback
    valid: list[str] = []
    for item in raw_list:
        if not isinstance(item, str):
            warnings.append(f"{origin}: '{field_name}' contains non-string entry {item!r}")
            continue
        try:
            re.compile(item)
        except re.error as exc:
            warnings.append(f"{origin}: invalid regex in '{field_name}': {item!r} ({exc})")
            continue
        valid.append(item)
    return tuple(valid)


def _validate_compiled_regex_list(
    raw_list: Any,
    field_name: str,
    origin: str,
    warnings: list[str],
    fallback: tuple[re.Pattern[str], ...],
) -> tuple[re.Pattern[str], ...]:
    if not isinstance(raw_list, list):
        warnings.append(f"{origin}: '{field_name}' must be a list of strings")
        return fallback
    compiled: list[re.Pattern[str]] = []
    for item in raw_list:
        if isinstance(item, re.Pattern):
            compiled.append(item)
            continue
        if not isinstance(item, str):
            warnings.append(f"{origin}: '{field_name}' contains non-string entry {item!r}")
            continue
        try:
            compiled.append(re.compile(item, re.IGNORECASE))
        except re.error as exc:
            warnings.append(f"{origin}: invalid regex in '{field_name}': {item!r} ({exc})")
            continue
    return tuple(compiled)


def _validate_string_list(
    raw_list: Any,
    field_name: str,
    origin: str,
    warnings: list[str],
    fallback: tuple[str, ...],
) -> tuple[str, ...]:
    if not isinstance(raw_list, list):
        warnings.append(f"{origin}: '{field_name}' must be a list of strings")
        return fallback
    items: list[str] = []
    for item in raw_list:
        if not isinstance(item, str):
            warnings.append(f"{origin}: '{field_name}' contains non-string entry {item!r}")
            continue
        items.append(item)
    return tuple(items)


def _validate_scheme_list(
    raw_list: Any,
    field_name: str,
    origin: str,
    warnings: list[str],
    fallback: tuple[str, ...],
) -> tuple[str, ...]:
    if not isinstance(raw_list, list):
        warnings.append(f"{origin}: '{field_name}' must be a list of strings")
        return fallback
    items: list[str] = []
    seen: set[str] = set()
    for item in raw_list:
        if not isinstance(item, str) or not item.strip():
            warnings.append(f"{origin}: '{field_name}' contains invalid scheme entry {item!r}")
            continue
        norm = item.strip().lower()
        if norm not in seen:
            seen.add(norm)
            items.append(norm)
    return tuple(items)


def _validate_suffix_list(
    raw_list: Any,
    field_name: str,
    origin: str,
    warnings: list[str],
    fallback: tuple[str, ...],
) -> tuple[str, ...]:
    if not isinstance(raw_list, list):
        warnings.append(f"{origin}: '{field_name}' must be a list of suffix strings")
        return fallback
    items: list[str] = []
    seen: set[str] = set()
    for item in raw_list:
        if not isinstance(item, str) or not item.strip():
            warnings.append(f"{origin}: '{field_name}' contains invalid suffix entry {item!r}")
            continue
        norm = item.strip().lower()
        if not norm.startswith("."):
            norm = "." + norm
        if norm not in seen:
            seen.add(norm)
            items.append(norm)
    return tuple(items)


def _merge_check_report_config(
    base: ReportConfig,
    raw_cr: Any,
    origin: str,
    warnings: list[str],
) -> ReportConfig:
    if not isinstance(raw_cr, Mapping):
        warnings.append(f"{origin}: 'check_report' must be a JSON object")
        return base

    for key in raw_cr:
        if key not in _KNOWN_CHECK_REPORT_KEYS:
            warnings.append(f"{origin}: unknown check_report key '{key}'")

    strict_reader = base.strict_reader
    if "strict_reader" in raw_cr:
        val = raw_cr["strict_reader"]
        if isinstance(val, bool):
            strict_reader = val
        else:
            warnings.append(f"{origin}: check_report.strict_reader must be a boolean")

    require_provenance_sources = base.require_provenance_sources
    if "require_provenance_sources" in raw_cr:
        val = raw_cr["require_provenance_sources"]
        if isinstance(val, bool):
            require_provenance_sources = val
        else:
            warnings.append(f"{origin}: check_report.require_provenance_sources must be a boolean")

    clock_skew_tolerance_seconds = base.clock_skew_tolerance_seconds
    if "clock_skew_tolerance_seconds" in raw_cr:
        val = raw_cr["clock_skew_tolerance_seconds"]
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            clock_skew_tolerance_seconds = val
        else:
            warnings.append(
                f"{origin}: check_report.clock_skew_tolerance_seconds must be a non-negative integer"
            )

    forbidden_log_suffixes = base.forbidden_log_suffixes
    if "forbidden_log_suffixes" in raw_cr:
        forbidden_log_suffixes = _validate_suffix_list(
            raw_cr["forbidden_log_suffixes"],
            "check_report.forbidden_log_suffixes",
            origin,
            warnings,
            base.forbidden_log_suffixes,
        )

    allowed_log_suffixes = base.allowed_log_suffixes
    if "allowed_log_suffixes" in raw_cr:
        allowed_log_suffixes = _validate_suffix_list(
            raw_cr["allowed_log_suffixes"],
            "check_report.allowed_log_suffixes",
            origin,
            warnings,
            base.allowed_log_suffixes,
        )

    forbid_json_log_dumps = base.forbid_json_log_dumps
    if "forbid_json_logs" in raw_cr:
        val = raw_cr["forbid_json_logs"]
        if isinstance(val, bool):
            forbid_json_log_dumps = val
        else:
            warnings.append(f"{origin}: check_report.forbid_json_logs must be a boolean")
    if "forbid_json_log_dumps" in raw_cr:
        val = raw_cr["forbid_json_log_dumps"]
        if isinstance(val, bool):
            forbid_json_log_dumps = val
        else:
            warnings.append(f"{origin}: check_report.forbid_json_log_dumps must be a boolean")

    min_budget_hours = base.min_budget_hours
    if "min_budget_hours" in raw_cr:
        val = raw_cr["min_budget_hours"]
        if isinstance(val, (int, float)) and not isinstance(val, bool) and float(val) >= 0.0:
            min_budget_hours = float(val)
        else:
            warnings.append(
                f"{origin}: check_report.min_budget_hours must be a non-negative number"
            )

    min_iterations = base.min_iterations
    if "min_iterations" in raw_cr:
        val = raw_cr["min_iterations"]
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            min_iterations = val
        else:
            warnings.append(
                f"{origin}: check_report.min_iterations must be a non-negative integer"
            )

    mixed_research_mode = base.mixed_research_mode
    if "mixed_research_mode" in raw_cr:
        val = raw_cr["mixed_research_mode"]
        if isinstance(val, bool):
            mixed_research_mode = val
        else:
            warnings.append(f"{origin}: check_report.mixed_research_mode must be a boolean")

    min_external_share = base.min_external_share
    if "min_external_share" in raw_cr:
        val = raw_cr["min_external_share"]
        if isinstance(val, (int, float)) and not isinstance(val, bool) and 0.0 <= float(val) <= 1.0:
            min_external_share = float(val)
        else:
            warnings.append(
                f"{origin}: check_report.min_external_share must be a number in [0.0, 1.0]"
            )

    min_internal_share = base.min_internal_share
    if "min_internal_share" in raw_cr:
        val = raw_cr["min_internal_share"]
        if isinstance(val, (int, float)) and not isinstance(val, bool) and 0.0 <= float(val) <= 1.0:
            min_internal_share = float(val)
        else:
            warnings.append(
                f"{origin}: check_report.min_internal_share must be a number in [0.0, 1.0]"
            )

    min_external_sources = base.min_external_sources
    if "min_external_sources" in raw_cr:
        val = raw_cr["min_external_sources"]
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            min_external_sources = val
        else:
            warnings.append(
                f"{origin}: check_report.min_external_sources must be a non-negative integer"
            )

    min_internal_sources = base.min_internal_sources
    if "min_internal_sources" in raw_cr:
        val = raw_cr["min_internal_sources"]
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            min_internal_sources = val
        else:
            warnings.append(
                f"{origin}: check_report.min_internal_sources must be a non-negative integer"
            )

    min_measured_grade_share = base.min_measured_grade_share
    if "min_measured_grade_share" in raw_cr:
        val = raw_cr["min_measured_grade_share"]
        if isinstance(val, (int, float)) and not isinstance(val, bool) and 0.0 <= float(val) <= 1.0:
            min_measured_grade_share = float(val)
        else:
            warnings.append(
                f"{origin}: check_report.min_measured_grade_share must be a number in [0.0, 1.0]"
            )

    allow_unpaired_deltas = base.allow_unpaired_deltas
    if "allow_unpaired_deltas" in raw_cr:
        val = raw_cr["allow_unpaired_deltas"]
        if isinstance(val, bool):
            allow_unpaired_deltas = val
        else:
            warnings.append(f"{origin}: check_report.allow_unpaired_deltas must be a boolean")

    trial_count = base.trial_count
    if "trial_count" in raw_cr:
        val = raw_cr["trial_count"]
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            trial_count = val
        else:
            warnings.append(f"{origin}: check_report.trial_count must be a non-negative integer")

    require_deflated_hurdle = base.require_deflated_hurdle
    if "require_deflated_hurdle" in raw_cr:
        val = raw_cr["require_deflated_hurdle"]
        if isinstance(val, bool):
            require_deflated_hurdle = val
        else:
            warnings.append(f"{origin}: check_report.require_deflated_hurdle must be a boolean")

    hurdle_alpha = base.hurdle_alpha
    if "hurdle_alpha" in raw_cr:
        val = raw_cr["hurdle_alpha"]
        if isinstance(val, (int, float)) and not isinstance(val, bool) and 0.0 < float(val) < 1.0:
            hurdle_alpha = float(val)
        else:
            warnings.append(f"{origin}: check_report.hurdle_alpha must be a number in (0.0, 1.0)")

    min_distinct_sources = base.min_distinct_sources
    if "min_distinct_sources" in raw_cr:
        val = raw_cr["min_distinct_sources"]
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            min_distinct_sources = val
        else:
            warnings.append(
                f"{origin}: check_report.min_distinct_sources must be a non-negative integer"
            )

    temporal_cutoff_utc = base.temporal_cutoff_utc
    if "temporal_cutoff_utc" in raw_cr:
        val = raw_cr["temporal_cutoff_utc"]
        if isinstance(val, str):
            trimmed = val.strip()
            if not trimmed or _ISO_CUTOFF_HINT_RE.match(trimmed) is not None:
                temporal_cutoff_utc = trimmed
            else:
                warnings.append(
                    f"{origin}: check_report.temporal_cutoff_utc must be an ISO-8601 timestamp or date"
                )
        else:
            warnings.append(f"{origin}: check_report.temporal_cutoff_utc must be a string")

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


def _merge_config_dict(
    base: EpistemicConfig,
    data: Mapping[str, Any],
    origin: str,
    warnings: list[str],
) -> EpistemicConfig:
    for key in data:
        if key not in _KNOWN_TOP_LEVEL_KEYS:
            warnings.append(f"{origin}: unknown config key '{key}'")

    provenance_mode = base.provenance_mode
    if "provenance_mode" in data:
        raw_mode = data["provenance_mode"]
        if isinstance(raw_mode, str) and raw_mode.strip().lower() in VALID_PROVENANCE_MODES:
            provenance_mode = raw_mode.strip().lower()
        else:
            warnings.append(
                f"{origin}: invalid provenance_mode {raw_mode!r}; expected one of "
                f"{sorted(VALID_PROVENANCE_MODES)}"
            )

    governed_doc_globs = base.governed_doc_globs
    if "governed_doc_globs" in data:
        governed_doc_globs = _validate_string_list(
            data["governed_doc_globs"],
            "governed_doc_globs",
            origin,
            warnings,
            base.governed_doc_globs,
        )

    exclude_doc_globs = base.exclude_doc_globs
    if "exclude_doc_globs" in data:
        exclude_doc_globs = _validate_string_list(
            data["exclude_doc_globs"],
            "exclude_doc_globs",
            origin,
            warnings,
            base.exclude_doc_globs,
        )

    check_doc_citations = base.check_doc_citations
    if "check_doc_citations" in data:
        val = data["check_doc_citations"]
        if isinstance(val, bool):
            check_doc_citations = val
        else:
            warnings.append(f"{origin}: 'check_doc_citations' must be a boolean")

    citation_sentinel = base.citation_sentinel
    if "citation_sentinel" in data:
        val = data["citation_sentinel"]
        if isinstance(val, str):
            citation_sentinel = val
        else:
            warnings.append(f"{origin}: 'citation_sentinel' must be a string")

    ignored_uri_schemes = base.ignored_uri_schemes
    if "ignored_uri_schemes" in data:
        ignored_uri_schemes = _validate_scheme_list(
            data["ignored_uri_schemes"],
            "ignored_uri_schemes",
            origin,
            warnings,
            base.ignored_uri_schemes,
        )

    allow_external_existing_file_uris = base.allow_external_existing_file_uris
    if "allow_external_existing_file_uris" in data:
        val = data["allow_external_existing_file_uris"]
        if isinstance(val, bool):
            allow_external_existing_file_uris = val
        else:
            warnings.append(f"{origin}: 'allow_external_existing_file_uris' must be a boolean")

    stop_scan_mode = base.stop_scan_mode
    if "stop_scan_mode" in data:
        raw_scan_mode = data["stop_scan_mode"]
        if isinstance(raw_scan_mode, str) and raw_scan_mode.strip().lower() in VALID_STOP_SCAN_MODES:
            stop_scan_mode = raw_scan_mode.strip().lower()
        else:
            warnings.append(
                f"{origin}: invalid stop_scan_mode {raw_scan_mode!r}; expected one of "
                f"{sorted(VALID_STOP_SCAN_MODES)}"
            )

    forbid_placeholder_times = base.forbid_placeholder_times
    if "forbid_placeholder_times" in data:
        val = data["forbid_placeholder_times"]
        if isinstance(val, bool):
            forbid_placeholder_times = val
        else:
            warnings.append(f"{origin}: 'forbid_placeholder_times' must be a boolean")

    max_clock_skew_seconds = base.max_clock_skew_seconds
    if "max_clock_skew_seconds" in data:
        val = data["max_clock_skew_seconds"]
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            max_clock_skew_seconds = val
        else:
            warnings.append(f"{origin}: 'max_clock_skew_seconds' must be a non-negative integer")

    transcript_scan_bytes = base.transcript_scan_bytes
    if "transcript_scan_bytes" in data:
        val = data["transcript_scan_bytes"]
        if isinstance(val, int) and not isinstance(val, bool) and val >= 1024:
            transcript_scan_bytes = val
        else:
            warnings.append(f"{origin}: 'transcript_scan_bytes' must be an integer >= 1024")

    transcript_max_rows = base.transcript_max_rows
    if "transcript_max_rows" in data:
        val = data["transcript_max_rows"]
        if isinstance(val, int) and not isinstance(val, bool) and val >= 1:
            transcript_max_rows = val
        else:
            warnings.append(f"{origin}: 'transcript_max_rows' must be an integer >= 1")

    strict_transcript = base.strict_transcript
    if "strict_transcript" in data:
        val = data["strict_transcript"]
        if isinstance(val, bool):
            strict_transcript = val
        else:
            warnings.append(f"{origin}: 'strict_transcript' must be a boolean")

    strict_reader = base.strict_reader
    if "strict_reader" in data:
        val = data["strict_reader"]
        if isinstance(val, bool):
            strict_reader = val
        else:
            warnings.append(f"{origin}: 'strict_reader' must be a boolean")

    query_command_patterns = base.query_command_patterns
    if "query_command_patterns" in data:
        query_command_patterns = _validate_regex_list(
            data["query_command_patterns"],
            "query_command_patterns",
            origin,
            warnings,
            base.query_command_patterns,
        )

    query_tool_names = base.query_tool_names
    if "query_tool_names" in data:
        query_tool_names = _validate_string_list(
            data["query_tool_names"],
            "query_tool_names",
            origin,
            warnings,
            base.query_tool_names,
        )
        if len(query_tool_names) == 0:
            warnings.append(
                f"{origin}: 'query_tool_names' is empty; default read/search tools will not satisfy query-first checks"
            )

    absence_claim_patterns = base.absence_claim_patterns
    if "absence_claim_patterns" in data:
        absence_claim_patterns = _validate_regex_list(
            data["absence_claim_patterns"],
            "absence_claim_patterns",
            origin,
            warnings,
            base.absence_claim_patterns,
        )

    empirical_recall_patterns = base.empirical_recall_patterns
    if "empirical_recall_patterns" in data:
        empirical_recall_patterns = _validate_regex_list(
            data["empirical_recall_patterns"],
            "empirical_recall_patterns",
            origin,
            warnings,
            base.empirical_recall_patterns,
        )

    source_citation_patterns = base.source_citation_patterns
    if "source_citation_patterns" in data:
        source_citation_patterns = _validate_regex_list(
            data["source_citation_patterns"],
            "source_citation_patterns",
            origin,
            warnings,
            base.source_citation_patterns,
        )

    require_owner_quotes_on_attribution = base.require_owner_quotes_on_attribution
    if "require_owner_quotes_on_attribution" in data:
        val = data["require_owner_quotes_on_attribution"]
        if isinstance(val, bool):
            require_owner_quotes_on_attribution = val
        else:
            warnings.append(f"{origin}: 'require_owner_quotes_on_attribution' must be a boolean")

    routes_ledger_heading = base.routes_ledger_heading
    if "routes_ledger_heading" in data:
        val = data["routes_ledger_heading"]
        if isinstance(val, str):
            routes_ledger_heading = val
        else:
            warnings.append(f"{origin}: 'routes_ledger_heading' must be a string")

    vault_globs = base.vault_globs
    if "vault_globs" in data:
        vault_globs = _validate_string_list(
            data["vault_globs"],
            "vault_globs",
            origin,
            warnings,
            base.vault_globs,
        )

    vault_unlock_receipt = base.vault_unlock_receipt
    if "vault_unlock_receipt" in data:
        val = data["vault_unlock_receipt"]
        if isinstance(val, str) and val.strip():
            vault_unlock_receipt = val.strip()
        else:
            warnings.append(f"{origin}: 'vault_unlock_receipt' must be a non-empty string")

    eval_command_patterns = base.eval_command_patterns
    if "eval_command_patterns" in data:
        eval_command_patterns = _validate_compiled_regex_list(
            data["eval_command_patterns"],
            "eval_command_patterns",
            origin,
            warnings,
            base.eval_command_patterns,
        )

    trial_ledger_path = base.trial_ledger_path
    if "trial_ledger_path" in data:
        val = data["trial_ledger_path"]
        if isinstance(val, str) and val.strip():
            trial_ledger_path = val.strip()
        else:
            warnings.append(f"{origin}: 'trial_ledger_path' must be a non-empty string")

    enabled_guards = base.enabled_guards
    for guards_key in ("guards", "enabled_guards"):
        if guards_key in data:
            raw_guards = data[guards_key]
            if isinstance(raw_guards, Mapping):
                guard_values = enabled_guards.to_dict()
                for gkey, gval in raw_guards.items():
                    if gkey not in _KNOWN_GUARD_KEYS:
                        warnings.append(f"{origin}: unknown {guards_key} key '{gkey}'")
                        continue
                    if isinstance(gval, bool):
                        guard_values[gkey] = gval
                    else:
                        warnings.append(f"{origin}: {guards_key}.{gkey} must be a boolean")
                enabled_guards = EnabledGuards(**guard_values)
            else:
                warnings.append(f"{origin}: '{guards_key}' must be a JSON object")

    check_report = base.check_report
    if "check_report" in data:
        check_report = _merge_check_report_config(
            base.check_report,
            data["check_report"],
            origin,
            warnings,
        )

    return EpistemicConfig(
        provenance_mode=provenance_mode,
        governed_doc_globs=governed_doc_globs,
        exclude_doc_globs=exclude_doc_globs,
        check_doc_citations=check_doc_citations,
        citation_sentinel=citation_sentinel,
        ignored_uri_schemes=ignored_uri_schemes,
        allow_external_existing_file_uris=allow_external_existing_file_uris,
        stop_scan_mode=stop_scan_mode,
        forbid_placeholder_times=forbid_placeholder_times,
        max_clock_skew_seconds=max_clock_skew_seconds,
        transcript_scan_bytes=transcript_scan_bytes,
        transcript_max_rows=transcript_max_rows,
        strict_transcript=strict_transcript,
        strict_reader=strict_reader,
        query_command_patterns=query_command_patterns,
        query_tool_names=query_tool_names,
        absence_claim_patterns=absence_claim_patterns,
        empirical_recall_patterns=empirical_recall_patterns,
        source_citation_patterns=source_citation_patterns,
        require_owner_quotes_on_attribution=require_owner_quotes_on_attribution,
        routes_ledger_heading=routes_ledger_heading,
        vault_globs=vault_globs,
        vault_unlock_receipt=vault_unlock_receipt,
        eval_command_patterns=eval_command_patterns,
        trial_ledger_path=trial_ledger_path,
        enabled_guards=enabled_guards,
        check_report=check_report,
        source=origin,
        sources=(*base.sources, origin),
        config_warnings=tuple(warnings),
    )


def _load_json_layer(
    cfg: EpistemicConfig,
    path: Path,
    warnings: list[str],
    require_exists: bool = False,
) -> EpistemicConfig:
    if not path.is_file():
        if require_exists:
            warnings.append(f"{path}: configured override file does not exist")
        return cfg
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        warnings.append(f"{path}: failed to load JSON config ({exc})")
        return cfg
    if not isinstance(raw, dict):
        warnings.append(f"{path}: top-level JSON value must be an object")
        return cfg
    return _merge_config_dict(cfg, raw, str(path), warnings)


def _load_toml_layer(
    cfg: EpistemicConfig,
    path: Path,
    warnings: list[str],
    require_exists: bool = False,
) -> EpistemicConfig:
    if not path.is_file():
        if require_exists:
            warnings.append(f"{path}: configured override file does not exist")
        return cfg
    try:
        raw = load_toml_text(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        warnings.append(f"{path}: failed to load TOML config ({exc})")
        return cfg
    if not isinstance(raw, dict):
        warnings.append(f"{path}: top-level TOML value must be a table")
        return cfg
    return _merge_config_dict(cfg, raw, str(path), warnings)


def _load_pyproject_layer(
    cfg: EpistemicConfig,
    path: Path,
    warnings: list[str],
) -> EpistemicConfig:
    if not path.is_file():
        return cfg
    try:
        raw = load_toml_text(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        warnings.append(f"{path}: failed to load pyproject.toml ({exc})")
        return cfg
    tool_tbl = raw.get("tool")
    if not isinstance(tool_tbl, Mapping):
        return cfg
    for section_name in ("epistemic", "epistemic_hooks", "epistemic-hooks"):
        section = tool_tbl.get(section_name)
        if isinstance(section, Mapping):
            cfg = _merge_config_dict(cfg, section, f"{path}#tool.{section_name}", warnings)
    return cfg


def _load_config_file_layer(
    cfg: EpistemicConfig,
    path: Path,
    warnings: list[str],
    require_exists: bool = False,
) -> EpistemicConfig:
    if path.name.lower() == "pyproject.toml":
        if not path.is_file():
            if require_exists:
                warnings.append(f"{path}: configured override file does not exist")
            return cfg
        return _load_pyproject_layer(cfg, path, warnings)
    if path.suffix.lower() == ".toml":
        return _load_toml_layer(cfg, path, warnings, require_exists=require_exists)
    return _load_json_layer(cfg, path, warnings, require_exists=require_exists)


def load_config(
    cwd: str = "",
    workspace_paths: Sequence[str] = (),
) -> EpistemicConfig:
    """Load and merge layered epistemic-hooks configuration without crashing."""
    cfg = EpistemicConfig.default()
    warnings: list[str] = []
    seen_paths: set[str] = set()

    def _apply_once(path: Path, require_exists: bool = False) -> None:
        nonlocal cfg
        try:
            key = str(path.resolve())
        except OSError:
            key = str(path)
        if key in seen_paths and not require_exists:
            return
        if path.is_file() or require_exists:
            seen_paths.add(key)
        cfg = _load_config_file_layer(cfg, path, warnings, require_exists=require_exists)

    def _apply_dir_layers(directory: Path) -> None:
        _apply_once(directory / "pyproject.toml")
        _apply_once(directory / ".agents" / "epistemic.json")
        _apply_once(directory / ".agents" / "epistemic.toml")

    # Layer 2: Global config files (unless disabled)
    if os.environ.get("EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG") != "1":
        global_dir = Path.home() / ".gemini" / "config"
        _apply_once(global_dir / "epistemic.json")
        _apply_once(global_dir / "epistemic.toml")
        plugin_data = os.environ.get("PLUGIN_DATA", "").strip()
        if plugin_data:
            _apply_once(Path(plugin_data) / "epistemic.json")
            _apply_once(Path(plugin_data) / "epistemic.toml")

    # Layer 3 & 4: Git-worktree main-repo inheritance + ancestor pyproject/json/toml layers
    anchor = cwd.strip() or (workspace_paths[0].strip() if workspace_paths else "")
    if anchor:
        start_dir = Path(anchor)
        if start_dir.is_file():
            start_dir = start_dir.parent
        repo_root, main_repo = _resolve_git_worktree_roots(start_dir)
        if main_repo is not None:
            _apply_dir_layers(main_repo)

        ancestor_dirs: list[Path] = []
        try:
            resolved_start = start_dir.resolve()
        except OSError:
            resolved_start = start_dir

        if repo_root is not None:
            cur = resolved_start
            while True:
                ancestor_dirs.append(cur)
                if cur == repo_root or cur.parent == cur:
                    break
                cur = cur.parent
            ancestor_dirs.reverse()
        else:
            ancestor_dirs.append(resolved_start)

        for directory in ancestor_dirs:
            _apply_dir_layers(directory)

    # Layer 5: Highest-priority explicit env override
    env_override = os.environ.get("EPISTEMIC_HOOKS_CONFIG_PATH", "").strip()
    if env_override:
        _apply_once(Path(env_override), require_exists=True)

    if tuple(warnings) != cfg.config_warnings:
        cfg = replace(cfg, config_warnings=tuple(warnings))
    return cfg
