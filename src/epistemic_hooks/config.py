"""Layered configuration loading, validation, and Python 3.9-safe glob matching."""
from __future__ import annotations

import functools
import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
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
        "enabled_guards",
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
    }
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

    def to_dict(self) -> dict[str, bool]:
        return {
            "numeric_provenance": self.numeric_provenance,
            "clock_sanity": self.clock_sanity,
            "doc_citations": self.doc_citations,
            "absence_claims": self.absence_claims,
            "empirical_recall": self.empirical_recall,
            "attribution_quotes": self.attribution_quotes,
            "unreachable_routes": self.unreachable_routes,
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
    enabled_guards: EnabledGuards = EnabledGuards()
    check_report: ReportConfig = ReportConfig()
    source: str = "defaults"
    sources: tuple[str, ...] = ("defaults",)
    config_warnings: tuple[str, ...] = ()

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


def normalize_rel_path(path_str: str, cwd: str = "") -> tuple[str, bool]:
    """Normalize a file path to POSIX style relative to cwd when possible.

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
            return rel.as_posix(), True
        except (OSError, ValueError):
            pass

    norm = raw.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    is_abs = norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":")
    return norm, not is_abs


def _matches_any_glob(norm: str, is_rel: bool, globs: Sequence[str]) -> bool:
    if not globs:
        return False
    if is_rel:
        return any(glob_to_regex(g).match(norm) is not None for g in globs)

    # Absolute path outside cwd (or cwd not provided): check progressively shorter suffixes.
    parts = [part for part in norm.split("/") if part and not part.endswith(":")]
    for idx in range(len(parts)):
        suffix = "/".join(parts[idx:])
        if any(glob_to_regex(g).match(suffix) is not None for g in globs):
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

    enabled_guards = base.enabled_guards
    if "enabled_guards" in data:
        raw_guards = data["enabled_guards"]
        if isinstance(raw_guards, Mapping):
            guard_values = enabled_guards.to_dict()
            for gkey, gval in raw_guards.items():
                if gkey not in _KNOWN_GUARD_KEYS:
                    warnings.append(f"{origin}: unknown enabled_guards key '{gkey}'")
                    continue
                if isinstance(gval, bool):
                    guard_values[gkey] = gval
                else:
                    warnings.append(f"{origin}: enabled_guards.{gkey} must be a boolean")
            enabled_guards = EnabledGuards(**guard_values)
        else:
            warnings.append(f"{origin}: 'enabled_guards' must be a JSON object")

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
        cfg = _load_json_layer(cfg, path, warnings, require_exists=require_exists)

    # Layer 2: Global config files (unless disabled)
    if os.environ.get("EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG") != "1":
        home_cfg = Path.home() / ".gemini" / "config" / "epistemic.json"
        _apply_once(home_cfg)
        plugin_data = os.environ.get("PLUGIN_DATA", "").strip()
        if plugin_data:
            _apply_once(Path(plugin_data) / "epistemic.json")

    # Layer 3 & 4: Git-worktree main-repo inheritance + ancestor .agents/epistemic.json
    anchor = cwd.strip() or (workspace_paths[0].strip() if workspace_paths else "")
    if anchor:
        start_dir = Path(anchor)
        if start_dir.is_file():
            start_dir = start_dir.parent
        repo_root, main_repo = _resolve_git_worktree_roots(start_dir)
        if main_repo is not None:
            _apply_once(main_repo / ".agents" / "epistemic.json")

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
            _apply_once(directory / ".agents" / "epistemic.json")

    # Layer 5: Highest-priority explicit env override
    env_override = os.environ.get("EPISTEMIC_HOOKS_CONFIG_PATH", "").strip()
    if env_override:
        _apply_once(Path(env_override), require_exists=True)

    if tuple(warnings) != cfg.config_warnings:
        cfg = EpistemicConfig(
            provenance_mode=cfg.provenance_mode,
            governed_doc_globs=cfg.governed_doc_globs,
            exclude_doc_globs=cfg.exclude_doc_globs,
            check_doc_citations=cfg.check_doc_citations,
            citation_sentinel=cfg.citation_sentinel,
            ignored_uri_schemes=cfg.ignored_uri_schemes,
            allow_external_existing_file_uris=cfg.allow_external_existing_file_uris,
            stop_scan_mode=cfg.stop_scan_mode,
            forbid_placeholder_times=cfg.forbid_placeholder_times,
            max_clock_skew_seconds=cfg.max_clock_skew_seconds,
            transcript_scan_bytes=cfg.transcript_scan_bytes,
            transcript_max_rows=cfg.transcript_max_rows,
            strict_transcript=cfg.strict_transcript,
            strict_reader=cfg.strict_reader,
            query_command_patterns=cfg.query_command_patterns,
            query_tool_names=cfg.query_tool_names,
            absence_claim_patterns=cfg.absence_claim_patterns,
            empirical_recall_patterns=cfg.empirical_recall_patterns,
            source_citation_patterns=cfg.source_citation_patterns,
            require_owner_quotes_on_attribution=cfg.require_owner_quotes_on_attribution,
            routes_ledger_heading=cfg.routes_ledger_heading,
            enabled_guards=cfg.enabled_guards,
            check_report=cfg.check_report,
            source=cfg.source,
            sources=cfg.sources,
            config_warnings=tuple(warnings),
        )
    return cfg
