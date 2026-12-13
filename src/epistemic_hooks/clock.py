"""Timestamp sanity, placeholder clock detection, and repo-relative citation checks."""
from __future__ import annotations

import datetime as dt
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import url2pathname

from .config import DEFAULT_IGNORED_URI_SCHEMES, EpistemicConfig
from .transcript import (
    strip_code_spans,
    strip_fenced_code_blocks,
    strip_inline_code_spans,
    strip_thinking_blocks,
)

_TZ_ABBREV_OFFSETS: dict[str, int] = {
    "UTC": 0,
    "GMT": 0,
    "PST": -8 * 3600,
    "PDT": -7 * 3600,
    "MST": -7 * 3600,
    "MDT": -6 * 3600,
    "CST": -6 * 3600,
    "CDT": -5 * 3600,
    "EST": -5 * 3600,
    "EDT": -4 * 3600,
}

_ISO_TIMESTAMP_RE = re.compile(
    r"(?<!\d)(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})"
    r"(?::(\d{2})(?:\.(\d+))?)?"
    r"(?:\s*(Z|[+-]\d{2}:?\d{2}|UTC|GMT|PST|PDT|MST|MDT|CST|CDT|EST|EDT))?(?!\d)"
)

_HORIZON_EXEMPT_RE = re.compile(
    r"\b(?:expires_on|expires_at|target_eta|deadline|until|reset|resets|quota_resets|valid_until)\b",
    re.IGNORECASE,
)

_PLACEHOLDER_TIME_RE = re.compile(
    r"(?<![\w:])(?:[01]?\d|2[0-3]):(?:[0-5][xX]|[xX]{2}|[xX][0-9])"
    r"(?::(?:[0-5]\d|[xX]{2}))?(?!\w)"
)

_MD_FILE_LINK_RE = re.compile(
    r"(?<!!)\[[^\]]+\]\(([^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\)"
)

_BACKTICK_TOKEN_RE = re.compile(r"`([^`\n]{2,200})`")

_KNOWN_FILE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".md",
        ".mdx",
        ".json",
        ".jsonl",
        ".toml",
        ".yaml",
        ".yml",
        ".sql",
        ".sh",
        ".csv",
        ".tsv",
        ".parquet",
        ".log",
        ".txt",
        ".svg",
        ".rs",
        ".go",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".html",
        ".css",
        ".ini",
        ".cfg",
    }
)


@dataclass(frozen=True)
class ClockCitationViolation:
    """Single clock sanity or citation check failure."""

    rule_id: str
    reason: str
    items: tuple[str, ...] = ()


def parse_iso_timestamp(
    raw: str,
    *,
    default_tz: dt.tzinfo = dt.timezone.utc,
) -> dt.datetime | None:
    """Parse an ISO-8601 date-time string safely on Python 3.9+ without fromisoformat('Z')."""
    match = _ISO_TIMESTAMP_RE.search(raw)
    if match is None:
        return None
    return _datetime_from_match(match, default_tz=default_tz)


def _datetime_from_match(
    match: re.Match[str],
    default_tz: dt.tzinfo = dt.timezone.utc,
) -> dt.datetime | None:
    year = int(match.group(1))
    month = int(match.group(2))
    day = int(match.group(3))
    hour = int(match.group(4))
    minute = int(match.group(5))
    second = int(match.group(6)) if match.group(6) else 0
    frac = match.group(7) or ""
    microsecond = int((frac + "000000")[:6]) if frac else 0

    tz_token = match.group(8)
    tzinfo: dt.tzinfo
    if not tz_token:
        tzinfo = default_tz
    elif tz_token == "Z":
        tzinfo = dt.timezone.utc
    elif tz_token in _TZ_ABBREV_OFFSETS:
        tzinfo = dt.timezone(dt.timedelta(seconds=_TZ_ABBREV_OFFSETS[tz_token]))
    else:
        sign = 1 if tz_token[0] == "+" else -1
        digits = tz_token[1:].replace(":", "")
        if len(digits) != 4 or not digits.isdigit():
            return None
        off_h = int(digits[:2])
        off_m = int(digits[2:])
        if off_h > 23 or off_m > 59:
            return None
        tzinfo = dt.timezone(dt.timedelta(seconds=sign * (off_h * 3600 + off_m * 60)))

    try:
        return dt.datetime(year, month, day, hour, minute, second, microsecond, tzinfo=tzinfo)
    except ValueError:
        return None


def check_future_timestamps(
    added_text: str,
    config: EpistemicConfig,
    *,
    now: dt.datetime | None = None,
) -> ClockCitationViolation | None:
    """Block future ISO-8601 timestamps exceeding max_clock_skew_seconds on non-exempt lines."""
    if not config.enabled_guards.clock_sanity or not added_text:
        return None

    now_dt = now if now is not None else dt.datetime.now().astimezone()
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=dt.datetime.now().astimezone().tzinfo or dt.timezone.utc)
    now_utc = now_dt.astimezone(dt.timezone.utc)
    default_tz = now_dt.tzinfo or dt.timezone.utc

    cleaned = strip_fenced_code_blocks(added_text)
    violations: list[str] = []
    for line in cleaned.splitlines():
        if not line.strip():
            continue
        if _HORIZON_EXEMPT_RE.search(line):
            continue
        for match in _ISO_TIMESTAMP_RE.finditer(line):
            parsed = _datetime_from_match(match, default_tz=default_tz)
            if parsed is None:
                continue
            skew = (parsed.astimezone(dt.timezone.utc) - now_utc).total_seconds()
            if skew > config.max_clock_skew_seconds:
                delta_int = round(skew)
                violations.append(f"{match.group(0)} (+{delta_int}s ahead of clock)")

    if not violations:
        return None

    details = "; ".join(violations[:5])
    return ClockCitationViolation(
        rule_id="clock.future_timestamp",
        reason=(
            f"Future timestamp(s) exceed max_clock_skew_seconds ({config.max_clock_skew_seconds}s): "
            f"{details}. Use the verified current clock or an explicit expiry key "
            "(expires_on, target_eta, deadline, until)."
        ),
        items=tuple(violations),
    )


def check_placeholder_timestamps(
    text: str,
    config: EpistemicConfig,
    *,
    strip_inline: bool = False,
) -> ClockCitationViolation | None:
    """Block placeholder wall-clock strings such as 14:2x or 09:xx outside code fences."""
    if (
        not config.enabled_guards.clock_sanity
        or not config.forbid_placeholder_times
        or not text
    ):
        return None

    cleaned = strip_code_spans(text) if strip_inline else strip_fenced_code_blocks(text)
    matches = [m.group(0) for m in _PLACEHOLDER_TIME_RE.finditer(cleaned)]
    if not matches:
        return None

    unique = tuple(dict.fromkeys(matches))
    return ClockCitationViolation(
        rule_id="clock.placeholder_timestamp",
        reason=(
            f"Placeholder timestamp(s) detected: {', '.join(unique[:6])}. "
            "Query the real clock instead of writing blurred or placeholder times."
        ),
        items=unique,
    )


def _is_ignored_uri(target: str, ignored_schemes: Sequence[str]) -> bool:
    """Return True if target begins with any configured ignored URI scheme."""
    lower = target.strip().lower()
    if not lower:
        return False
    for raw_scheme in ignored_schemes:
        scheme = raw_scheme.strip().lower()
        if not scheme:
            continue
        if scheme.endswith(("://", ":")):
            if lower.startswith(scheme):
                return True
        elif lower.startswith((f"{scheme}://", f"{scheme}:")):
            return True
    return False


def _strip_line_col_suffix(ref: str) -> str:
    """Strip trailing :line or :line:col segments while preserving Windows drive prefixes."""
    base = ref
    while ":" in base:
        left, right = base.rsplit(":", 1)
        if right.isdigit() and len(left) > 1:
            base = left
        else:
            break
    return base


def decode_file_uri(raw_uri: str) -> str | None:
    """Decode a file:// URI (with optional #fragment, ?query, :line[:col]) to a local path string."""
    stripped = raw_uri.strip()
    if not stripped.lower().startswith("file://"):
        return None
    ref = stripped.split("#", 1)[0].split("?", 1)[0].strip()
    parsed = urlsplit(ref)
    clean_path = _strip_line_col_suffix(parsed.path)
    netloc = parsed.netloc
    try:
        if netloc and netloc.lower() != "localhost":
            if len(netloc) == 2 and netloc[0].isalpha() and netloc[1] == ":":
                local = url2pathname(f"/{netloc}{clean_path}")
            else:
                local = url2pathname(f"//{netloc}{clean_path}")
        else:
            local = url2pathname(clean_path)
    except (OSError, ValueError):
        return None
    decoded = _strip_line_col_suffix(local)
    return decoded if decoded else None


def _looks_like_repo_path(
    token: str,
    ignored_schemes: Sequence[str] = DEFAULT_IGNORED_URI_SCHEMES,
) -> bool:
    if not token or any(ch.isspace() for ch in token):
        return False
    if any(ch in token for ch in ("*", "?", "<", ">", "{", "}", "|", "$", "~")):
        return False
    if _is_ignored_uri(token, ignored_schemes):
        return False
    if token.startswith(("-", "#", "/")):
        return False
    # Reject URL-style schemes
    if "://" in token:
        return False
    # Strip optional :line / :line:col or #anchor suffix
    base = token.split("#", 1)[0].split("?", 1)[0]
    while ":" in base:
        left, right = base.rsplit(":", 1)
        if right.isdigit() and len(left) > 1:
            base = left
        else:
            return False
    if not base or base.endswith("/"):
        return False
    ext = Path(base).suffix.lower()
    if "/" in base:
        # Must look like a relative file path (with extension or clean path segments).
        if ext in _KNOWN_FILE_EXTENSIONS:
            return True
        # Require at least one dot in final segment or known filename like LICENSE / Makefile
        final_seg = base.rsplit("/", 1)[-1]
        return final_seg in ("LICENSE", "Makefile", "Dockerfile") or "." in final_seg
    return ext in _KNOWN_FILE_EXTENSIONS


def _resolve_repo_path_exists(
    raw_ref: str,
    cwd: Path,
    doc_dir: Path | None,
    *,
    allow_external_file_uri: bool = False,
) -> bool:
    ref = raw_ref.split("#", 1)[0].split("?", 1)[0].strip()
    if not ref:
        return True
    is_file_uri = ref.lower().startswith("file://")
    if is_file_uri:
        decoded = decode_file_uri(ref)
        if decoded is None:
            return False
        ref = decoded
    else:
        ref = _strip_line_col_suffix(ref)

    if is_file_uri and allow_external_file_uri:
        try:
            ext_path = Path(ref)
            if not ext_path.is_absolute():
                return False
            resolved = ext_path.resolve()
            return resolved.exists()
        except OSError:
            return False

    try:
        root_resolved = cwd.resolve()
    except OSError:
        return True

    candidates: list[Path] = []
    ref_path = Path(ref)
    if ref_path.is_absolute():
        candidates.append(ref_path)
    else:
        if doc_dir is not None:
            candidates.append(doc_dir / ref_path)
        candidates.append(root_resolved / ref_path)

    for cand in candidates:
        try:
            resolved = cand.resolve()
            resolved.relative_to(root_resolved)
            if resolved.exists():
                return True
        except (OSError, ValueError):
            continue
    return False


def check_doc_citations(
    text: str,
    config: EpistemicConfig,
    *,
    cwd: str = "",
    doc_path: str = "",
    is_stop_event: bool = False,
) -> ClockCitationViolation | None:
    """Verify Markdown file links and backticked repo-relative paths resolve under cwd."""
    if (
        not config.enabled_guards.doc_citations
        or not config.check_doc_citations
        or not text
        or not cwd
    ):
        return None

    cwd_path = Path(cwd)
    if not cwd_path.is_dir():
        return None

    cleaned = strip_fenced_code_blocks(strip_thinking_blocks(text))
    sentinel = config.citation_sentinel
    if sentinel:
        masked_for_sentinel = strip_inline_code_spans(cleaned)
        idx = masked_for_sentinel.find(sentinel)
        if idx == -1:
            return None
        scope_text = cleaned[idx + len(sentinel) :]
    else:
        scope_text = cleaned

    doc_dir: Path | None = None
    if doc_path:
        dp = Path(doc_path)
        if not dp.is_absolute():
            dp = cwd_path / dp
        doc_dir = dp.parent

    allow_external = is_stop_event and config.allow_external_existing_file_uris
    missing: list[str] = []
    seen_refs: set[str] = set()

    # 1. Markdown links [label](path)
    for match in _MD_FILE_LINK_RE.finditer(scope_text):
        raw_target = match.group(1).strip()
        if (
            not raw_target
            or raw_target.startswith("#")
            or _is_ignored_uri(raw_target, config.ignored_uri_schemes)
        ):
            continue
        if raw_target in seen_refs:
            continue
        seen_refs.add(raw_target)
        if not _resolve_repo_path_exists(
            raw_target,
            cwd_path,
            doc_dir,
            allow_external_file_uri=allow_external,
        ):
            missing.append(raw_target)

    # 2. Backticked repo-relative paths (checked below sentinel, or across governed docs)
    check_backticks = bool(sentinel) or not is_stop_event
    if check_backticks:
        for match in _BACKTICK_TOKEN_RE.finditer(scope_text):
            token = match.group(1).strip()
            if (
                not _looks_like_repo_path(token, ignored_schemes=config.ignored_uri_schemes)
                or token in seen_refs
            ):
                continue
            seen_refs.add(token)
            if not _resolve_repo_path_exists(
                token,
                cwd_path,
                doc_dir,
                allow_external_file_uri=allow_external,
            ):
                missing.append(token)

    if not missing:
        return None

    return ClockCitationViolation(
        rule_id="citations.missing_path",
        reason=(
            f"Cited path(s) do not exist inside workspace root: {', '.join(missing[:8])}. "
            "Verify every referenced file path exists on disk before citing it."
        ),
        items=tuple(missing),
    )
