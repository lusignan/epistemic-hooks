"""Numeric provenance verification for governed documentation writes (PreToolUse)."""
from __future__ import annotations

import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import EpistemicConfig, matches_governed_doc
from .transcript import TranscriptSnapshot, strip_fenced_code_blocks

EDIT_WRITE_TOOLS: frozenset[str] = frozenset(
    {
        "Edit",
        "MultiEdit",
        "Write",
        "edit_file",
        "write_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
    }
)

SHELL_COMMAND_TOOLS: frozenset[str] = frozenset(
    {
        "Bash",
        "run_command",
        "execute_command",
    }
)

_ISO_DATE_TIME_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?\b"
)
_SEMVER_RE = re.compile(r"\bv?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\b")
_GIT_RANGE_RE = re.compile(r"\b[0-9a-fA-F]{7,40}\.{2,3}[0-9a-fA-F]{7,40}\b")
_SECTION_LINE_PREFIX_RE = re.compile(
    r"(?m)^[ \t]*(?:#{1,6}[ \t]+)?\d+\.\d+(?:\.\d+)*\.?(?=[ \t]+\S)"
)
_INLINE_SECTION_REF_RE = re.compile(
    r"\b(?:Section|Sec\.?|Chapter|Table|Figure|Fig\.?|Step|Part|Appendix)\s+\d+\.\d+(?:\.\d+)*\b",
    re.IGNORECASE,
)
_SECTION_SYMBOL_REF_RE = re.compile(r"§\s*\d+\.\d+(?:\.\d+)*\b")
_MD_LINK_URL_RE = re.compile(r"\]\([^)\n]+\)")

DECIMAL_FIGURE_RE = re.compile(
    r"(?<![\w.:/-])-?(?:\d{1,3}(?:,\d{3})+|\d+)\.\d+(?![\w:/-]|\.\d|\d)"
)

_HEREDOC_RE = re.compile(
    r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?[^\n]*\n(.*?)\n[ \t]*\1\b",
    re.DOTALL,
)
_SHELL_REDIRECT_RE = re.compile(
    r"(?:^|[ \t;&|])(?:1)?>>?[ \t]*['\"]?([^\s'\"|;&>]+)['\"]?"
)
_SHELL_TEE_RE = re.compile(
    r"(?:^|[ \t;&|])tee(?:\s+-[a-zA-Z]+)*\s+['\"]?([^\s'\"|;&>]+)['\"]?"
)


@dataclass(frozen=True)
class DocumentWriteIntent:
    """Extracted target document path and newly added text from a PreToolUse tool call."""

    target_path: str
    added_text: str
    old_text: str
    full_candidate_text: str
    is_shell_write: bool = False


@dataclass(frozen=True)
class ProvenanceResult:
    """Outcome of checking newly written numeric figures against transcript evidence."""

    action: str  # "allow" | "advise" | "deny"
    rule_id: str
    target_path: str
    unverified_figures: tuple[str, ...]
    reason: str


def _first_str(mapping: Mapping[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        val = mapping.get(key)
        if isinstance(val, str) and val:
            return val
    return ""


def _diff_added_lines(old_text: str, new_text: str) -> str:
    if not old_text:
        return new_text
    old_lines = set(old_text.splitlines())
    added = [line for line in new_text.splitlines() if line not in old_lines]
    return "\n".join(added)


def _extract_shell_write_intents(
    command: str,
    config: EpistemicConfig,
    cwd: str,
) -> list[DocumentWriteIntent]:
    targets: list[str] = []
    for rx in (_SHELL_REDIRECT_RE, _SHELL_TEE_RE):
        for match in rx.finditer(command):
            candidate = match.group(1).strip()
            if candidate and candidate not in targets and not candidate.startswith("/dev/"):
                targets.append(candidate)

    governed_targets = [
        t for t in targets if matches_governed_doc(t, config.governed_doc_globs, cwd=cwd)
    ]
    if not governed_targets:
        return []

    heredoc_bodies = [m.group(2) for m in _HEREDOC_RE.finditer(command)]
    if heredoc_bodies:
        payload_text = "\n".join(heredoc_bodies)
    else:
        # Extract quoted string literals passed to echo/printf, or fall back to full command.
        quoted_parts: list[str] = []
        try:
            tokens = shlex.split(command)
            for idx, tok in enumerate(tokens):
                if tok in ("echo", "printf") and idx + 1 < len(tokens):
                    quoted_parts.append(" ".join(tokens[idx + 1 :]))
        except ValueError:
            pass
        payload_text = "\n".join(quoted_parts) if quoted_parts else command

    return [
        DocumentWriteIntent(
            target_path=target,
            added_text=payload_text,
            old_text="",
            full_candidate_text=payload_text,
            is_shell_write=True,
        )
        for target in governed_targets
    ]


def extract_write_intents(
    tool_name: str,
    tool_args: Mapping[str, Any],
    config: EpistemicConfig,
    cwd: str = "",
) -> list[DocumentWriteIntent]:
    """Extract governed-document write intents from edit/write or shell tool calls."""
    if tool_name in SHELL_COMMAND_TOOLS:
        cmd = _first_str(tool_args, ("command", "CommandLine", "cmd"))
        if not cmd:
            return []
        return _extract_shell_write_intents(cmd, config, cwd=cwd)

    if tool_name not in EDIT_WRITE_TOOLS:
        return []

    target_path = _first_str(tool_args, ("file_path", "Path", "TargetFile", "path"))
    if not target_path or not matches_governed_doc(target_path, config.governed_doc_globs, cwd=cwd):
        return []

    if tool_name in ("Write", "write_file", "write_to_file"):
        content = _first_str(tool_args, ("content", "Content", "CodeContent"))
        existing = _read_existing_file(target_path, cwd=cwd)
        added = _diff_added_lines(existing, content) if existing else content
        return [
            DocumentWriteIntent(
                target_path=target_path,
                added_text=added,
                old_text=existing,
                full_candidate_text=content,
            )
        ]

    if tool_name in ("Edit", "edit_file", "replace_file_content"):
        old_str = _first_str(tool_args, ("old_string", "Target", "TargetContent"))
        new_str = _first_str(tool_args, ("new_string", "Replacement", "ReplacementContent"))
        existing = _read_existing_file(target_path, cwd=cwd)
        full_candidate = existing.replace(old_str, new_str, 1) if (existing and old_str) else new_str
        return [
            DocumentWriteIntent(
                target_path=target_path,
                added_text=_diff_added_lines(old_str, new_str),
                old_text=old_str,
                full_candidate_text=full_candidate,
            )
        ]

    if tool_name in ("MultiEdit", "multi_replace_file_content"):
        chunks = tool_args.get("edits")
        if not isinstance(chunks, list):
            chunks = tool_args.get("ReplacementChunks")
        if not isinstance(chunks, list):
            return []
        existing = _read_existing_file(target_path, cwd=cwd)
        full_candidate = existing
        old_parts: list[str] = []
        added_parts: list[str] = []
        for chunk in chunks:
            if not isinstance(chunk, Mapping):
                continue
            old_c = _first_str(chunk, ("old_string", "Target", "TargetContent"))
            new_c = _first_str(chunk, ("new_string", "Replacement", "ReplacementContent"))
            old_parts.append(old_c)
            added_parts.append(_diff_added_lines(old_c, new_c))
            if full_candidate and old_c:
                full_candidate = full_candidate.replace(old_c, new_c, 1)
            elif not full_candidate:
                full_candidate = new_c
        return [
            DocumentWriteIntent(
                target_path=target_path,
                added_text="\n".join(p for p in added_parts if p),
                old_text="\n".join(p for p in old_parts if p),
                full_candidate_text=full_candidate,
            )
        ]

    return []


def _read_existing_file(target_path: str, cwd: str = "") -> str:
    p = Path(target_path)
    if not p.is_absolute() and cwd:
        p = Path(cwd) / p
    try:
        if p.is_file():
            return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return ""


def _scrub_non_empirical_numbers(text: str) -> str:
    cleaned = strip_fenced_code_blocks(text)
    cleaned = _MD_LINK_URL_RE.sub("]()", cleaned)
    cleaned = _ISO_DATE_TIME_RE.sub(" ", cleaned)
    cleaned = _SEMVER_RE.sub(" ", cleaned)
    cleaned = _GIT_RANGE_RE.sub(" ", cleaned)
    cleaned = _SECTION_LINE_PREFIX_RE.sub(" ", cleaned)
    cleaned = _INLINE_SECTION_REF_RE.sub(" ", cleaned)
    cleaned = _SECTION_SYMBOL_REF_RE.sub(" ", cleaned)
    return cleaned


def extract_decimal_figures(text: str) -> tuple[str, ...]:
    """Extract deduplicated decimal figures outside code fences, dates, semver, and headings."""
    cleaned = _scrub_non_empirical_numbers(text)
    seen: set[str] = set()
    ordered: list[str] = []
    for match in DECIMAL_FIGURE_RE.finditer(cleaned):
        fig = match.group(0)
        if fig not in seen:
            seen.add(fig)
            ordered.append(fig)
    return tuple(ordered)


def _figure_variants(figure: str) -> tuple[str, ...]:
    raw = figure.replace(",", "")
    unsigned_raw = raw.lstrip("-")
    unsigned_exact = figure.lstrip("-")
    variants: list[str] = [figure, raw, unsigned_exact, unsigned_raw]

    # Also build comma-formatted variant if integer portion >= 1,000.
    if "." in unsigned_raw:
        int_str, frac_str = unsigned_raw.split(".", 1)
        if int_str.isdigit() and len(int_str) >= 4:
            comma_unsigned = f"{int(int_str):,}.{frac_str}"
            variants.append(comma_unsigned)
            if raw.startswith("-"):
                variants.append(f"-{comma_unsigned}")

    dedup: list[str] = []
    seen: set[str] = set()
    for item in variants:
        if item and item not in seen:
            seen.add(item)
            dedup.append(item)
    return tuple(dedup)


def _contains_figure_with_boundary(haystack: str, needle: str) -> bool:
    """Fast substring check with digit and decimal-point boundary validation."""
    if not haystack or not needle:
        return False
    start = 0
    nlen = len(needle)
    hlen = len(haystack)
    while True:
        idx = haystack.find(needle, start)
        if idx == -1:
            return False
        before_ok = idx == 0 or (
            not haystack[idx - 1].isdigit() and haystack[idx - 1] != "."
        )
        end = idx + nlen
        after_ok = end == hlen or (
            not haystack[end].isdigit()
            and not (haystack[end] == "." and end + 1 < hlen and haystack[end + 1].isdigit())
        )
        if before_ok and after_ok:
            return True
        start = idx + 1


def figure_in_evidence(figure: str, snapshot: TranscriptSnapshot) -> bool:
    """Return True if any canonical representation of figure appears in tool evidence."""
    haystack = snapshot.evidence_joined
    if not haystack and snapshot.evidence_blobs:
        haystack = "\n".join(snapshot.evidence_blobs)
    if not haystack:
        return False
    return any(_contains_figure_with_boundary(haystack, variant) for variant in _figure_variants(figure))


def check_numeric_provenance(
    intent: DocumentWriteIntent,
    snapshot: TranscriptSnapshot,
    config: EpistemicConfig,
    *,
    cwd: str = "",
    allow_derived_figures: bool = False,
) -> ProvenanceResult:
    """Verify newly added decimal figures in a governed doc exist in tool evidence."""
    if (
        not config.enabled_guards.numeric_provenance
        or config.provenance_mode == "off"
        or allow_derived_figures
    ):
        return ProvenanceResult(
            action="allow",
            rule_id="",
            target_path=intent.target_path,
            unverified_figures=(),
            reason="",
        )

    new_figures = extract_decimal_figures(intent.added_text)
    if not new_figures:
        return ProvenanceResult(
            action="allow",
            rule_id="",
            target_path=intent.target_path,
            unverified_figures=(),
            reason="",
        )

    # Subtract figures already present in old_text or the existing file on disk.
    exempt_variants: set[str] = set()
    if intent.old_text:
        for fig in extract_decimal_figures(intent.old_text):
            exempt_variants.update(_figure_variants(fig))
    existing_disk = _read_existing_file(intent.target_path, cwd=cwd)
    if existing_disk:
        for fig in extract_decimal_figures(existing_disk):
            exempt_variants.update(_figure_variants(fig))

    unverified: list[str] = []
    for fig in new_figures:
        if any(v in exempt_variants for v in _figure_variants(fig)):
            continue
        if not figure_in_evidence(fig, snapshot):
            unverified.append(fig)

    if not unverified:
        return ProvenanceResult(
            action="allow",
            rule_id="",
            target_path=intent.target_path,
            unverified_figures=(),
            reason="",
        )

    sample = ", ".join(unverified[:8])
    extra = f" (+{len(unverified) - 8} more)" if len(unverified) > 8 else ""
    if config.provenance_mode == "strict":
        reason = (
            f"Unverified decimal figure(s) in {intent.target_path}: {sample}{extra}. "
            "Emit the exact number from a tool query/output in this session before writing "
            "governed docs, or pass [allow-derived-figures] for derived calculations."
        )
        return ProvenanceResult(
            action="deny",
            rule_id="provenance.unverified_figure",
            target_path=intent.target_path,
            unverified_figures=tuple(unverified),
            reason=reason,
        )

    reason = (
        f"Advisory: decimal figure(s) not observed in scanned tool outputs for "
        f"{intent.target_path}: {sample}{extra}. Verify against primary tool output."
    )
    return ProvenanceResult(
        action="advise",
        rule_id="provenance.unverified_figure",
        target_path=intent.target_path,
        unverified_figures=tuple(unverified),
        reason=reason,
    )
