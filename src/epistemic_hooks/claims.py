"""Four Stop / SubagentStop epistemic claim verification guards."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

from .config import EpistemicConfig, compile_regex_tuple
from .provenance import EDIT_WRITE_TOOLS, SHELL_COMMAND_TOOLS, extract_write_intents
from .transcript import (
    TranscriptSnapshot,
    strip_fenced_code_blocks,
    strip_inline_code_spans,
    strip_thinking_blocks,
)

_ATTRIBUTION_CLAIM_RE = re.compile(
    r"\b(?:"
    r"the\s+(?:user|owner|author|maintainer|stakeholder|lead|architect)\s+"
    r"(?:explicitly\s+)?(?:said|stated|asked|requested|confirmed|decided|agreed|prefers|preferred|"
    r"wants|wanted|instructed|directed|told\s+us)"
    r"|you\s+(?:previously\s+|explicitly\s+)?(?:said|stated|confirmed|agreed|asked\s+me\s+to|"
    r"told\s+me\s+to|requested\s+that)"
    r"|per\s+(?:the\s+)?(?:user|owner|author)'?s?\s+(?:request|instruction|directive|preference|policy)"
    r"|according\s+to\s+the\s+(?:user|owner|author)"
    r")\b",
    re.IGNORECASE,
)

_VERBATIM_QUOTE_RE = re.compile(
    r'"([^"\n]{12,})"|\u201c([^\u201d\n]{12,})\u201d'
)

_UNREACHABLE_CLAIM_RE = re.compile(
    r"\b(?:"
    r"unreachable"
    r"|cannot\s+reach"
    r"|can't\s+reach"
    r"|no\s+route\s+to"
    r"|route\s+(?:is\s+)?(?:blocked|unavailable|unreachable)"
    r"|endpoint\s+(?:is\s+)?(?:unreachable|inaccessible)"
    r"|dead[\s-]?end\s+(?:route|path)"
    r"|no\s+viable\s+(?:route|path)"
    r")\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ClaimViolation:
    """Single Stop-time epistemic claim guard violation."""

    rule_id: str
    reason: str
    matched_text: str = ""


def _is_governed_shell_write(
    tool_name: str,
    serialized_args: str,
    config: EpistemicConfig,
) -> bool:
    short_name = tool_name.split(":")[-1].split(".")[-1]
    effective_name = tool_name if tool_name in SHELL_COMMAND_TOOLS else short_name
    if effective_name not in SHELL_COMMAND_TOOLS or not serialized_args:
        return False
    args_dict: dict[str, object]
    try:
        parsed = json.loads(serialized_args)
        args_dict = parsed if isinstance(parsed, dict) else {"command": serialized_args}
    except ValueError:
        args_dict = {"command": serialized_args}
    return bool(extract_write_intents(effective_name, args_dict, config))


def turn_has_query_evidence(
    snapshot: TranscriptSnapshot,
    config: EpistemicConfig,
) -> bool:
    """Return True if current_turn_tool_calls contains a matching query tool or command."""
    if not snapshot.current_turn_tool_calls:
        return False

    query_tools = set(config.query_tool_names)
    cmd_patterns = compile_regex_tuple(config.query_command_patterns, re.IGNORECASE)

    for tool_name, serialized_args in snapshot.current_turn_tool_calls:
        short_name = tool_name.split(":")[-1].split(".")[-1]
        if tool_name in EDIT_WRITE_TOOLS or short_name in EDIT_WRITE_TOOLS:
            continue
        if _is_governed_shell_write(tool_name, serialized_args, config):
            continue
        if tool_name in query_tools or short_name in query_tools:
            return True
        if serialized_args and any(rx.search(serialized_args) for rx in cmd_patterns):
            return True
    return False


def text_has_source_citation(
    fenced_stripped_text: str,
    config: EpistemicConfig,
) -> bool:
    """Return True if fenced-stripped text cites a concrete source artifact."""
    citation_patterns = compile_regex_tuple(config.source_citation_patterns, re.IGNORECASE)
    return any(rx.search(fenced_stripped_text) for rx in citation_patterns)


def text_has_verbatim_quote(prose_text: str, min_chars: int = 12) -> bool:
    """Return True if text contains a verbatim straight or curly quote of >= min_chars."""
    for match in _VERBATIM_QUOTE_RE.finditer(prose_text):
        inner = match.group(1) if match.group(1) is not None else (match.group(2) or "")
        if len(inner.strip()) >= min_chars:
            return True
    return False


def evaluate_stop_claims(
    assistant_text: str,
    snapshot: TranscriptSnapshot,
    config: EpistemicConfig,
    *,
    turn_flags: frozenset[str] = frozenset(),
) -> tuple[ClaimViolation, ...]:
    """Evaluate all four Stop / SubagentStop epistemic claim guards."""
    fenced_stripped = strip_fenced_code_blocks(strip_thinking_blocks(assistant_text))
    if not fenced_stripped.strip():
        return ()

    prose_text = strip_inline_code_spans(fenced_stripped)
    allow_unqueried = "allow-unqueried" in turn_flags
    has_query: bool | None = None

    def _queried() -> bool:
        nonlocal has_query
        if has_query is None:
            has_query = turn_has_query_evidence(snapshot, config)
        return has_query

    violations: list[ClaimViolation] = []

    # 1. claims.unqueried_absence
    if (
        config.enabled_guards.absence_claims
        and not allow_unqueried
        and config.absence_claim_patterns
    ):
        absence_rxs = compile_regex_tuple(config.absence_claim_patterns, re.IGNORECASE)
        for rx in absence_rxs:
            match = rx.search(prose_text)
            if match is not None:
                if not _queried():
                    violations.append(
                        ClaimViolation(
                            rule_id="claims.unqueried_absence",
                            reason=(
                                f"Absence claim ({match.group(0)!r}) made without running a "
                                "query tool or command in the current turn. Query the primary "
                                "dataset/files first, or pass [allow-unqueried]."
                            ),
                            matched_text=match.group(0),
                        )
                    )
                break

    # 2. claims.unqueried_recall
    if (
        config.enabled_guards.empirical_recall
        and not allow_unqueried
        and config.empirical_recall_patterns
    ):
        recall_rxs = compile_regex_tuple(config.empirical_recall_patterns, re.IGNORECASE)
        for rx in recall_rxs:
            match = rx.search(prose_text)
            if match is not None:
                if not _queried() and not text_has_source_citation(fenced_stripped, config):
                    violations.append(
                        ClaimViolation(
                            rule_id="claims.unqueried_recall",
                            reason=(
                                f"Empirical recall claim ({match.group(0)!r}) made without "
                                "a current-turn query or concrete source file citation. Query "
                                "the primary source or cite the file path first."
                            ),
                            matched_text=match.group(0),
                        )
                    )
                break

    # 3. claims.unquoted_attribution
    if (
        config.enabled_guards.attribution_quotes
        and config.require_owner_quotes_on_attribution
    ):
        attr_match = _ATTRIBUTION_CLAIM_RE.search(prose_text)
        if attr_match is not None and not text_has_verbatim_quote(prose_text, min_chars=12):
            violations.append(
                ClaimViolation(
                    rule_id="claims.unquoted_attribution",
                    reason=(
                        f"Attribution claim ({attr_match.group(0)!r}) lacks a verbatim quote "
                        "of at least 12 characters (\"...\" or curly quotes). Quote the exact "
                        "source wording instead of paraphrasing."
                    ),
                    matched_text=attr_match.group(0),
                )
            )

    # 4. claims.unreachable_without_routes
    heading = config.routes_ledger_heading.strip()
    if config.enabled_guards.unreachable_routes and heading:
        unreach_match = _UNREACHABLE_CLAIM_RE.search(prose_text)
        if unreach_match is not None and heading.lower() not in fenced_stripped.lower():
            violations.append(
                ClaimViolation(
                    rule_id="claims.unreachable_without_routes",
                    reason=(
                        f"Unreachable-route claim ({unreach_match.group(0)!r}) must cite the "
                        f"configured routes ledger heading ({heading!r})."
                    ),
                    matched_text=unreach_match.group(0),
                )
            )

    return tuple(violations)
