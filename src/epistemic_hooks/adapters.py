"""Multi-harness wire protocol adapter for Google Antigravity and Claude Code."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .claims import evaluate_stop_claims
from .clock import (
    check_doc_citations,
    check_future_timestamps,
    check_placeholder_timestamps,
)
from .config import EpistemicConfig, load_config, matches_governed_doc
from .provenance import SHELL_COMMAND_TOOLS, check_numeric_provenance, extract_write_intents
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

_TURN_FLAG_RE = re.compile(
    r"\[(bypass-epistemic|allow-derived-figures|allow-unqueried)\]",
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
    """Classify a hook payload as 'antigravity' or 'claude-code' in O(1)."""
    if override in ("antigravity", "claude-code"):
        return override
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
    if harness == "claude-code" or event == "PostToolUse":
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
    if event == "PostToolUse":
        return {}

    if event in ("Stop", "SubagentStop"):
        if action in ("block", "deny"):
            if harness == "claude-code":
                return {"decision": "block", "reason": reason}
            return {"decision": "continue", "reason": reason}
        return {} if harness == "claude-code" else {"decision": "allow"}

    # PreToolUse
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
    raw = payload.get("hookEventName") or payload.get("hook_event_name")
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
    if harness == "claude-code" or "tool_name" in payload:
        name = str(payload.get("tool_name") or "").strip()
        raw_input = payload.get("tool_input")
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

    if harness == "claude-code":
        val = payload.get("transcript_path") or payload.get("transcriptPath")
    else:
        val = payload.get("transcriptPath") or payload.get("transcript_path")
    return str(val).strip() if isinstance(val, str) else ""


def evaluate_payload(
    payload: Mapping[str, Any],
    cfg: EpistemicConfig | None = None,
    *,
    harness_override: str = "auto",
    event_override: str = "",
    cwd_override: str = "",
    now: dt.datetime | None = None,
) -> HookDecision:
    """Evaluate a PreToolUse, Stop, SubagentStop, or PostToolUse payload across harnesses."""
    harness = detect_harness(payload, override=harness_override)
    event = _extract_event_name(payload, event_override=event_override)

    cwd, workspaces = _extract_workspace_context(payload)
    if cwd_override:
        cwd = cwd_override

    conf = cfg if cfg is not None else load_config(cwd=cwd, workspace_paths=workspaces)

    if event == "PostToolUse":
        return HookDecision(
            harness=harness,
            event=event,
            action="allow",
            rule_ids=(),
            reason="",
            response={},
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

    if event == "PreToolUse":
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
                if harness == "claude-code"
                else "agentTranscriptPath"
            )
        else:
            key_name = "transcript_path" if harness == "claude-code" else "transcriptPath"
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
            turn_flags=tuple(sorted(payload_flags)),
        )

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
