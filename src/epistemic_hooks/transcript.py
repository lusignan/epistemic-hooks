"""Cross-harness JSONL transcript reader, hydration, and Markdown code-span helpers."""
from __future__ import annotations

import json
import os
import re
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_BG_TASK_DONE_RE = re.compile(
    r"^\s*Task\s+id\b.*\bfinished\s+with\s+result\b",
    re.IGNORECASE | re.DOTALL,
)
_FENCE_OPEN_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})")
_INLINE_CODE_RE = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)")
_THINKING_TAG_NAMES: tuple[str, ...] = (
    "thinking",
    "thought",
    "thoughts",
    "antThinking",
    "antml:thinking",
    "redacted_thinking",
)
_THINKING_TAG_PATTERN = "|".join(re.escape(tag) for tag in _THINKING_TAG_NAMES)
_THINKING_BLOCK_RE = re.compile(
    rf"<({_THINKING_TAG_PATTERN})\b[^>]*>.*?</\1>",
    re.IGNORECASE | re.DOTALL,
)
_THINKING_OPEN_RE = re.compile(
    rf"<({_THINKING_TAG_PATTERN})\b[^>]*>",
    re.IGNORECASE,
)
_THINKING_CLOSE_RES: dict[str, re.Pattern[str]] = {
    tag.lower(): re.compile(rf"</{re.escape(tag)}>", re.IGNORECASE)
    for tag in _THINKING_TAG_NAMES
}
_EXCLUDED_THINKING_KEYS: frozenset[str] = frozenset(
    {"thinking", "thought", "thoughts", "reasoning", "reasoning_content"}
)
_EXCLUDED_THINKING_BLOCK_TYPES: frozenset[str] = frozenset(
    {"thinking", "redacted_thinking", "thought", "reasoning"}
)

_ANTIGRAVITY_ROW_TYPES: frozenset[str] = frozenset(
    {
        "USER_INPUT",
        "PLANNER_RESPONSE",
        "TOOL_RESULT",
        "TOOL_CALL",
        "SYSTEM_MESSAGE",
        "CHECKPOINT",
        "GENERIC",
    }
)

_WRITE_TOOL_NAMES: frozenset[str] = frozenset(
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

_SHELL_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "Bash",
        "run_command",
        "execute_command",
        "run_shell_command",
    }
)

_WRITE_TARGET_ARG_KEYS: tuple[str, ...] = ("file_path", "Path", "TargetFile", "path")

_CACHE_MAX_ENTRIES = 8
_CacheKey = tuple[str, int, int, int, int, int, int]
_SNAPSHOT_CACHE: OrderedDict[_CacheKey, TranscriptSnapshot] = OrderedDict()
_CACHE_CLEAR_HOOKS: list[Callable[[], None]] = []


@dataclass(frozen=True)
class NormalizedTurn:
    """Single normalized row extracted from an Antigravity or Claude Code transcript."""

    index: int
    role: str
    text: str
    tool_calls: tuple[tuple[str, str], ...] = ()
    evidence: tuple[str, ...] = ()
    step_index: int | None = None


@dataclass(frozen=True)
class ToolEvidence:
    """Single tool-result output paired with its originating tool name and shell command."""

    output: str
    tool_name: str = ""
    command: str = ""


@dataclass(frozen=True)
class TranscriptSnapshot:
    """Immutable view of scanned tool evidence and current-turn assistant/tool activity."""

    path: str
    evidence_blobs: tuple[str, ...]
    current_turn_assistant_texts: tuple[str, ...]
    current_turn_tool_calls: tuple[tuple[str, str], ...]
    latest_user_input: str = ""
    turns: tuple[NormalizedTurn, ...] = ()
    hydrated_steps: tuple[int, ...] = ()
    evidence_joined: str = ""
    unreadable_reason: str = ""
    write_targets: tuple[str, ...] = ()
    evidence_entries: tuple[ToolEvidence, ...] = ()

    @property
    def unreadable(self) -> bool:
        return bool(self.unreadable_reason)

    @property
    def read_error(self) -> str:
        return self.unreadable_reason

    @classmethod
    def empty(
        cls,
        path: str = "",
        *,
        unreadable_reason: str = "",
    ) -> TranscriptSnapshot:
        return cls(
            path=path,
            evidence_blobs=(),
            current_turn_assistant_texts=(),
            current_turn_tool_calls=(),
            latest_user_input="",
            turns=(),
            hydrated_steps=(),
            evidence_joined="",
            unreadable_reason=unreadable_reason,
            write_targets=(),
            evidence_entries=(),
        )

    def with_last_assistant_message(self, message: str) -> TranscriptSnapshot:
        """Append last_assistant_message if non-empty and not already captured."""
        cleaned = strip_thinking_blocks(message)
        trimmed = cleaned.strip()
        if not trimmed:
            return self
        for existing in self.current_turn_assistant_texts:
            if existing.strip() == trimmed:
                return self
        return TranscriptSnapshot(
            path=self.path,
            evidence_blobs=self.evidence_blobs,
            current_turn_assistant_texts=(*self.current_turn_assistant_texts, cleaned),
            current_turn_tool_calls=self.current_turn_tool_calls,
            latest_user_input=self.latest_user_input,
            turns=self.turns,
            hydrated_steps=self.hydrated_steps,
            evidence_joined=self.evidence_joined,
            unreadable_reason=self.unreadable_reason,
            write_targets=self.write_targets,
            evidence_entries=self.evidence_entries,
        )


def register_transcript_cache_clear_hook(hook: Callable[[], None]) -> None:
    """Register a callback invoked whenever clear_transcript_cache() runs."""
    if hook not in _CACHE_CLEAR_HOOKS:
        _CACHE_CLEAR_HOOKS.append(hook)


def clear_transcript_cache() -> None:
    """Clear the 8-entry in-process transcript snapshot cache."""
    _SNAPSHOT_CACHE.clear()
    for hook in _CACHE_CLEAR_HOOKS:
        hook()


def strip_thinking_blocks(text: str) -> str:
    """Remove XML-style thinking blocks outside fenced code blocks while preserving line numbers."""
    if "<" not in text:
        return text
    if "```" not in text and "~~~" not in text:
        return _THINKING_BLOCK_RE.sub(lambda m: "\n" * m.group(0).count("\n"), text)

    parts: list[str] = []
    pos = 0
    n = len(text)

    while pos < n:
        nl = text.find("\n", pos)
        line_end = n if nl == -1 else nl + 1
        at_line_start = pos == 0 or text[pos - 1] == "\n"

        if at_line_start:
            raw_line = text[pos:line_end].rstrip("\r\n")
            fence_match = _FENCE_OPEN_RE.match(raw_line)
            if fence_match:
                marker = fence_match.group(1)
                fence_char = marker[0]
                fence_len = len(marker)
                parts.append(text[pos:line_end])
                pos = line_end
                while pos < n:
                    nl_inner = text.find("\n", pos)
                    inner_end = n if nl_inner == -1 else nl_inner + 1
                    parts.append(text[pos:inner_end])
                    stripped = text[pos:inner_end].rstrip("\r\n").strip()
                    pos = inner_end
                    if len(stripped) >= fence_len and all(ch == fence_char for ch in stripped):
                        break
                continue

        open_match = _THINKING_OPEN_RE.search(text, pos, line_end)
        if open_match is None:
            parts.append(text[pos:line_end])
            pos = line_end
            continue

        close_re = _THINKING_CLOSE_RES[open_match.group(1).lower()]
        close_match = close_re.search(text, open_match.end())
        if close_match is None:
            parts.append(text[pos : open_match.end()])
            pos = open_match.end()
            continue

        if open_match.start() > pos:
            parts.append(text[pos : open_match.start()])
        newline_count = text.count("\n", open_match.start(), close_match.end())
        if newline_count:
            parts.append("\n" * newline_count)
        pos = close_match.end()

    return "".join(parts)


def strip_fenced_code_blocks(text: str) -> str:
    """Blank lines inside Markdown fenced code blocks while preserving line count."""
    if "```" not in text and "~~~" not in text:
        return text
    out_lines: list[str] = []
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        if not fence_char:
            match = _FENCE_OPEN_RE.match(line)
            if match:
                marker = match.group(1)
                fence_char = marker[0]
                fence_len = len(marker)
                out_lines.append("")
            else:
                out_lines.append(line)
        else:
            stripped = line.strip()
            if (
                len(stripped) >= fence_len
                and all(ch == fence_char for ch in stripped)
            ):
                fence_char = ""
                fence_len = 0
            out_lines.append("")
    suffix = "\n" if text.endswith("\n") else ""
    return "\n".join(out_lines) + suffix


def strip_inline_code_spans(
    text: str,
    *,
    keep: Callable[[str], bool] | None = None,
) -> str:
    """Replace inline Markdown backtick code spans with spaces of equal length unless kept."""
    if "`" not in text:
        return text
    if keep is None:
        return _INLINE_CODE_RE.sub(lambda m: " " * len(m.group(0)), text)

    def _replace(match: re.Match[str]) -> str:
        if keep(match.group(2)):
            return match.group(0)
        return " " * len(match.group(0))

    return _INLINE_CODE_RE.sub(_replace, text)


def strip_code_spans(text: str) -> str:
    """Strip thinking blocks, fenced code blocks, and inline code spans."""
    return strip_inline_code_spans(strip_fenced_code_blocks(strip_thinking_blocks(text)))


def _serialize_value(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, str):
        return val
    try:
        return json.dumps(val, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError):
        return str(val)


def _extract_text_fragments(val: Any, exclude_keys: frozenset[str] = frozenset()) -> list[str]:
    out: list[str] = []
    if val is None:
        return out
    if isinstance(val, str):
        if val:
            out.append(val)
        return out
    if isinstance(val, list):
        for item in val:
            out.extend(_extract_text_fragments(item, exclude_keys=exclude_keys))
        return out
    if isinstance(val, dict):
        btype = str(val.get("type") or "").lower()
        if btype in _EXCLUDED_THINKING_BLOCK_TYPES or val.get("thought") is True:
            return out
        for key, subval in val.items():
            if key in exclude_keys or key in _EXCLUDED_THINKING_KEYS:
                continue
            if key in ("text", "content", "output", "result", "stdout", "stderr", "response", "message"):
                out.extend(_extract_text_fragments(subval, exclude_keys=exclude_keys))
        return out
    return out


def _extract_antigravity_tool_calls_with_ids(row: dict[str, Any]) -> list[tuple[str, str, str]]:
    calls: list[tuple[str, str, str]] = []
    raw_calls = row.get("tool_calls")
    if not isinstance(raw_calls, list):
        raw_calls = row.get("toolCalls")
    if isinstance(raw_calls, list):
        for item in raw_calls:
            if not isinstance(item, dict):
                continue
            call_id = str(item.get("id") or item.get("call_id") or item.get("tool_call_id") or "").strip()
            fn = item.get("function")
            if isinstance(fn, dict):
                name = str(fn.get("name") or item.get("name") or "").strip()
                args = fn.get("arguments", item.get("args", item.get("arguments", item.get("input"))))
            else:
                name = str(item.get("name") or item.get("tool_name") or "").strip()
                args = item.get("args", item.get("arguments", item.get("input")))
            if name:
                calls.append((call_id, name, _serialize_value(args)))
    elif row.get("type") == "TOOL_CALL":
        call_id = str(row.get("id") or row.get("call_id") or row.get("tool_call_id") or "").strip()
        name = str(row.get("name") or row.get("tool_name") or "").strip()
        args = row.get("args", row.get("arguments", row.get("input", row.get("content"))))
        if name:
            calls.append((call_id, name, _serialize_value(args)))
    return calls


def _extract_antigravity_tool_calls(row: dict[str, Any]) -> list[tuple[str, str]]:
    return [(name, sargs) for _, name, sargs in _extract_antigravity_tool_calls_with_ids(row)]


def _extract_command_from_args(tool_name: str, serialized_args: str) -> str:
    if not serialized_args:
        return ""
    short_name = tool_name.strip().split(":")[-1].split(".")[-1]
    is_shell = tool_name.strip() in _SHELL_TOOL_NAMES or short_name in _SHELL_TOOL_NAMES
    try:
        parsed: Any = json.loads(serialized_args)
    except ValueError:
        return serialized_args if is_shell else ""
    if isinstance(parsed, str):
        try:
            parsed = json.loads(parsed)
        except ValueError:
            return parsed if is_shell else ""
    if isinstance(parsed, dict):
        for key in ("command", "CommandLine", "cmd"):
            val = parsed.get(key)
            if isinstance(val, str) and val.strip():
                return val
    return ""


def _read_tail_jsonl(path: Path, scan_bytes: int, max_rows: int) -> tuple[list[dict[str, Any]], str]:
    try:
        with path.open("rb") as fh:
            st = os.fstat(fh.fileno())
            if st.st_size > scan_bytes:
                fh.seek(st.st_size - scan_bytes)
                fh.readline()
            raw_bytes = fh.read()
    except OSError as exc:
        return [], f"Failed to read transcript file: {exc}"

    raw_lines = [ln for ln in raw_bytes.splitlines() if ln.strip()]
    if len(raw_lines) > max_rows:
        raw_lines = raw_lines[-max_rows:]

    rows: list[dict[str, Any]] = []
    for raw_line in raw_lines:
        try:
            decoded = raw_line.decode("utf-8", errors="replace")
            obj = json.loads(decoded)
        except ValueError:
            continue
        if isinstance(obj, dict):
            rows.append(obj)

    if raw_lines and not rows:
        return [], "Transcript file contains non-empty lines but zero valid JSON object rows."
    return rows, ""


def _hydrate_antigravity_rows(
    rows: list[dict[str, Any]],
    full_path: Path,
) -> tuple[list[dict[str, Any]], tuple[int, ...]]:
    needed_steps: set[int] = set()
    for row in rows:
        trunc = row.get("truncated_fields")
        step_idx = row.get("step_index")
        if (
            isinstance(trunc, list)
            and len(trunc) > 0
            and isinstance(step_idx, int)
            and not isinstance(step_idx, bool)
        ):
            needed_steps.add(step_idx)

    if not needed_steps or not full_path.is_file():
        return rows, ()

    hydrated_by_step: dict[int, dict[str, Any]] = {}
    try:
        with full_path.open("rb") as fh:
            for raw_line in fh:
                if not raw_line.strip():
                    continue
                if b"step_index" not in raw_line:
                    continue
                try:
                    obj = json.loads(raw_line.decode("utf-8", errors="replace"))
                except ValueError:
                    continue
                if not isinstance(obj, dict):
                    continue
                sidx = obj.get("step_index")
                if isinstance(sidx, int) and not isinstance(sidx, bool) and sidx in needed_steps:
                    hydrated_by_step[sidx] = obj
                    if len(hydrated_by_step) == len(needed_steps):
                        break
    except OSError:
        return rows, ()

    if not hydrated_by_step:
        return rows, ()

    merged: list[dict[str, Any]] = []
    hydrated_order: list[int] = []
    for row in rows:
        sidx = row.get("step_index")
        if isinstance(sidx, int) and not isinstance(sidx, bool) and sidx in hydrated_by_step:
            merged.append(hydrated_by_step[sidx])
            hydrated_order.append(sidx)
        else:
            merged.append(row)
    return merged, tuple(hydrated_order)


def _is_antigravity_row(row: dict[str, Any]) -> bool:
    rtype = row.get("type")
    if isinstance(rtype, str) and rtype in _ANTIGRAVITY_ROW_TYPES:
        return True
    return "step_index" in row and isinstance(rtype, str) and rtype.isupper()


def _extract_write_target_from_call(tool_name: str, serialized_args: str) -> str:
    short_name = tool_name.strip().split(":")[-1].split(".")[-1]
    if tool_name not in _WRITE_TOOL_NAMES and short_name not in _WRITE_TOOL_NAMES:
        return ""
    if not serialized_args:
        return ""
    try:
        parsed: Any = json.loads(serialized_args)
    except ValueError:
        return ""
    if isinstance(parsed, str):
        try:
            parsed = json.loads(parsed)
        except ValueError:
            return ""
    if not isinstance(parsed, dict):
        return ""
    for key in _WRITE_TARGET_ARG_KEYS:
        val = parsed.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _parse_rows(
    path_str: str,
    rows: list[dict[str, Any]],
    hydrated_steps: tuple[int, ...],
) -> TranscriptSnapshot:
    evidence_blobs: list[str] = []
    evidence_entries: list[ToolEvidence] = []
    call_by_id: dict[str, tuple[str, str]] = {}
    pending_calls: list[tuple[str, str]] = []
    current_turn_assistant_texts: list[str] = []
    current_turn_tool_calls: list[tuple[str, str]] = []
    current_turn_write_targets: list[str] = []
    latest_user_input = ""
    turns: list[NormalizedTurn] = []

    def _register_call(call_id: str, tool_name: str, serialized_args: str) -> None:
        cmd_str = _extract_command_from_args(tool_name, serialized_args)
        pair = (tool_name, cmd_str)
        if call_id:
            call_by_id[call_id] = pair
        pending_calls.append(pair)

    def _resolve_call_for_result(
        result_id: str,
        inline_command: str = "",
        inline_tool_name: str = "",
    ) -> tuple[str, str]:
        if inline_command:
            return inline_tool_name, inline_command
        if result_id and result_id in call_by_id:
            matched = call_by_id[result_id]
            if matched in pending_calls:
                pending_calls.remove(matched)
            return matched
        if pending_calls:
            return pending_calls.pop(0)
        return inline_tool_name, ""

    for idx, row in enumerate(rows):
        step_raw = row.get("step_index")
        step_idx = step_raw if isinstance(step_raw, int) and not isinstance(step_raw, bool) else None

        if _is_antigravity_row(row):
            rtype = str(row.get("type") or "")
            if rtype == "USER_INPUT":
                text = "\n".join(
                    _extract_text_fragments(
                        row.get("content", row.get("text", row.get("message")))
                    )
                )
                if text and _BG_TASK_DONE_RE.search(text):
                    turns.append(
                        NormalizedTurn(index=idx, role="system", text=text, step_index=step_idx)
                    )
                else:
                    current_turn_assistant_texts = []
                    current_turn_tool_calls = []
                    current_turn_write_targets = []
                    pending_calls = []
                    latest_user_input = text
                    turns.append(
                        NormalizedTurn(index=idx, role="user", text=text, step_index=step_idx)
                    )
                continue

            if rtype == "PLANNER_RESPONSE":
                prose_parts = _extract_text_fragments(
                    row.get("content", row.get("text", row.get("response"))),
                    exclude_keys=_EXCLUDED_THINKING_KEYS,
                )
                prose = strip_thinking_blocks("\n".join(p for p in prose_parts if p))
                if prose.strip():
                    current_turn_assistant_texts.append(prose)

                calls_with_ids = _extract_antigravity_tool_calls_with_ids(row)
                calls: list[tuple[str, str]] = []
                for call_id, tool_name, serialized_args in calls_with_ids:
                    calls.append((tool_name, serialized_args))
                    current_turn_tool_calls.append((tool_name, serialized_args))
                    _register_call(call_id, tool_name, serialized_args)
                    target = _extract_write_target_from_call(tool_name, serialized_args)
                    if target and target not in current_turn_write_targets:
                        current_turn_write_targets.append(target)
                turns.append(
                    NormalizedTurn(
                        index=idx,
                        role="assistant",
                        text=prose,
                        tool_calls=tuple(calls),
                        evidence=(),
                        step_index=step_idx,
                    )
                )
                continue

            if rtype == "TOOL_CALL":
                calls_with_ids = _extract_antigravity_tool_calls_with_ids(row)
                calls = []
                for call_id, tool_name, serialized_args in calls_with_ids:
                    calls.append((tool_name, serialized_args))
                    current_turn_tool_calls.append((tool_name, serialized_args))
                    _register_call(call_id, tool_name, serialized_args)
                    target = _extract_write_target_from_call(tool_name, serialized_args)
                    if target and target not in current_turn_write_targets:
                        current_turn_write_targets.append(target)
                turns.append(
                    NormalizedTurn(
                        index=idx,
                        role="assistant",
                        text="",
                        tool_calls=tuple(calls),
                        evidence=(),
                        step_index=step_idx,
                    )
                )
                continue

            if rtype in ("TOOL_RESULT", "GENERIC"):
                res_id = str(
                    row.get("tool_call_id") or row.get("call_id") or row.get("tool_use_id") or ""
                ).strip()
                inline_tname = str(row.get("tool_name") or row.get("name") or "").strip()
                inline_cmd = ""
                for ckey in ("command", "CommandLine", "cmd"):
                    cval = row.get(ckey)
                    if isinstance(cval, str) and cval.strip():
                        inline_cmd = cval
                        break
                if not inline_cmd and isinstance(row.get("tool_input"), dict):
                    inline_cmd = _extract_command_from_args(
                        inline_tname, _serialize_value(row["tool_input"])
                    )
                tname, cmd_str = _resolve_call_for_result(
                    res_id, inline_command=inline_cmd, inline_tool_name=inline_tname
                )
                blobs: list[str] = []
                for field in ("content", "output", "result", "stdout", "stderr", "tool_output", "response"):
                    if field in row:
                        val = row[field]
                        if isinstance(val, str):
                            if val:
                                blobs.append(val)
                        else:
                            ser = _serialize_value(val)
                            if ser:
                                blobs.append(ser)
                if blobs:
                    evidence_blobs.extend(blobs)
                    for blob in blobs:
                        evidence_entries.append(
                            ToolEvidence(output=blob, tool_name=tname, command=cmd_str)
                        )
                turns.append(
                    NormalizedTurn(
                        index=idx,
                        role="tool_result",
                        text="",
                        evidence=tuple(blobs),
                        step_index=step_idx,
                    )
                )
                continue

            if rtype in ("SYSTEM_MESSAGE", "CHECKPOINT"):
                turns.append(
                    NormalizedTurn(
                        index=idx,
                        role=rtype.lower(),
                        text="",
                        step_index=step_idx,
                    )
                )
                continue

        # Claude Code JSONL schema
        msg_obj = row.get("message")
        msg = msg_obj if isinstance(msg_obj, dict) else row
        role = str(msg.get("role") or row.get("type") or "").strip().lower()
        content = msg.get("content")

        if role == "user":
            row_matched_call: tuple[str, str] | None = None
            if isinstance(content, list):
                user_texts: list[str] = []
                result_blobs: list[str] = []
                saw_tool_result = False
                for block in content:
                    if isinstance(block, str):
                        if block.strip():
                            user_texts.append(block)
                    elif isinstance(block, dict):
                        btype = str(block.get("type") or "").lower()
                        if btype == "tool_result":
                            saw_tool_result = True
                            block_id = str(
                                block.get("tool_use_id") or block.get("call_id") or ""
                            ).strip()
                            tname, cmd_str = _resolve_call_for_result(block_id)
                            row_matched_call = (tname, cmd_str)
                            block_blobs: list[str] = []
                            tr_content = block.get("content")
                            if isinstance(tr_content, str):
                                if tr_content:
                                    block_blobs.append(tr_content)
                            else:
                                frags = _extract_text_fragments(tr_content)
                                if frags:
                                    block_blobs.extend(frags)
                                else:
                                    ser = _serialize_value(tr_content)
                                    if ser:
                                        block_blobs.append(ser)
                            for bb in block_blobs:
                                result_blobs.append(bb)
                                evidence_entries.append(
                                    ToolEvidence(output=bb, tool_name=tname, command=cmd_str)
                                )
                        elif btype == "text":
                            txt = str(block.get("text") or "")
                            if txt.strip():
                                user_texts.append(txt)
                if result_blobs:
                    evidence_blobs.extend(result_blobs)
                if saw_tool_result and not user_texts:
                    turns.append(
                        NormalizedTurn(
                            index=idx,
                            role="tool_result",
                            text="",
                            evidence=tuple(result_blobs),
                        )
                    )
                else:
                    combined = "\n".join(user_texts)
                    current_turn_assistant_texts = []
                    current_turn_tool_calls = []
                    current_turn_write_targets = []
                    if not saw_tool_result:
                        pending_calls = []
                    latest_user_input = combined
                    turns.append(
                        NormalizedTurn(
                            index=idx,
                            role="user",
                            text=combined,
                            evidence=tuple(result_blobs),
                        )
                    )
            elif isinstance(content, str):
                current_turn_assistant_texts = []
                current_turn_tool_calls = []
                current_turn_write_targets = []
                pending_calls = []
                latest_user_input = content
                turns.append(NormalizedTurn(index=idx, role="user", text=content))

            # Optional Claude Code top-level toolUseResult payload
            if "toolUseResult" in row:
                tur = row["toolUseResult"]
                ser = _serialize_value(tur)
                if ser:
                    if row_matched_call is not None:
                        tur_tname, tur_cmd = row_matched_call
                    else:
                        tur_id = str(row.get("tool_use_id") or "").strip()
                        tur_tname, tur_cmd = _resolve_call_for_result(tur_id)
                    evidence_blobs.append(ser)
                    evidence_entries.append(
                        ToolEvidence(output=ser, tool_name=tur_tname, command=tur_cmd)
                    )
            continue

        if role == "assistant":
            prose_items: list[str] = []
            cc_calls: list[tuple[str, str]] = []
            if isinstance(content, str):
                if content:
                    prose_items.append(content)
            elif isinstance(content, list):
                for block in content:
                    if isinstance(block, str):
                        if block:
                            prose_items.append(block)
                    elif isinstance(block, dict):
                        btype = str(block.get("type") or "").lower()
                        if btype in _EXCLUDED_THINKING_BLOCK_TYPES or block.get("thought") is True:
                            continue
                        if btype == "text":
                            txt = str(block.get("text") or "")
                            if txt:
                                prose_items.append(txt)
                        elif btype == "tool_use":
                            tname = str(block.get("name") or "").strip()
                            targs = _serialize_value(block.get("input"))
                            tid = str(block.get("id") or "").strip()
                            if tname:
                                cc_calls.append((tname, targs))
                                current_turn_tool_calls.append((tname, targs))
                                _register_call(tid, tname, targs)
                                target = _extract_write_target_from_call(tname, targs)
                                if target and target not in current_turn_write_targets:
                                    current_turn_write_targets.append(target)
            prose_joined = strip_thinking_blocks("\n".join(prose_items))
            if prose_joined.strip():
                current_turn_assistant_texts.append(prose_joined)
            turns.append(
                NormalizedTurn(
                    index=idx,
                    role="assistant",
                    text=prose_joined,
                    tool_calls=tuple(cc_calls),
                    evidence=(),
                )
            )
            continue

        if role in ("tool", "tool_result"):
            res_id = str(
                row.get("tool_call_id") or row.get("tool_use_id") or row.get("call_id") or ""
            ).strip()
            tname, cmd_str = _resolve_call_for_result(res_id)
            ser = _serialize_value(content if content is not None else row.get("output"))
            if ser:
                evidence_blobs.append(ser)
                evidence_entries.append(
                    ToolEvidence(output=ser, tool_name=tname, command=cmd_str)
                )
            turns.append(
                NormalizedTurn(
                    index=idx,
                    role="tool_result",
                    text="",
                    evidence=(ser,) if ser else (),
                )
            )

    evidence_tuple = tuple(evidence_blobs)
    return TranscriptSnapshot(
        path=path_str,
        evidence_blobs=evidence_tuple,
        current_turn_assistant_texts=tuple(current_turn_assistant_texts),
        current_turn_tool_calls=tuple(current_turn_tool_calls),
        latest_user_input=latest_user_input,
        turns=tuple(turns),
        hydrated_steps=hydrated_steps,
        evidence_joined="\n".join(evidence_tuple),
        write_targets=tuple(current_turn_write_targets),
        evidence_entries=tuple(evidence_entries),
    )


def read_transcript(
    transcript_path: str,
    *,
    scan_bytes: int = 524288,
    max_rows: int = 4000,
    last_assistant_message: str = "",
) -> TranscriptSnapshot:
    """Read and cache an Antigravity or Claude Code JSONL transcript snapshot."""
    if not transcript_path:
        return TranscriptSnapshot.empty().with_last_assistant_message(last_assistant_message)

    path = Path(transcript_path)
    try:
        resolved = path.resolve()
        st = resolved.stat()
    except OSError as exc:
        return TranscriptSnapshot.empty(
            transcript_path,
            unreadable_reason=f"Cannot access transcript '{transcript_path}': {exc}",
        ).with_last_assistant_message(last_assistant_message)

    if not resolved.is_file():
        return TranscriptSnapshot.empty(
            str(resolved),
            unreadable_reason=f"Transcript path is not a regular file: {resolved}",
        ).with_last_assistant_message(last_assistant_message)

    full_path = resolved.parent / "transcript_full.jsonl"
    use_full = resolved.name == "transcript.jsonl" and full_path.is_file()
    if use_full:
        try:
            full_st = full_path.stat()
            full_mtime_ns = full_st.st_mtime_ns
            full_size = full_st.st_size
        except OSError:
            use_full = False
            full_mtime_ns = 0
            full_size = 0
    else:
        full_mtime_ns = 0
        full_size = 0

    cache_key: _CacheKey = (
        str(resolved),
        st.st_mtime_ns,
        st.st_size,
        full_mtime_ns,
        full_size,
        scan_bytes,
        max_rows,
    )
    cached = _SNAPSHOT_CACHE.get(cache_key)
    if cached is not None:
        _SNAPSHOT_CACHE.move_to_end(cache_key)
        return cached.with_last_assistant_message(last_assistant_message)

    rows, read_error = _read_tail_jsonl(resolved, scan_bytes=scan_bytes, max_rows=max_rows)
    if read_error:
        return TranscriptSnapshot.empty(
            str(resolved),
            unreadable_reason=read_error,
        ).with_last_assistant_message(last_assistant_message)

    hydrated_steps: tuple[int, ...] = ()
    if use_full and rows:
        rows, hydrated_steps = _hydrate_antigravity_rows(rows, full_path)

    snapshot = _parse_rows(str(resolved), rows, hydrated_steps)
    _SNAPSHOT_CACHE[cache_key] = snapshot
    while len(_SNAPSHOT_CACHE) > _CACHE_MAX_ENTRIES:
        _SNAPSHOT_CACHE.popitem(last=False)

    return snapshot.with_last_assistant_message(last_assistant_message)
