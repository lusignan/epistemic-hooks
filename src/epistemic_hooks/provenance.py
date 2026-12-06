"""Numeric provenance verification for governed documentation writes (PreToolUse)."""
from __future__ import annotations

import ast
import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import EpistemicConfig, matches_governed_doc
from .transcript import (
    TranscriptSnapshot,
    strip_fenced_code_blocks,
    strip_inline_code_spans,
    strip_thinking_blocks,
)

EDIT_WRITE_TOOLS: frozenset[str] = frozenset(
    {
        "Edit",
        "MultiEdit",
        "Write",
        "edit_file",
        "write_file",
        "write_to_file",
        "replace",
        "replace_file_content",
        "multi_replace_file_content",
    }
)

SHELL_COMMAND_TOOLS: frozenset[str] = frozenset(
    {
        "Bash",
        "run_command",
        "execute_command",
        "run_shell_command",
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
    r"(?:^|[ \t;&|])(?:1)?(>>|>\||>)[ \t]*['\"]?([^\s'\"|;&>]+)['\"]?"
)
_SHELL_TEE_RE = re.compile(
    r"(?:^|[ \t;&|])tee((?:\s+(?:-[a-zA-Z]+|--append))*)\s+([^\n|;&>]+)"
)
_SED_SUBST_RE = re.compile(r"s([^\w\s\\])((?:\\.|(?!\1).)*)\1((?:\\.|(?!\1).)*)\1")
_QUOTED_LITERAL_RE = re.compile(r"(['\"])((?:\\.|(?!\1)[^\\\n])+)\1")
_PYTHON_WRITE_INDICATOR_RE = re.compile(
    r"(?:\.write_text\s*\(|\.write\s*\(|\bopen\s*\([^)]*['\"][wa+]{1,3}['\"])"
)
_PYTHON_APPEND_MODE_RE = re.compile(
    r"\bopen\s*\([^)]*(?:mode\s*=\s*)?['\"]a[+bt]*['\"]"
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


def _join_append_text(existing: str, payload: str) -> str:
    if not existing:
        return payload
    if not payload:
        return existing
    if existing.endswith("\n") or payload.startswith("\n"):
        return existing + payload
    return existing + "\n" + payload


def _split_shell_segments(command: str) -> list[str]:
    """Split a shell command on unquoted &&, ||, ;, |, or newlines."""
    segments: list[str] = []
    cur: list[str] = []
    in_single = False
    in_double = False
    escaped = False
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
            if ch in (";", "\n"):
                seg = "".join(cur).strip()
                if seg:
                    segments.append(seg)
                cur = []
                i += 1
                continue
            if ch in ("&", "|") and i + 1 < n and command[i + 1] == ch:
                seg = "".join(cur).strip()
                if seg:
                    segments.append(seg)
                cur = []
                i += 2
                continue
            if ch == "|" and (i == 0 or command[i - 1] != ">"):
                seg = "".join(cur).strip()
                if seg:
                    segments.append(seg)
                cur = []
                i += 1
                continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        segments.append(tail)
    return segments


def _extract_echo_printf_payload(command: str) -> str:
    """Extract string arguments passed to echo/printf before redirection operators."""
    quoted_parts: list[str] = []
    for seg in _split_shell_segments(command):
        # Remove trailing redirections before tokenizing echo/printf payload.
        seg_no_redir = _SHELL_REDIRECT_RE.sub("", seg).strip()
        try:
            tokens = shlex.split(seg_no_redir)
        except ValueError:
            continue
        if not tokens:
            continue
        cmd_name = Path(tokens[0]).name
        if cmd_name in ("echo", "printf") and len(tokens) > 1:
            args = tokens[1:]
            if cmd_name == "echo":
                while args and args[0] in ("-n", "-e", "-E", "-ne", "-en"):
                    args = args[1:]
            if args:
                quoted_parts.append(" ".join(args))
    return "\n".join(quoted_parts)


def _extract_python_write_args(code: str) -> tuple[list[str], list[str]]:
    """Use stdlib ast to extract string literals written by python -c snippets."""
    target_strings: list[str] = []
    write_payloads: list[str] = []
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return target_strings, write_payloads

    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            target_strings.append(node.value)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("write_text", "write", "writelines")
            and node.args
        ):
            first_arg = node.args[0]
            if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                write_payloads.append(first_arg.value)
    return target_strings, write_payloads


def _extract_sed_perl_intents(
    tokens: list[str],
    config: EpistemicConfig,
    cwd: str,
) -> list[DocumentWriteIntent]:
    cmd_name = Path(tokens[0]).name
    if cmd_name not in ("sed", "gsed", "perl"):
        return []

    has_inplace = False
    scripts: list[str] = []
    files: list[str] = []
    idx = 1
    total = len(tokens)
    while idx < total:
        tok = tokens[idx]
        if tok == "--":
            files.extend(tokens[idx + 1 :])
            break
        if cmd_name in ("sed", "gsed"):
            if tok in ("-i", "--in-place"):
                has_inplace = True
                # BSD/macOS `sed -i '' 's/.../' file` or `sed -i .bak 's/.../' file`
                if idx + 1 < total and (
                    tokens[idx + 1] == "" or tokens[idx + 1].startswith(".")
                ):
                    idx += 2
                    continue
                idx += 1
                continue
            if tok.startswith("--in-place=") or (
                tok.startswith("-") and not tok.startswith("--") and "i" in tok[1:]
            ):
                has_inplace = True
                idx += 1
                continue
            if tok in ("-e", "--expression") and idx + 1 < total:
                scripts.append(tokens[idx + 1])
                idx += 2
                continue
            if tok in ("-f", "--file") and idx + 1 < total:
                idx += 2
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            if not scripts:
                scripts.append(tok)
            else:
                files.append(tok)
            idx += 1
        else:
            # perl
            if tok.startswith("-") and not tok.startswith("--"):
                flags = tok[1:]
                e_pos = -1
                for pos, ch in enumerate(flags):
                    if ch in ("e", "E"):
                        e_pos = pos
                        break
                if e_pos != -1 and all(ch.isalpha() for ch in flags[:e_pos]):
                    if "i" in flags[:e_pos]:
                        has_inplace = True
                    inline_script = flags[e_pos + 1 :]
                    if inline_script:
                        scripts.append(inline_script)
                        idx += 1
                    elif idx + 1 < total:
                        scripts.append(tokens[idx + 1])
                        idx += 2
                    else:
                        idx += 1
                    continue
                if "i" in flags:
                    has_inplace = True
                idx += 1
                continue
            files.append(tok)
            idx += 1

    if not has_inplace or not files:
        return []

    script_text = "\n".join(scripts)
    intents: list[DocumentWriteIntent] = []
    for target in files:
        if not matches_governed_doc(
            target,
            config.governed_doc_globs,
            cwd=cwd,
            exclude_globs=config.exclude_doc_globs,
        ):
            continue
        existing = _read_existing_file(target, cwd=cwd)
        full_candidate = existing
        added_parts: list[str] = []
        matched_subst = False
        for sm in _SED_SUBST_RE.finditer(script_text):
            matched_subst = True
            pat = sm.group(2)
            repl = sm.group(3)
            added_parts.append(repl)
            if full_candidate and pat:
                try:
                    full_candidate = re.sub(pat, repl, full_candidate)
                except re.error:
                    full_candidate = full_candidate.replace(pat, repl)
        added = "\n".join(added_parts) if matched_subst else script_text
        if not full_candidate:
            full_candidate = added
        intents.append(
            DocumentWriteIntent(
                target_path=target,
                added_text=added,
                old_text=existing,
                full_candidate_text=full_candidate,
                is_shell_write=True,
            )
        )
    return intents


def _extract_python_inline_intents(
    tokens: list[str],
    config: EpistemicConfig,
    cwd: str,
) -> list[DocumentWriteIntent]:
    cmd_name = Path(tokens[0]).name
    if not (cmd_name == "python" or cmd_name.startswith("python3")):
        return []

    code = ""
    for idx, tok in enumerate(tokens[1:], start=1):
        if tok == "-c" and idx + 1 < len(tokens):
            code = tokens[idx + 1]
            break
    if not code or _PYTHON_WRITE_INDICATOR_RE.search(code) is None:
        return []

    ast_strings, write_payloads = _extract_python_write_args(code)
    candidate_strings = list(ast_strings)
    if not candidate_strings:
        for m in _QUOTED_LITERAL_RE.finditer(code):
            candidate_strings.append(m.group(2))

    governed_targets: list[str] = []
    for s in candidate_strings:
        cleaned_s = s.strip()
        if (
            cleaned_s
            and "\n" not in cleaned_s
            and cleaned_s not in governed_targets
            and matches_governed_doc(
                cleaned_s,
                config.governed_doc_globs,
                cwd=cwd,
                exclude_globs=config.exclude_doc_globs,
            )
        ):
            governed_targets.append(cleaned_s)

    if not governed_targets:
        return []

    is_append = _PYTHON_APPEND_MODE_RE.search(code) is not None
    payload = "\n".join(write_payloads) if write_payloads else code

    intents: list[DocumentWriteIntent] = []
    for target in governed_targets:
        existing = _read_existing_file(target, cwd=cwd)
        if is_append:
            added = payload
            full_candidate = _join_append_text(existing, payload)
        else:
            added = _diff_added_lines(existing, payload) if existing else payload
            full_candidate = payload
        intents.append(
            DocumentWriteIntent(
                target_path=target,
                added_text=added,
                old_text=existing,
                full_candidate_text=full_candidate,
                is_shell_write=True,
            )
        )
    return intents


def _extract_cp_mv_intents(
    tokens: list[str],
    config: EpistemicConfig,
    cwd: str,
) -> list[DocumentWriteIntent]:
    cmd_name = Path(tokens[0]).name
    if cmd_name not in ("cp", "mv"):
        return []

    positional = [t for t in tokens[1:] if t and not t.startswith("-")]
    if len(positional) < 2:
        return []
    srcs = positional[:-1]
    dst = positional[-1]

    intents: list[DocumentWriteIntent] = []
    dst_path = Path(dst)
    dst_resolved = Path(cwd) / dst_path if not dst_path.is_absolute() and cwd else dst_path
    dst_is_dir = dst.endswith("/") or dst_resolved.is_dir()

    for src in srcs:
        target = f"{dst.rstrip('/')}/{Path(src).name}" if dst_is_dir else dst
        if not matches_governed_doc(
            target,
            config.governed_doc_globs,
            cwd=cwd,
            exclude_globs=config.exclude_doc_globs,
        ):
            continue
        existing = _read_existing_file(target, cwd=cwd)
        src_text = _read_existing_file(src, cwd=cwd)
        added = _diff_added_lines(existing, src_text) if existing else src_text
        intents.append(
            DocumentWriteIntent(
                target_path=target,
                added_text=added,
                old_text=existing,
                full_candidate_text=src_text,
                is_shell_write=True,
            )
        )
    return intents


def _extract_shell_write_intents(
    command: str,
    config: EpistemicConfig,
    cwd: str,
) -> list[DocumentWriteIntent]:
    intents: list[DocumentWriteIntent] = []
    seen_targets: set[str] = set()

    # 1. Redirections (>, >|, >>) and tee (-a / --append / overwrite)
    target_modes: list[tuple[str, bool]] = []
    seen_redir_targets: set[str] = set()

    for match in _SHELL_REDIRECT_RE.finditer(command):
        op = match.group(1)
        candidate = match.group(2).strip()
        if (
            not candidate
            or candidate.startswith(("/dev/", "&"))
            or candidate in seen_redir_targets
        ):
            continue
        if matches_governed_doc(
            candidate,
            config.governed_doc_globs,
            cwd=cwd,
            exclude_globs=config.exclude_doc_globs,
        ):
            seen_redir_targets.add(candidate)
            target_modes.append((candidate, op == ">>"))

    for match in _SHELL_TEE_RE.finditer(command):
        flags_str = match.group(1) or ""
        is_append = ("--append" in flags_str) or bool(re.search(r"-[a-zA-Z]*a", flags_str))
        rest = match.group(2).strip()
        try:
            tee_args = shlex.split(rest)
        except ValueError:
            tee_args = rest.split()
        for arg in tee_args:
            if arg.startswith("-"):
                if arg == "--append" or (not arg.startswith("--") and "a" in arg[1:]):
                    is_append = True
                continue
            candidate = arg.strip()
            if (
                not candidate
                or candidate.startswith("/dev/")
                or candidate in seen_redir_targets
            ):
                continue
            if matches_governed_doc(
                candidate,
                config.governed_doc_globs,
                cwd=cwd,
                exclude_globs=config.exclude_doc_globs,
            ):
                seen_redir_targets.add(candidate)
                target_modes.append((candidate, is_append))

    if target_modes:
        heredoc_bodies = [m.group(2) for m in _HEREDOC_RE.finditer(command)]
        if heredoc_bodies:
            payload_text = "\n".join(heredoc_bodies)
        else:
            extracted_echo = _extract_echo_printf_payload(command)
            payload_text = extracted_echo if extracted_echo else command

        for target, is_append in target_modes:
            existing = _read_existing_file(target, cwd=cwd)
            if is_append:
                added = payload_text
                full_candidate = _join_append_text(existing, payload_text)
            else:
                added = _diff_added_lines(existing, payload_text) if existing else payload_text
                full_candidate = payload_text
            seen_targets.add(target)
            intents.append(
                DocumentWriteIntent(
                    target_path=target,
                    added_text=added,
                    old_text=existing,
                    full_candidate_text=full_candidate,
                    is_shell_write=True,
                )
            )

    # 2. sed -i / perl -i, python -c inline writers, and cp/mv into governed docs
    for seg in _split_shell_segments(command):
        try:
            tokens = shlex.split(seg)
        except ValueError:
            continue
        if not tokens:
            continue
        # Strip leading environment variable assignments (e.g. FOO=1 python3 -c ...).
        while tokens and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tokens[0]):
            tokens = tokens[1:]
        if not tokens:
            continue

        for extractor in (
            _extract_sed_perl_intents,
            _extract_python_inline_intents,
            _extract_cp_mv_intents,
        ):
            for intent in extractor(tokens, config, cwd):
                if intent.target_path not in seen_targets:
                    seen_targets.add(intent.target_path)
                    intents.append(intent)

    return intents


def extract_write_intents(
    tool_name: str,
    tool_args: Mapping[str, Any],
    config: EpistemicConfig,
    cwd: str = "",
) -> list[DocumentWriteIntent]:
    """Extract governed-document write intents from edit/write or shell tool calls."""
    normalized_name = tool_name.strip()
    short_name = normalized_name.split(":")[-1].split(".")[-1]
    effective_tool = (
        normalized_name
        if (normalized_name in SHELL_COMMAND_TOOLS or normalized_name in EDIT_WRITE_TOOLS)
        else short_name
    )

    if effective_tool in SHELL_COMMAND_TOOLS:
        cmd = _first_str(tool_args, ("command", "CommandLine", "cmd"))
        if not cmd:
            return []
        return _extract_shell_write_intents(cmd, config, cwd=cwd)

    if effective_tool not in EDIT_WRITE_TOOLS:
        return []

    target_path = _first_str(tool_args, ("file_path", "Path", "TargetFile", "path"))
    if not target_path or not matches_governed_doc(
        target_path,
        config.governed_doc_globs,
        cwd=cwd,
        exclude_globs=config.exclude_doc_globs,
    ):
        return []

    if effective_tool in ("Write", "write_file", "write_to_file"):
        content = _first_str(tool_args, ("content", "Content", "CodeContent"))
        existing = _read_existing_file(target_path, cwd=cwd)
        is_append = bool(tool_args.get("Append") is True or tool_args.get("append") is True)
        if is_append:
            full_candidate = (
                existing + ("\n" if existing and not existing.endswith("\n") else "") + content
                if existing
                else content
            )
            return [
                DocumentWriteIntent(
                    target_path=target_path,
                    added_text=content,
                    old_text=existing,
                    full_candidate_text=full_candidate,
                )
            ]
        added = _diff_added_lines(existing, content) if existing else content
        return [
            DocumentWriteIntent(
                target_path=target_path,
                added_text=added,
                old_text=existing,
                full_candidate_text=content,
            )
        ]

    if effective_tool in ("Edit", "edit_file", "replace", "replace_file_content"):
        old_str = _first_str(tool_args, ("old_string", "Target", "TargetContent"))
        new_str = _first_str(tool_args, ("new_string", "Replacement", "ReplacementContent"))
        existing = _read_existing_file(target_path, cwd=cwd)
        replace_all = (
            effective_tool == "edit_file"
            or tool_args.get("replace_all") is True
            or tool_args.get("AllowMultiple") is True
        )
        if existing and old_str:
            full_candidate = (
                existing.replace(old_str, new_str)
                if replace_all
                else existing.replace(old_str, new_str, 1)
            )
        else:
            full_candidate = new_str
        return [
            DocumentWriteIntent(
                target_path=target_path,
                added_text=_diff_added_lines(old_str, new_str),
                old_text=old_str,
                full_candidate_text=full_candidate,
            )
        ]

    if effective_tool in ("MultiEdit", "multi_replace_file_content"):
        chunks = tool_args.get("edits")
        if not isinstance(chunks, list):
            chunks = tool_args.get("ReplacementChunks")
        if not isinstance(chunks, list):
            return []
        existing = _read_existing_file(target_path, cwd=cwd)
        full_candidate = existing
        old_parts: list[str] = []
        added_parts: list[str] = []
        top_replace_all = (
            tool_args.get("replace_all") is True or tool_args.get("AllowMultiple") is True
        )
        for chunk in chunks:
            if not isinstance(chunk, Mapping):
                continue
            old_c = _first_str(chunk, ("old_string", "Target", "TargetContent"))
            new_c = _first_str(chunk, ("new_string", "Replacement", "ReplacementContent"))
            chunk_replace_all = (
                top_replace_all
                or chunk.get("replace_all") is True
                or chunk.get("AllowMultiple") is True
            )
            old_parts.append(old_c)
            added_parts.append(_diff_added_lines(old_c, new_c))
            if full_candidate and old_c:
                full_candidate = (
                    full_candidate.replace(old_c, new_c)
                    if chunk_replace_all
                    else full_candidate.replace(old_c, new_c, 1)
                )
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


def _scrub_non_empirical_numbers(text: str, *, include_inline_code: bool = False) -> str:
    cleaned = strip_fenced_code_blocks(strip_thinking_blocks(text))
    cleaned = _MD_LINK_URL_RE.sub("]()", cleaned)
    if not include_inline_code:
        cleaned = strip_inline_code_spans(cleaned)
    cleaned = _ISO_DATE_TIME_RE.sub(" ", cleaned)
    cleaned = _SEMVER_RE.sub(" ", cleaned)
    cleaned = _GIT_RANGE_RE.sub(" ", cleaned)
    cleaned = _SECTION_LINE_PREFIX_RE.sub(" ", cleaned)
    cleaned = _INLINE_SECTION_REF_RE.sub(" ", cleaned)
    cleaned = _SECTION_SYMBOL_REF_RE.sub(" ", cleaned)
    return cleaned


def extract_decimal_figures(
    text: str,
    *,
    include_inline_code: bool = False,
) -> tuple[str, ...]:
    """Extract deduplicated decimal figures outside code spans, thinking blocks, dates, and headings."""
    cleaned = _scrub_non_empirical_numbers(text, include_inline_code=include_inline_code)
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
