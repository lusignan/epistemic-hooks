"""Numeric provenance verification for governed documentation writes (PreToolUse)."""
from __future__ import annotations

import ast
import hashlib
import re
import shlex
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .config import EpistemicConfig, matches_governed_doc
from .transcript import (
    TranscriptSnapshot,
    register_transcript_cache_clear_hook,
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
_SLASH_DATE_3PART_RE = re.compile(r"\b\d{1,4}/\d{1,2}/\d{1,4}\b")
_SLASH_YEAR_MONTH_RE = re.compile(
    r"\b(?:(?:19|20)\d{2}/(?:0?[1-9]|1[0-2])|(?:0?[1-9]|1[0-2])/(?:19|20)\d{2})\b"
)
_SLASH_LEADING_ZERO_DATE_RE = re.compile(
    r"(?<![\w.:/-])(?:0\d/\d{1,2}|\d{1,2}/0\d)(?![\w./:-])"
)
_CONTEXTUAL_DATE_SLASH_RE = re.compile(
    r"\b(?:date|dated|on|as\s+of|since|before|after|until|by|updated|released|created)\s*[:=]?\s*"
    r"(?:[1-9]|1[0-2])/(?:[1-9]|[12]\d|3[01])\b",
    re.IGNORECASE,
)
_SEMVER_RE = re.compile(r"\bv?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\b")
_VERSION_STRING_RE = re.compile(
    r"(?:\b(?:version|ver\.?)\s+v?\d+(?:\.\d+)*[xX]?\b"
    r"|\bv\d+(?:\.\d+)+[xX]?\b"
    r"|\b(?:python|node|go|rust|ruby|java|redis|postgres|postgresql|sqlite|"
    r"ubuntu|debian|macos|cuda|torch|pytorch|numpy|scipy|http|tls|ssl|oauth|openapi)"
    r"\s*[/ ]\s*v?\d+(?:\.\d+)+[xX]?\b)",
    re.IGNORECASE,
)
_GIT_RANGE_RE = re.compile(r"\b[0-9a-fA-F]{7,40}\.{2,3}[0-9a-fA-F]{7,40}\b")
_LINE_REF_RE = re.compile(
    r"(?:#L\d+(?:-L?\d+)?\b|\bL\d+(?:[-/]L?\d+)?\b|(?<=\w):\d+(?::\d+)+\b|"
    r"\blines?\s+\d+(?:\s*[-/]\s*\d+)?\b)",
    re.IGNORECASE,
)
_SECTION_LINE_PREFIX_RE = re.compile(
    r"(?m)^[ \t]*(?:#{1,6}[ \t]+)?\d+(?:[./]\d+)+\.?(?=[ \t]+\S)"
)
_INLINE_SECTION_REF_RE = re.compile(
    r"\b(?:Section|Sec\.?|Chapter|Table|Figure|Fig\.?|Step|Part|Phase|Appendix|Page|Slide)\s+"
    r"\d+(?:[./]\d+)*\b",
    re.IGNORECASE,
)
_SECTION_SYMBOL_REF_RE = re.compile(r"§\s*\d+(?:[./]\d+)*\b")
_MD_LINK_URL_RE = re.compile(r"\]\([^)\n]+\)")
_RAW_URL_RE = re.compile(r"\b(?:https?|ftp|file)://[^\s<>\"'`\)\]]+", re.IGNORECASE)
_IDIOM_RATIO_RE = re.compile(r"(?<![\w.:/-])24/7(?![\w./:-])")

_METRIC_UNIT_PATTERN = (
    r"(?:ns|us|\u00b5s|\u03bcs|ms|s|sec|secs|min|mins|hr|hrs|"
    r"hz|khz|mhz|ghz|kb|mb|gb|tb|kib|mib|gib|tib|"
    r"bps|kbps|mbps|gbps|fps|rps|qps|tps|pp|pt|pts|db|"
    r"tok/s|tokens/s|req/s|ops/s|it/s)"
)
_DECIMAL_CORE_PATTERN = r"[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)\.\d+"
_INT_CORE_PATTERN = r"(?:\d{1,3}(?:,\d{3})+|\d+)"
_PURE_METRIC_VALUE_RE = re.compile(
    rf"^(?:"
    rf"{_DECIMAL_CORE_PATTERN}(?:\s*%|[xX\u00d7]|\s+{_METRIC_UNIT_PATTERN})?"
    rf"|[+-]?{_INT_CORE_PATTERN}\s*%"
    rf"|{_INT_CORE_PATTERN}[xX\u00d7]"
    rf"|\d{{1,6}}/\d{{1,6}}"
    rf")$",
    re.IGNORECASE,
)
_METRIC_KV_RE = re.compile(
    r"^([A-Za-z][A-Za-z0-9_-]*(?:\s+[A-Za-z0-9_-]+(?=\s*:))?)\s*(?:=|:)\s*(.+)$"
)
_NON_METRIC_INLINE_KEYS: frozenset[str] = frozenset(
    {
        "version",
        "ver",
        "python",
        "node",
        "go",
        "rust",
        "ruby",
        "java",
        "redis",
        "postgres",
        "postgresql",
        "sqlite",
        "ubuntu",
        "debian",
        "macos",
        "cuda",
        "torch",
        "pytorch",
        "numpy",
        "scipy",
        "http",
        "https",
        "tls",
        "ssl",
        "oauth",
        "openapi",
        "line",
        "lines",
        "section",
        "sec",
        "chapter",
        "table",
        "figure",
        "fig",
        "step",
        "part",
        "phase",
        "appendix",
        "page",
        "slide",
        "date",
        "dated",
        "port",
        "pid",
        "uid",
        "gid",
    }
)

DECIMAL_FIGURE_RE = re.compile(
    r"(?<![\w.:/-])-?(?:\d{1,3}(?:,\d{3})+|\d+)\.\d+(?![\w:/-]|\.\d|\d)"
)
INTEGER_PERCENT_RE = re.compile(
    r"(?<![\w.:/-])[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)%(?!\w)"
)
MULTIPLIER_FIGURE_RE = re.compile(
    r"(?<![\w.:/-])(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?[xX\u00d7](?![\w/-]|\.\w)"
)
SCORE_RATIO_RE = re.compile(
    r"(?<![\w.:/-])\d{1,6}/\d{1,6}(?![\w/:-]|\.\d)"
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


def _is_pure_metric_value(value: str) -> bool:
    """Return True if value is a standalone empirical metric literal with optional unit."""
    if not _PURE_METRIC_VALUE_RE.fullmatch(value):
        return False
    if "/" in value:
        _, denom = value.split("/", 1)
        if value == "24/7" or int(denom) == 0:
            return False
    return not (value[-1] in ("x", "X", "\u00d7") and value[:-1] == "0")


def _is_metric_inline_code_span(inner: str) -> bool:
    """Return True if an inline code span holds only a metric literal or key=value/key: value metric."""
    text = inner.strip()
    if not text or "\n" in text:
        return False
    if _is_pure_metric_value(text):
        return True
    kv_match = _METRIC_KV_RE.match(text)
    if kv_match is None:
        return False
    key = kv_match.group(1)
    value = kv_match.group(2).strip()
    if key.split()[0].lower() in _NON_METRIC_INLINE_KEYS:
        return False
    return _is_pure_metric_value(value)


def _strip_non_metric_inline_code_spans(text: str) -> str:
    """Strip inline backtick code spans except pure empirical metric literals and annotations."""
    return strip_inline_code_spans(text, keep=_is_metric_inline_code_span)


def _scrub_non_empirical_numbers(
    text: str,
    *,
    include_inline_code: bool | Literal["metrics"] = "metrics",
) -> str:
    cleaned = strip_fenced_code_blocks(strip_thinking_blocks(text))
    cleaned = _MD_LINK_URL_RE.sub("]()", cleaned)
    cleaned = _RAW_URL_RE.sub(" ", cleaned)
    if not include_inline_code:
        cleaned = strip_inline_code_spans(cleaned)
    elif include_inline_code == "metrics":
        cleaned = _strip_non_metric_inline_code_spans(cleaned)
    cleaned = _ISO_DATE_TIME_RE.sub(" ", cleaned)
    cleaned = _SLASH_DATE_3PART_RE.sub(" ", cleaned)
    cleaned = _SLASH_YEAR_MONTH_RE.sub(" ", cleaned)
    cleaned = _SLASH_LEADING_ZERO_DATE_RE.sub(" ", cleaned)
    cleaned = _CONTEXTUAL_DATE_SLASH_RE.sub(" ", cleaned)
    cleaned = _SEMVER_RE.sub(" ", cleaned)
    cleaned = _VERSION_STRING_RE.sub(" ", cleaned)
    cleaned = _GIT_RANGE_RE.sub(" ", cleaned)
    cleaned = _LINE_REF_RE.sub(" ", cleaned)
    cleaned = _SECTION_LINE_PREFIX_RE.sub(" ", cleaned)
    cleaned = _INLINE_SECTION_REF_RE.sub(" ", cleaned)
    cleaned = _SECTION_SYMBOL_REF_RE.sub(" ", cleaned)
    cleaned = _IDIOM_RATIO_RE.sub(" ", cleaned)
    return cleaned


def extract_decimal_figures(
    text: str,
    *,
    include_inline_code: bool | Literal["metrics"] = "metrics",
) -> tuple[str, ...]:
    """Extract deduplicated decimal figures outside non-metric code spans, thinking blocks, dates, and headings."""
    cleaned = _scrub_non_empirical_numbers(text, include_inline_code=include_inline_code)
    seen: set[str] = set()
    ordered: list[str] = []
    for match in DECIMAL_FIGURE_RE.finditer(cleaned):
        fig = match.group(0)
        if fig not in seen:
            seen.add(fig)
            ordered.append(fig)
    return tuple(ordered)


def extract_empirical_figures(
    text: str,
    *,
    include_inline_code: bool | Literal["metrics"] = "metrics",
) -> tuple[str, ...]:
    """Extract deduplicated empirical figures: decimals, integer percentages, multipliers, and score ratios."""
    cleaned = _scrub_non_empirical_numbers(text, include_inline_code=include_inline_code)
    spans: list[tuple[int, int, str]] = []

    for match in DECIMAL_FIGURE_RE.finditer(cleaned):
        spans.append((match.start(), match.end(), match.group(0)))

    for match in INTEGER_PERCENT_RE.finditer(cleaned):
        spans.append((match.start(), match.end(), match.group(0)))

    for match in MULTIPLIER_FIGURE_RE.finditer(cleaned):
        fig = match.group(0)
        if fig[:-1] == "0":
            continue
        spans.append((match.start(), match.end(), fig))

    for match in SCORE_RATIO_RE.finditer(cleaned):
        fig = match.group(0)
        _, denom_str = fig.split("/", 1)
        try:
            if int(denom_str) == 0:
                continue
        except ValueError:
            continue
        spans.append((match.start(), match.end(), fig))

    # Prefer earlier start, then longer match when two patterns overlap (e.g. 2.5x vs 2.5).
    spans.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    filtered: list[str] = []
    seen: set[str] = set()
    last_end = -1
    for start, end, fig in spans:
        if start < last_end:
            continue
        last_end = end
        if fig not in seen:
            seen.add(fig)
            filtered.append(fig)
    return tuple(filtered)


def _figure_variants(figure: str) -> tuple[str, ...]:
    variants: list[str] = [figure]

    if figure.endswith("%"):
        body = figure[:-1]
        raw_body = body.replace(",", "")
        unsigned_body = raw_body.lstrip("+-")
        variants.extend([f"{raw_body}%", f"{unsigned_body}%", f"{raw_body} %", f"{unsigned_body} %"])
        if unsigned_body.isdigit() and len(unsigned_body) >= 4:
            comma_u = f"{int(unsigned_body):,}%"
            variants.append(comma_u)
            if raw_body.startswith("-"):
                variants.append(f"-{comma_u}")
    elif figure.endswith(("x", "X", "\u00d7")):
        body = figure[:-1]
        raw_body = body.replace(",", "")
        for suffix in ("x", "X", "\u00d7"):
            variants.append(f"{body}{suffix}")
            variants.append(f"{raw_body}{suffix}")
    elif "/" in figure:
        left, right = figure.split("/", 1)
        variants.extend([f"{left}/{right}", f"{left} / {right}"])
    else:
        raw = figure.replace(",", "")
        unsigned_raw = raw.lstrip("-")
        unsigned_exact = figure.lstrip("-")
        variants.extend([raw, unsigned_exact, unsigned_raw])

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
    """Fast substring check with digit, decimal-point, multiplier, and ratio boundary validation."""
    if not haystack or not needle:
        return False
    is_multiplier = needle.endswith(("x", "X", "\u00d7"))
    is_percent = needle.endswith("%")
    is_ratio = "/" in needle

    start = 0
    nlen = len(needle)
    hlen = len(haystack)
    while True:
        idx = haystack.find(needle, start)
        if idx == -1:
            return False
        end = idx + nlen
        if is_multiplier:
            before_ok = idx == 0 or (
                not haystack[idx - 1].isalnum() and haystack[idx - 1] not in (".", "_")
            )
            after_ok = end == hlen or (not haystack[end].isalnum() and haystack[end] != "_")
        elif is_ratio:
            before_ok = idx == 0 or (
                not haystack[idx - 1].isdigit() and haystack[idx - 1] not in (".", "/")
            )
            after_ok = end == hlen or (
                not haystack[end].isdigit() and haystack[end] not in (".", "/")
            )
        elif is_percent:
            before_ok = idx == 0 or (not haystack[idx - 1].isdigit() and haystack[idx - 1] != ".")
            after_ok = end == hlen or not haystack[end].isalnum()
        else:
            before_ok = idx == 0 or (not haystack[idx - 1].isdigit() and haystack[idx - 1] != ".")
            after_ok = end == hlen or (
                not haystack[end].isdigit()
                and not (haystack[end] == "." and end + 1 < hlen and haystack[end + 1].isdigit())
            )
        if before_ok and after_ok:
            return True
        start = idx + 1


def _fold_python_inline_constants(command: str) -> list[str]:
    """Fold constant string concatenations in `python -c` commands to defeat quote/concat laundering."""
    folded: list[str] = []
    try:
        tokens = shlex.split(command)
    except ValueError:
        return folded
    for idx, tok in enumerate(tokens):
        if tok == "-c" and idx + 1 < len(tokens):
            code = tokens[idx + 1]
            try:
                tree = ast.parse(code)
            except SyntaxError:
                continue

            def _eval_const_str(node: ast.AST) -> str | None:
                if isinstance(node, ast.Constant):
                    if isinstance(node.value, str):
                        return node.value
                    if isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
                        return str(node.value)
                if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                    left = _eval_const_str(node.left)
                    right = _eval_const_str(node.right)
                    if left is not None and right is not None:
                        return left + right
                if isinstance(node, ast.JoinedStr):
                    parts: list[str] = []
                    for v in node.values:
                        if isinstance(v, ast.Constant) and isinstance(v.value, str):
                            parts.append(v.value)
                        elif isinstance(v, ast.FormattedValue):
                            ev = _eval_const_str(v.value)
                            if ev is None:
                                return None
                            parts.append(ev)
                        else:
                            return None
                    return "".join(parts)
                return None

            for node in ast.walk(tree):
                val = _eval_const_str(node)
                if val:
                    folded.append(val)
    return folded


def _command_contains_figure(command: str, figure: str) -> bool:
    """Return True if the command string itself already contains the literal figure (anti-laundering)."""
    if not command:
        return False
    variants = _figure_variants(figure)
    if any(_contains_figure_with_boundary(command, v) for v in variants):
        return True
    try:
        unquoted_joined = " ".join(shlex.split(command))
    except ValueError:
        unquoted_joined = ""
    if unquoted_joined and any(_contains_figure_with_boundary(unquoted_joined, v) for v in variants):
        return True
    for folded in _fold_python_inline_constants(command):
        if any(_contains_figure_with_boundary(folded, v) for v in variants):
            return True
    return False


_LINEAGE_SNAPSHOT_CACHE_MAX = 8
_LINEAGE_RECORDS_CACHE_MAX = 16
_SnapshotLineageEntry = tuple[
    tuple[Any, ...],
    tuple[str, ...],
    str,
    tuple[tuple[str, str], ...],
    tuple[str, ...],
    Any,
]
_SNAPSHOT_LINEAGE_CACHE: OrderedDict[tuple[int, int, int], _SnapshotLineageEntry] = OrderedDict()
_RECORDS_LINEAGE_CACHE: OrderedDict[bytes, Any] = OrderedDict()


def clear_lineage_cache() -> None:
    """Clear cached ScopedValueLineage indexes derived from transcript evidence."""
    _SNAPSHOT_LINEAGE_CACHE.clear()
    _RECORDS_LINEAGE_CACHE.clear()


register_transcript_cache_clear_hook(clear_lineage_cache)


def _records_digest(records: Sequence[tuple[str, str]]) -> bytes:
    """Compute a length-prefixed SHA-256 fingerprint over ordered (command, output) records."""
    hasher = hashlib.sha256()
    hasher.update(f"{len(records)}:".encode("ascii"))
    for cmd, out in records:
        cb = cmd.encode("utf-8", errors="surrogatepass")
        ob = out.encode("utf-8", errors="surrogatepass")
        hasher.update(f"{len(cb)}:{len(ob)}:".encode("ascii"))
        hasher.update(cb)
        hasher.update(ob)
    return hasher.digest()


def _get_records_lineage(records: Sequence[tuple[str, str]]) -> Any:
    """Return a cached ScopedValueLineage instance keyed by exact record content SHA-256."""
    from .value_lineage import ScopedValueLineage

    digest = _records_digest(records)
    cached = _RECORDS_LINEAGE_CACHE.get(digest)
    if cached is not None:
        _RECORDS_LINEAGE_CACHE.move_to_end(digest)
        return cached
    lineage = ScopedValueLineage(records)
    _RECORDS_LINEAGE_CACHE[digest] = lineage
    while len(_RECORDS_LINEAGE_CACHE) > _LINEAGE_RECORDS_CACHE_MAX:
        _RECORDS_LINEAGE_CACHE.popitem(last=False)
    return lineage


def _get_snapshot_lineage(
    snapshot: TranscriptSnapshot,
) -> tuple[tuple[tuple[str, str], ...], tuple[str, ...], Any]:
    """Return cached (base_records, unique_commands, ScopedValueLineage | None) for a snapshot."""
    entries = snapshot.evidence_entries
    blobs = snapshot.evidence_blobs
    joined = snapshot.evidence_joined
    key = (id(entries), id(blobs), id(joined))
    cached = _SNAPSHOT_LINEAGE_CACHE.get(key)
    if (
        cached is not None
        and cached[0] is entries
        and cached[1] is blobs
        and cached[2] is joined
    ):
        _SNAPSHOT_LINEAGE_CACHE.move_to_end(key)
        return cached[3], cached[4], cached[5]

    base_records = tuple(_evidence_records(snapshot))
    unique_commands = tuple(
        dict.fromkeys(entry.command for entry in entries if entry.command)
    )
    lineage = _get_records_lineage(base_records) if base_records else None
    _SNAPSHOT_LINEAGE_CACHE[key] = (
        entries,
        blobs,
        joined,
        base_records,
        unique_commands,
        lineage,
    )
    while len(_SNAPSHOT_LINEAGE_CACHE) > _LINEAGE_SNAPSHOT_CACHE_MAX:
        _SNAPSHOT_LINEAGE_CACHE.popitem(last=False)
    return base_records, unique_commands, lineage


def _evidence_records(
    snapshot: TranscriptSnapshot,
    *,
    figure: str | None = None,
) -> list[tuple[str, str]]:
    """Collect non-laundered (command, output) records from a transcript snapshot."""
    from ._lineage_slots import is_untrusted_inline_command

    if snapshot.evidence_entries:
        records: list[tuple[str, str]] = []
        for entry in snapshot.evidence_entries:
            if entry.command and is_untrusted_inline_command(entry.command):
                continue
            if figure is not None and entry.command and _command_contains_figure(entry.command, figure):
                continue
            records.append((entry.command, entry.output))
        return records
    if snapshot.evidence_blobs:
        return [("", blob) for blob in snapshot.evidence_blobs]
    return [("", snapshot.evidence_joined)] if snapshot.evidence_joined else []


def figure_in_evidence(figure: str, snapshot: TranscriptSnapshot) -> bool:
    """Return True if figure appears in genuine non-laundered tool output evidence."""
    base_records, unique_commands, base_lineage = _get_snapshot_lineage(snapshot)
    if not base_records or base_lineage is None:
        return False
    if unique_commands and any(_command_contains_figure(cmd, figure) for cmd in unique_commands):
        records: Sequence[tuple[str, str]] = _evidence_records(snapshot, figure=figure)
        if not records:
            return False
        lineage = _get_records_lineage(records)
    else:
        records = base_records
        lineage = base_lineage
    if lineage.check_figure(figure).verified:
        return True
    variants = _figure_variants(figure)
    return any(
        _contains_figure_with_boundary(output, variant)
        for _, output in records
        for variant in variants
    )


def check_numeric_provenance(
    intent: DocumentWriteIntent,
    snapshot: TranscriptSnapshot,
    config: EpistemicConfig,
    *,
    cwd: str = "",
    allow_derived_figures: bool = False,
    include_inline_code: bool | Literal["metrics"] = "metrics",
) -> ProvenanceResult:
    """Verify newly added empirical figures in a governed doc exist in non-laundered tool evidence."""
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

    new_figures = extract_empirical_figures(
        intent.added_text,
        include_inline_code=include_inline_code,
    )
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
        for fig in extract_empirical_figures(
            intent.old_text,
            include_inline_code=include_inline_code,
        ):
            exempt_variants.update(_figure_variants(fig))
    existing_disk = _read_existing_file(intent.target_path, cwd=cwd)
    if existing_disk:
        for fig in extract_empirical_figures(
            existing_disk,
            include_inline_code=include_inline_code,
        ):
            exempt_variants.update(_figure_variants(fig))

    to_check = [
        fig for fig in new_figures if not any(v in exempt_variants for v in _figure_variants(fig))
    ]
    unverified: list[str] = []
    if to_check:
        base_records, unique_commands, base_lineage = _get_snapshot_lineage(snapshot)
        if not base_records or base_lineage is None:
            unverified.extend(to_check)
        else:
            report = base_lineage.verify_report(
                intent.added_text,
                figures=to_check,
            )
            for fig, verdict in zip(to_check, report.verdicts):
                if not verdict.verified:
                    unverified.append(fig)
                    continue
                if unique_commands and any(
                    _command_contains_figure(cmd, fig) for cmd in unique_commands
                ):
                    scoped = _evidence_records(snapshot, figure=fig)
                    if (
                        not scoped
                        or not _get_records_lineage(scoped)
                        .verify_report(intent.added_text, figures=(fig,))
                        .verdicts[0]
                        .verified
                    ):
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
            f"Unverified empirical figure(s) in {intent.target_path}: {sample}{extra}. "
            "Emit the exact number from a non-echoing tool query/output in this session before "
            "writing governed docs, or pass [allow-derived-figures] for derived calculations."
        )
        return ProvenanceResult(
            action="deny",
            rule_id="provenance.unverified_figure",
            target_path=intent.target_path,
            unverified_figures=tuple(unverified),
            reason=reason,
        )

    reason = (
        f"Advisory: empirical figure(s) not observed in non-laundered tool outputs for "
        f"{intent.target_path}: {sample}{extra}. Verify against primary tool output."
    )
    return ProvenanceResult(
        action="advise",
        rule_id="provenance.unverified_figure",
        target_path=intent.target_path,
        unverified_figures=tuple(unverified),
        reason=reason,
    )
