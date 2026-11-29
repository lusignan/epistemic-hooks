"""Standalone Git-preregistered experiment & report validator (check-report)."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import glob_to_regex
from .provenance import _contains_figure_with_boundary, extract_decimal_figures
from .transcript import strip_fenced_code_blocks

_FENCE_OPEN_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})")
_HEADING_RE = re.compile(r"^[ \t]{0,3}(#{1,6})[ \t]+(.+?)[ \t]*#*$")
_TABLE_SEP_RE = re.compile(r"^[ \t]*\|?[ \t]*:?-{3,}:?[ \t]*(?:\|[ \t]*:?-{3,}:?[ \t]*)+\|?[ \t]*$")

_DELTA_HEADER_RE = re.compile(r"(?:\b(?:delta|diff|difference|gap|lift|change)\b|Δ)", re.IGNORECASE)
_INTERVAL_RE = re.compile(
    r"(?:\[\s*-?\d+(?:\.\d+)?\s*,\s*-?\d+(?:\.\d+)?\s*\]"
    r"|\b\d{2}%\s*CI\b|\bCI\b|±|\+/-|\bSE\b|\bbootstrap\b|\bp[- ]?value\b)",
    re.IGNORECASE,
)
_EXACT_COUNT_DISCLOSURE_RE = re.compile(
    r"\b(?:exact[\s-]?count|non-resampled|deterministic|exhaustive|census|zero\s+sampling\s+variance)\b",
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
    status: str  # "PASS" | "FAIL" | "NEEDS_REVIEW"
    summary: str
    evidence: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "summary": self.summary,
            "evidence": list(self.evidence),
        }


@dataclass(frozen=True)
class ReportAudit:
    """Complete 7-check audit output for check-report."""

    brief_path: str
    report_path: str
    logs_dir: str
    repo_root: str
    checks: tuple[CheckResult, ...]

    @property
    def passed(self) -> bool:
        return all(c.status != "FAIL" for c in self.checks)

    @property
    def exit_code(self) -> int:
        return 0 if self.passed else 1

    def to_dict(self) -> dict[str, Any]:
        counts = {
            "PASS": sum(1 for c in self.checks if c.status == "PASS"),
            "FAIL": sum(1 for c in self.checks if c.status == "FAIL"),
            "NEEDS_REVIEW": sum(1 for c in self.checks if c.status == "NEEDS_REVIEW"),
        }
        return {
            "brief": self.brief_path,
            "report": self.report_path,
            "logs": self.logs_dir,
            "root": self.repo_root,
            "passed": self.passed,
            "counts": counts,
            "checks": [c.to_dict() for c in self.checks],
        }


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
        if cleaned.startswith("[") and cleaned.endswith("]") and not cleaned.startswith("[["):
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
        # Handle multi-line arrays cleanly.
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
            status="FAIL",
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
            status="NEEDS_REVIEW",
            summary="Opening prose exists but has low lexical overlap with the brief's primary question.",
            evidence=(
                f"Opening lines L{opening_range[0]}-L{opening_range[1]}",
                f"Brief question: {question[:140]}",
            ),
        )
    if not has_verdict:
        return CheckResult(
            name="answer_first",
            status="FAIL",
            summary="Opening section does not state a concrete verdict or measured result.",
            evidence=(f"Opening lines L{opening_range[0]}-L{opening_range[1]}",),
        )

    ev = [f"Opening answer at L{opening_range[0]}-L{opening_range[1]}"]
    if overlap:
        ev.append(f"Matched question terms: {', '.join(overlap[:6])}")
    return CheckResult(
        name="answer_first",
        status="PASS",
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
            status="FAIL",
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
            status="FAIL",
            summary=f"{len(bad_rows)} external source row(s) have missing or invalid evidence grades.",
            evidence=tuple(bad_rows[:10]),
        )

    if graded_tables:
        return CheckResult(
            name="evidence_grades",
            status="PASS",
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
                status="NEEDS_REVIEW",
                summary="External sources section lists URLs without a graded evidence table.",
                evidence=(f"Section '{sec.heading}' at L{sec.start_line}-L{sec.end_line}",),
            )

    return CheckResult(
        name="evidence_grades",
        status="PASS",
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
            for fig in extract_decimal_figures(line):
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
            status="NEEDS_REVIEW",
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
            status="FAIL",
            summary=f"Baseline metric(s) missing at printed precision in report: {', '.join(missing)}.",
            evidence=tuple(matched_ev + [f"Missing baseline metric: {m}" for m in missing]),
        )

    return CheckResult(
        name="baseline_reproduced",
        status="PASS",
        summary=f"All {len(metrics)} baseline metric(s) reproduced to exact printed precision.",
        evidence=tuple(matched_ev),
    )


def _matches_any_glob(name: str, patterns: tuple[str, ...]) -> bool:
    low = name.lower()
    return any(glob_to_regex(pat.lower()).match(low) is not None for pat in patterns)


def _check_git_preregistration_order(
    repo_root: Path,
    brief_path: Path,
    report_path: Path,
    logs_dir: Path,
    manifest: dict[str, Any],
    manifest_path: Path | None = None,
) -> CheckResult:
    rc_git, _, _ = _run_git(repo_root, ["rev-parse", "--is-inside-work-tree"])
    if rc_git != 0:
        return CheckResult(
            name="git_preregistration_order",
            status="FAIL",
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
            status="FAIL",
            summary="No registration or hypothesis file found to verify commit ordering.",
            evidence=(),
        )
    if not output_files:
        return CheckResult(
            name="git_preregistration_order",
            status="NEEDS_REVIEW",
            summary="No output artifacts found in logs directory or report path.",
            evidence=(),
        )

    root_res = repo_root.resolve()
    reg_commits: list[tuple[str, str, int, str, int]] = []
    for rf in reg_files:
        try:
            rel = rf.relative_to(root_res).as_posix()
        except ValueError:
            continue
        first_info = _git_first_commit(root_res, rel)
        if first_info is None:
            return CheckResult(
                name="git_preregistration_order",
                status="FAIL",
                summary=f"Registration file '{rel}' has no Git commit history.",
                evidence=(f"untracked registration file: {rel}",),
            )
        latest_info = _git_latest_commit(root_res, rel) or first_info
        reg_commits.append((rel, first_info[0], first_info[1], latest_info[0], latest_info[1]))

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

    if not out_commits:
        return CheckResult(
            name="git_preregistration_order",
            status="NEEDS_REVIEW",
            summary="Output artifacts are not yet committed to Git.",
            evidence=tuple(f"uncommitted output: {u}" for u in untracked_outputs[:8]),
        )

    fail_evidence: list[str] = []
    review_evidence: list[str] = []
    pass_evidence: list[str] = []

    for r_rel, r_first_sha, r_first_ts, r_latest_sha, r_latest_ts in reg_commits:
        for o_rel, o_sha, o_ts in out_commits:
            if r_first_sha == o_sha:
                review_evidence.append(
                    f"Same-commit introduction: {r_rel} and {o_rel} both first committed in {r_first_sha[:10]}"
                )
            elif _git_is_ancestor(root_res, o_sha, r_first_sha):
                fail_evidence.append(
                    f"Post-hoc registration: {o_rel} ({o_sha[:10]} @ {o_ts}) predates "
                    f"{r_rel} ({r_first_sha[:10]} @ {r_first_ts})"
                )
            elif _git_is_ancestor(root_res, r_first_sha, o_sha):
                # Registration was introduced before output; verify it was not rewritten post-hoc.
                if r_latest_sha == r_first_sha or (
                    r_latest_sha != o_sha and _git_is_ancestor(root_res, r_latest_sha, o_sha)
                ):
                    pass_evidence.append(
                        f"{r_rel} ({r_latest_sha[:10]} @ {r_latest_ts}) -> {o_rel} ({o_sha[:10]} @ {o_ts})"
                    )
                elif r_latest_sha == o_sha:
                    review_evidence.append(
                        f"Same-commit registration edit: {r_rel} modified in {r_latest_sha[:10]} "
                        f"alongside {o_rel}"
                    )
                elif _git_is_ancestor(root_res, o_sha, r_latest_sha) or o_ts < r_latest_ts:
                    fail_evidence.append(
                        f"Post-hoc registration edit: {r_rel} modified in "
                        f"{r_latest_sha[:10]} @ {r_latest_ts} after {o_rel} ({o_sha[:10]} @ {o_ts})"
                    )
                else:
                    review_evidence.append(
                        f"Non-linear commit ancestry between {r_rel} edit ({r_latest_sha[:10]}) "
                        f"and {o_rel} ({o_sha[:10]})"
                    )
            elif o_ts < r_first_ts:
                fail_evidence.append(
                    f"Timestamp order violation: {o_rel} ({o_sha[:10]} @ {o_ts}) < "
                    f"{r_rel} ({r_first_sha[:10]} @ {r_first_ts})"
                )
            else:
                review_evidence.append(
                    f"Non-linear commit ancestry between {r_rel} ({r_first_sha[:10]}) and {o_rel} ({o_sha[:10]})"
                )

    if fail_evidence:
        return CheckResult(
            name="git_preregistration_order",
            status="FAIL",
            summary="Output artifact(s) predate registration/hypothesis commit or edit in Git history.",
            evidence=tuple(fail_evidence[:10]),
        )
    if review_evidence:
        return CheckResult(
            name="git_preregistration_order",
            status="NEEDS_REVIEW",
            summary="Registration and output artifact(s) share a commit or lack linear ancestry.",
            evidence=tuple(review_evidence[:10]),
        )
    return CheckResult(
        name="git_preregistration_order",
        status="PASS",
        summary="Every registration/hypothesis file was finalized strictly before its output artifacts.",
        evidence=tuple(pass_evidence[:10]),
    )


def _check_paired_deltas_and_intervals(
    tables: tuple[MarkdownTable, ...],
    sections: tuple[MarkdownSection, ...],
) -> CheckResult:
    section_body_by_heading = {s.heading: strip_fenced_code_blocks(s.body) for s in sections}
    failures: list[str] = []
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
        section_text = section_body_by_heading.get(tbl.section_heading, "")
        has_interval = _INTERVAL_RE.search(table_flat) is not None
        has_exact_disclosure = (
            _EXACT_COUNT_DISCLOSURE_RE.search(table_flat) is not None
            or _EXACT_COUNT_DISCLOSURE_RE.search(section_text) is not None
        )

        problems: list[str] = []
        if non_delta_numeric_cols < 2:
            problems.append("missing paired underlying baseline/treatment columns")
        if not has_interval and not has_exact_disclosure:
            problems.append(
                "missing uncertainty interval ([lo, hi] / 95% CI) or exact-count disclosure"
            )
        if problems:
            failures.append(
                f"Delta table at L{tbl.start_line}-L{tbl.end_line}: {'; '.join(problems)}"
            )

    if failures:
        return CheckResult(
            name="paired_deltas_and_intervals",
            status="FAIL",
            summary=f"{len(failures)} delta table(s) fail paired-quantity or interval requirements.",
            evidence=tuple(failures[:10]),
        )
    return CheckResult(
        name="paired_deltas_and_intervals",
        status="PASS",
        summary=(
            f"All {checked} delta table(s) report paired quantities and intervals/disclosures."
            if checked
            else "No delta tables requiring interval checks."
        ),
        evidence=(),
    )


def _check_cited_artifacts_exist(
    report_text: str,
    repo_root: Path,
    report_path: Path,
    logs_dir: Path,
) -> CheckResult:
    cleaned = strip_fenced_code_blocks(report_text)
    root_res = repo_root.resolve()
    in_git = _run_git(root_res, ["rev-parse", "--is-inside-work-tree"])[0] == 0

    refs: list[tuple[int, str]] = []
    seen: set[str] = set()
    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        candidates: list[str] = []
        for m in _MD_LINK_RE.finditer(line):
            candidates.append(m.group(1).strip())
        for m in _BACKTICK_RE.finditer(line):
            candidates.append(m.group(1).strip())
        for raw in candidates:
            low = raw.lower()
            if (
                not raw
                or raw.startswith(("#", "-", "$", "/"))
                or any(ch.isspace() for ch in raw)
                or any(ch in raw for ch in ("*", "?", "<", ">"))
                or low.startswith(("http://", "https://", "mailto:", "conversation://"))
            ):
                continue
            clean_ref = raw.split("#", 1)[0].split("?", 1)[0]
            if ":" in clean_ref:
                left, right = clean_ref.rsplit(":", 1)
                if right.isdigit():
                    clean_ref = left
            ext = Path(clean_ref).suffix.lower()
            if ext not in _ALL_ARTIFACT_EXTENSIONS:
                continue
            if clean_ref not in seen:
                seen.add(clean_ref)
                refs.append((lineno, clean_ref))

    missing_ev: list[str] = []
    untracked_ev: list[str] = []
    ok_count = 0

    for lineno, ref in refs:
        found_path: Path | None = None
        for base in (root_res, report_path.parent.resolve(), logs_dir.resolve()):
            cand = (base / ref).resolve()
            if cand.is_file():
                found_path = cand
                break
        if found_path is None:
            missing_ev.append(f"L{lineno}: cited artifact not found on disk: {ref}")
            continue
        ext = found_path.suffix.lower()
        if in_git and (ext in _SCRIPT_EXTENSIONS or ext in _TEXT_LOG_EXTENSIONS):
            try:
                rel = found_path.relative_to(root_res).as_posix()
            except ValueError:
                untracked_ev.append(f"L{lineno}: cited artifact outside repo root: {ref}")
                continue
            if not _git_is_tracked(root_res, rel):
                untracked_ev.append(f"L{lineno}: cited script/log is untracked in Git: {rel}")
                continue
        ok_count += 1

    issues = missing_ev + untracked_ev
    if issues:
        return CheckResult(
            name="cited_artifacts_exist",
            status="FAIL",
            summary=f"{len(issues)} cited script/artifact issue(s) found.",
            evidence=tuple(issues[:12]),
        )
    return CheckResult(
        name="cited_artifacts_exist",
        status="PASS",
        summary=f"All {ok_count} cited script and artifact path(s) exist and are Git-tracked.",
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
            status="FAIL",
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

    exp = manifest.get("experiment")
    if isinstance(exp, dict) and isinstance(exp.get("allowed_write_paths"), list):
        for raw_p in exp["allowed_write_paths"]:
            if isinstance(raw_p, str) and raw_p.strip():
                norm = raw_p.strip().replace("\\", "/").strip("/")
                if norm and norm != "." and norm not in allowed_dirs:
                    allowed_dirs.append(norm)

    if not tracked_targets:
        return CheckResult(
            name="path_containment",
            status="NEEDS_REVIEW",
            summary="Experiment files reside outside the specified repository root.",
            evidence=(),
        )

    rc, out, _ = _run_git(root_res, ["log", "--format=%H", "--", *tracked_targets])
    commits = list(dict.fromkeys(ln.strip() for ln in out.splitlines() if ln.strip())) if rc == 0 else []
    if not commits:
        return CheckResult(
            name="path_containment",
            status="NEEDS_REVIEW",
            summary="No Git commits found touching the declared experiment files.",
            evidence=(),
        )

    def _is_allowed(rel_path: str) -> bool:
        norm = rel_path.replace("\\", "/").lstrip("./")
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
            status="FAIL",
            summary=f"{len(violations)} out-of-scope file write(s) detected in experiment commits.",
            evidence=tuple(violations[:12]),
        )

    return CheckResult(
        name="path_containment",
        status="PASS",
        summary=f"All {len(commits)} experiment commit(s) stayed strictly inside declared paths.",
        evidence=(f"Allowed dirs: {', '.join(allowed_dirs) or '(exact declared files)'}",),
    )


def audit_report(
    *,
    brief_path: Path,
    report_path: Path,
    logs_dir: Path,
    repo_root: Path | None = None,
    manifest_path: Path | None = None,
) -> ReportAudit:
    """Run all 7 preregistered experiment & report integrity checks."""
    resolved_brief = brief_path.resolve()
    resolved_report = report_path.resolve()
    resolved_logs = logs_dir.resolve()
    resolved_root = repo_root.resolve() if repo_root is not None else _infer_repo_root(resolved_report)

    manifest: dict[str, Any] = {}
    if manifest_path is not None and manifest_path.is_file():
        manifest = load_toml_text(manifest_path.read_text(encoding="utf-8"))

    brief_text = resolved_brief.read_text(encoding="utf-8", errors="replace")
    report_text = resolved_report.read_text(encoding="utf-8", errors="replace")
    sections = parse_markdown_sections(report_text)
    tables = parse_markdown_tables(report_text)

    checks = (
        _check_answer_first(brief_text, report_text, sections, manifest),
        _check_evidence_grades(report_text, tables, manifest),
        _check_baseline_reproduced(brief_text, report_text, manifest),
        _check_git_preregistration_order(
            resolved_root,
            resolved_brief,
            resolved_report,
            resolved_logs,
            manifest,
            manifest_path=manifest_path,
        ),
        _check_paired_deltas_and_intervals(tables, sections),
        _check_cited_artifacts_exist(report_text, resolved_root, resolved_report, resolved_logs),
        _check_path_containment(
            resolved_root,
            resolved_brief,
            resolved_report,
            resolved_logs,
            manifest_path,
            manifest,
        ),
    )

    return ReportAudit(
        brief_path=str(resolved_brief),
        report_path=str(resolved_report),
        logs_dir=str(resolved_logs),
        repo_root=str(resolved_root),
        checks=checks,
    )


def _infer_repo_root(start: Path) -> Path:
    cur = start.parent if start.is_file() else start
    for cand in (cur, *cur.parents):
        if (cand / ".git").exists():
            return cand
    return cur


def format_report_audit(audit: ReportAudit) -> str:
    """Render a human-readable multi-line check-report summary."""
    lines = [
        "Epistemic Hooks - Preregistered Report Audit",
        "--------------------------------------------",
        f"Brief  : {audit.brief_path}",
        f"Report : {audit.report_path}",
        f"Logs   : {audit.logs_dir}",
        f"Root   : {audit.repo_root}",
        "",
    ]
    for chk in audit.checks:
        lines.append(f"[{chk.status:12s}] {chk.name}: {chk.summary}")
        for ev in chk.evidence:
            lines.append(f"               - {ev}")
    verdict = "PASS" if audit.passed else "FAIL"
    lines.append("")
    lines.append(f"Overall: {verdict} (exit_code={audit.exit_code})")
    return "\n".join(lines)
