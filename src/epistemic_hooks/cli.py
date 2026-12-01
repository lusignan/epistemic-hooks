"""CLI entrypoint for stdin hook dispatch, --explain diagnostics, and check-report."""
from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .adapters import HookDecision, decide, evaluate_payload, fail_open_response
from .config import EpistemicConfig, _load_json_layer
from .prereg import audit_report, format_report_audit


def format_explanation(decision: HookDecision) -> str:
    """Format a HookDecision as a human-readable diagnostic summary."""
    rules_str = ", ".join(decision.rule_ids) if decision.rule_ids else "(none)"
    flags_str = ", ".join(decision.turn_flags) if decision.turn_flags else "(none)"
    sources_str = ", ".join(decision.config_sources) if decision.config_sources else "defaults"
    resp_json = json.dumps(decision.response, separators=(",", ":"))
    lines = [
        "Epistemic Hooks Explanation",
        "---------------------------",
        f"Harness         : {decision.harness}",
        f"Event           : {decision.event}",
        f"Action          : {decision.action}",
        f"Rule IDs        : {rules_str}",
        f"Reason          : {decision.reason or '(allow silently)'}",
        f"Turn flags      : {flags_str}",
        f"Config sources  : {sources_str}",
    ]
    if decision.config_warnings:
        lines.append(f"Config warnings : {'; '.join(decision.config_warnings)}")
    lines.append(f"Hook response   : {resp_json}")
    return "\n".join(lines)


def _sample_explain_payload(harness: str, event: str) -> dict[str, Any]:
    if harness == "claude-code":
        if event in ("Stop", "SubagentStop"):
            return {
                "hook_event_name": event,
                "stop_hook_active": False,
                "last_assistant_message": "There is no data in the table for region eu-west.",
            }
        return {
            "hook_event_name": "PreToolUse",
            "tool_name": "Edit",
            "tool_input": {
                "file_path": "STATUS.md",
                "old_string": "p99 latency: pending",
                "new_string": "p99 latency: 142.85 ms",
            },
        }
    if event in ("Stop", "SubagentStop"):
        return {
            "hookEventName": event,
            "continuationActive": False,
            "lastAssistantMessage": "There is no data in the table for region eu-west.",
        }
    return {
        "hookEventName": "PreToolUse",
        "toolCall": {
            "name": "edit_file",
            "args": {
                "Path": "STATUS.md",
                "Target": "p99 latency: pending",
                "Replacement": "p99 latency: 142.85 ms",
            },
        },
    }


def _run_explain(argv: list[str]) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="epistemic-hooks --explain",
        description="Inspect epistemic-hooks evaluation and exact wire response.",
    )
    parser.add_argument("--explain", action="store_true", help="Explain hook decision.")
    parser.add_argument(
        "--harness",
        choices=("auto", "antigravity", "claude-code"),
        default="auto",
        help="Harness wire schema (default: auto).",
    )
    parser.add_argument(
        "--event",
        choices=("", "PreToolUse", "Stop", "SubagentStop"),
        default="",
        help="Optional hook event override.",
    )
    parser.add_argument(
        "--payload-file",
        default="",
        help="Path to a JSON hook payload file (reads stdin or demo payload if omitted).",
    )
    parser.add_argument("--cwd", default="", help="Workspace directory for config discovery.")
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="Render a human-readable multi-line diagnostic report.",
    )
    args = parser.parse_args(argv)

    payload: dict[str, Any]
    if args.payload_file:
        p = Path(args.payload_file)
        if not p.is_file():
            print(f"Error: payload file not found: {args.payload_file}", file=sys.stderr)
            return 2
        try:
            loaded = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"Error: invalid JSON in payload file: {exc}", file=sys.stderr)
            return 2
        payload = loaded if isinstance(loaded, dict) else {}
    elif not sys.stdin.isatty():
        raw_stdin = sys.stdin.read().strip()
        if raw_stdin:
            try:
                loaded = json.loads(raw_stdin)
                payload = loaded if isinstance(loaded, dict) else {}
            except ValueError as exc:
                print(f"Error: invalid JSON on stdin: {exc}", file=sys.stderr)
                return 2
        else:
            effective_harness = "antigravity" if args.harness == "auto" else args.harness
            payload = _sample_explain_payload(effective_harness, args.event or "PreToolUse")
    else:
        effective_harness = "antigravity" if args.harness == "auto" else args.harness
        payload = _sample_explain_payload(effective_harness, args.event or "PreToolUse")

    decision = evaluate_payload(
        payload,
        harness_override=args.harness,
        event_override=args.event,
        cwd_override=args.cwd,
    )

    if args.pretty:
        print(format_explanation(decision))
    else:
        report = {
            "harness": decision.harness,
            "event": decision.event,
            "action": decision.action,
            "rule_ids": list(decision.rule_ids),
            "reason": decision.reason,
            "turn_flags": list(decision.turn_flags),
            "config_sources": list(decision.config_sources),
            "config_warnings": list(decision.config_warnings),
            "response": decision.response,
        }
        print(json.dumps(report, indent=2))
    return 0


def _run_check_report(argv: list[str]) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="epistemic-hooks check-report",
        description="Validate a Git-preregistered experiment brief, report, and logs.",
    )
    parser.add_argument("--brief", required=True, help="Path to the preregistered brief/hypothesis.")
    parser.add_argument("--report", required=True, help="Path to the experiment report Markdown.")
    parser.add_argument("--logs", required=True, help="Directory containing output logs/artifacts.")
    parser.add_argument("--root", default="", help="Optional Git repository root directory.")
    parser.add_argument("--manifest", default="", help="Optional TOML preregistration manifest.")
    parser.add_argument("--config", default="", help="Optional path to an epistemic.json config file.")
    parser.add_argument(
        "--strict-reader",
        action="store_true",
        help="Treat any needs_reader check verdict as an audit failure (exit 1).",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    args = parser.parse_args(argv)

    brief_path = Path(args.brief)
    report_path = Path(args.report)
    logs_dir = Path(args.logs)
    manifest_path = Path(args.manifest) if args.manifest else None
    config_path = Path(args.config) if args.config else None
    repo_root = Path(args.root) if args.root else None

    if not brief_path.is_file():
        print(f"Error: brief file not found: {args.brief}", file=sys.stderr)
        return 2
    if not report_path.is_file():
        print(f"Error: report file not found: {args.report}", file=sys.stderr)
        return 2
    if not logs_dir.is_dir():
        print(f"Error: logs directory not found: {args.logs}", file=sys.stderr)
        return 2
    if manifest_path is not None and not manifest_path.is_file():
        print(f"Error: manifest file not found: {args.manifest}", file=sys.stderr)
        return 2
    if config_path is not None and not config_path.is_file():
        print(f"Error: config file not found: {args.config}", file=sys.stderr)
        return 2
    if repo_root is not None and not repo_root.is_dir():
        print(f"Error: root directory not found: {args.root}", file=sys.stderr)
        return 2

    loaded_cfg: EpistemicConfig | None = None
    if config_path is not None:
        warnings: list[str] = []
        loaded_cfg = _load_json_layer(
            EpistemicConfig.default(),
            config_path,
            warnings,
            require_exists=True,
        )

    audit = audit_report(
        brief_path=brief_path,
        report_path=report_path,
        logs_dir=logs_dir,
        repo_root=repo_root,
        manifest_path=manifest_path,
        config=loaded_cfg,
        strict_reader=True if args.strict_reader else None,
    )
    if args.as_json:
        print(json.dumps(audit.to_dict(), indent=2))
    else:
        print(format_report_audit(audit))
    return audit.exit_code


def _run_stdin_hook() -> int:
    try:
        raw = sys.stdin.read()
    except OSError:
        print(json.dumps({"decision": "allow"}))
        return 0

    stripped = raw.strip()
    if not stripped:
        print(json.dumps({"decision": "allow"}))
        return 0

    try:
        parsed = json.loads(stripped)
    except ValueError:
        # Fail-open on malformed JSON; detect Claude Code hint if present.
        if '"hook_event_name"' in stripped or '"tool_name"' in stripped or '"stop_hook_active"' in stripped:
            print("{}")
        else:
            print(json.dumps({"decision": "allow"}))
        return 0

    if not isinstance(parsed, dict):
        print(json.dumps({"decision": "allow"}))
        return 0

    try:
        resp = decide(parsed)
    except Exception:
        resp = fail_open_response("antigravity", "PreToolUse")
    print(json.dumps(resp, separators=(",", ":")))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Primary CLI entrypoint supporting stdin hooks, --explain, and check-report."""
    args_list = list(sys.argv[1:] if argv is None else argv)

    if args_list and args_list[0] == "check-report":
        return _run_check_report(args_list[1:])

    if "--explain" in args_list:
        return _run_explain(args_list)

    if "--help" in args_list or "-h" in args_list:
        print(
            "Usage:\n"
            "  epistemic-hooks                        Read hook JSON from stdin and write decision JSON\n"
            "  epistemic-hooks --explain [options]    Inspect hook classification and wire output\n"
            "  epistemic-hooks check-report [options] Validate Git-preregistered experiment report\n"
        )
        return 0

    return _run_stdin_hook()
