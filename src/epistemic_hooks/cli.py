"""CLI entrypoint for stdin hook dispatch, --explain diagnostics, and check-report."""
from __future__ import annotations

import json
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from .adapters import (
    DEFAULT_VAULT_UNLOCK_TTL_SECONDS,
    HookDecision,
    decide,
    evaluate_payload,
    fail_open_response,
    write_vault_unlock_receipt,
)
from .config import (
    EpistemicConfig,
    _load_config_file_layer,
    load_config,
    resolve_shared_state_root,
)
from .prereg import (
    append_trial_record,
    audit_report,
    audit_trial_ledger,
    compact_trial_ledger,
    format_report_audit,
    format_trial_audit,
    format_trial_compact,
)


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
    if harness == "gemini-cli":
        if event == "AfterTool":
            return {
                "hook_event_name": "AfterTool",
                "tool_name": "run_shell_command",
                "tool_input": {"command": "pytest -q"},
            }
        if event == "BeforeToolSelection":
            return {"hook_event_name": "BeforeToolSelection"}
        return {
            "hook_event_name": "BeforeTool",
            "tool_name": "replace",
            "tool_input": {
                "file_path": "STATUS.md",
                "old_string": "p99 latency: pending",
                "new_string": "p99 latency: 142.85 ms",
            },
        }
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
        choices=("auto", "antigravity", "claude-code", "gemini-cli"),
        default="auto",
        help="Harness wire schema (default: auto).",
    )
    parser.add_argument(
        "--event",
        choices=(
            "",
            "PreToolUse",
            "PostToolUse",
            "Stop",
            "SubagentStop",
            "BeforeTool",
            "AfterTool",
            "BeforeToolSelection",
        ),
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
            default_event = "BeforeTool" if effective_harness == "gemini-cli" else "PreToolUse"
            payload = _sample_explain_payload(effective_harness, args.event or default_event)
    else:
        effective_harness = "antigravity" if args.harness == "auto" else args.harness
        default_event = "BeforeTool" if effective_harness == "gemini-cli" else "PreToolUse"
        payload = _sample_explain_payload(effective_harness, args.event or default_event)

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
    parser.add_argument(
        "--pre-commit",
        action="store_true",
        help=(
            "Pass git_preregistration_order and cited_artifacts_exist when every registration/hypothesis "
            "file is already committed cleanly in HEAD while output logs and report await commit."
        ),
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
        loaded_cfg = _load_config_file_layer(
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
        pre_commit=bool(args.pre_commit),
    )
    if args.as_json:
        print(json.dumps(audit.to_dict(), indent=2))
    else:
        print(format_report_audit(audit))
    return audit.exit_code


def _run_record_trial(argv: list[str]) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="epistemic-hooks record-trial",
        description="Append a monotonic trial entry to the git-reset-proof trial ledger.",
    )
    parser.add_argument("--cwd", default="", help="Workspace directory (default: current directory).")
    parser.add_argument("--label", default="", help="Optional trial label or description.")
    parser.add_argument("--metric", default="", help="Optional observed metric value.")
    parser.add_argument(
        "--status",
        choices=("", "keep", "discard"),
        default="",
        help="Optional trial disposition (keep or discard).",
    )
    parser.add_argument("--command", default="", help="Optional command string hashed for cmd_sha256.")
    parser.add_argument(
        "--brief",
        default="",
        help="Optional preregistration brief path to hash and bind into this trial row.",
    )
    parser.add_argument(
        "--z-stat",
        type=float,
        default=None,
        help="Optional observed z-statistic to record in the trial ledger.",
    )
    args = parser.parse_args(argv)

    root = Path(args.cwd).resolve() if args.cwd else Path.cwd()
    if not root.is_dir():
        print(f"Error: working directory not found: {args.cwd}", file=sys.stderr)
        return 2

    brief_p: Path | None = None
    if args.brief:
        cand_b = Path(args.brief)
        brief_p = cand_b if cand_b.is_absolute() else (root / cand_b)
        if not brief_p.is_file():
            print(f"Error: brief file not found: {args.brief}", file=sys.stderr)
            return 2

    conf = load_config(cwd=str(root))
    ledger_cfg = Path(conf.trial_ledger_path)
    ledger_path = ledger_cfg if ledger_cfg.is_absolute() else (root / ledger_cfg)

    row = append_trial_record(
        ledger_path,
        cmd=args.command,
        label=args.label,
        metric=args.metric,
        status=args.status,
        z_stat=args.z_stat,
        brief_path=brief_p,
        workspace_root=root,
    )
    out = dict(row)
    out["ledger_path"] = str(ledger_path)
    print(json.dumps(out, indent=2))
    return 0


def _resolve_cli_ledger_path(root: Path, conf: EpistemicConfig) -> Path:
    ledger_cfg = Path(conf.trial_ledger_path)
    if ledger_cfg.is_absolute():
        return ledger_cfg
    shared_root = resolve_shared_state_root(str(root))
    if shared_root is not None:
        shared_candidate = shared_root / ledger_cfg
        if shared_candidate.is_file() or not (root / ledger_cfg).is_file():
            return shared_candidate
    return root / ledger_cfg


def _run_audit_trials(argv: list[str]) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="epistemic-hooks audit-trials",
        description="Read-only diagnostics for the monotonic epistemic trial ledger.",
    )
    parser.add_argument("--cwd", default="", help="Workspace directory (default: current directory).")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    args = parser.parse_args(argv)

    root = Path(args.cwd).resolve() if args.cwd else Path.cwd()
    if not root.is_dir():
        print(f"Error: working directory not found: {args.cwd}", file=sys.stderr)
        return 2

    conf = load_config(cwd=str(root))
    ledger_path = _resolve_cli_ledger_path(root, conf)
    summary = audit_trial_ledger(ledger_path, alpha=conf.check_report.hurdle_alpha)
    if args.as_json:
        print(json.dumps(summary, indent=2))
    else:
        print(format_trial_audit(summary))
    return 0


def _run_compact_trials(argv: list[str]) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="epistemic-hooks compact-trials",
        description="Losslessly deduplicate brief_hashes in an existing epistemic_trials.jsonl ledger.",
    )
    parser.add_argument("--cwd", default="", help="Workspace directory (default: current directory).")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    args = parser.parse_args(argv)

    root = Path(args.cwd).resolve() if args.cwd else Path.cwd()
    if not root.is_dir():
        print(f"Error: working directory not found: {args.cwd}", file=sys.stderr)
        return 2

    conf = load_config(cwd=str(root))
    ledger_path = _resolve_cli_ledger_path(root, conf)
    try:
        result = compact_trial_ledger(ledger_path)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps(result, indent=2))
    else:
        print(format_trial_compact(result))
    return 0


def _run_unlock_vault(argv: list[str]) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="epistemic-hooks unlock-vault",
        description="Write an HMAC-authenticated holdout-vault unlock receipt for authorized evaluation.",
    )
    parser.add_argument("--cwd", default="", help="Workspace directory (default: current directory).")
    parser.add_argument("--reason", required=True, help="Explicit reason authorizing holdout access.")
    parser.add_argument(
        "--single-use",
        action="store_true",
        help="Mark receipt single-use so the first authorized vault access consumes it.",
    )
    parser.add_argument(
        "--ttl-seconds",
        type=int,
        default=DEFAULT_VAULT_UNLOCK_TTL_SECONDS,
        help="Receipt validity duration in seconds when --expires-at is omitted.",
    )
    parser.add_argument(
        "--expires-at",
        default="",
        help="Optional explicit ISO-8601 UTC expiry timestamp for the receipt.",
    )
    args = parser.parse_args(argv)

    if not args.reason.strip():
        print("Error: --reason must be a non-empty string.", file=sys.stderr)
        return 2
    if args.ttl_seconds <= 0 and not args.expires_at.strip():
        print("Error: --ttl-seconds must be a positive integer.", file=sys.stderr)
        return 2

    root = Path(args.cwd).resolve() if args.cwd else Path.cwd()
    if not root.is_dir():
        print(f"Error: working directory not found: {args.cwd}", file=sys.stderr)
        return 2

    conf = load_config(cwd=str(root))
    receipt_cfg = Path(conf.vault_unlock_receipt)
    receipt_path = receipt_cfg if receipt_cfg.is_absolute() else (root / receipt_cfg)
    shared_root = resolve_shared_state_root(str(root))
    bound_workspace = shared_root if shared_root is not None else root

    try:
        receipt = write_vault_unlock_receipt(
            receipt_path,
            reason=args.reason,
            single_use=args.single_use,
            workspace_root=bound_workspace,
            expires_at=args.expires_at.strip() or None,
            ttl_seconds=args.ttl_seconds,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    out = dict(receipt)
    out["receipt_path"] = str(receipt_path)
    print(json.dumps(out, indent=2))
    return 0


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
        # Fail-open on malformed JSON; detect Claude Code or Gemini CLI hints if present.
        if (
            '"hook_event_name"' in stripped
            or '"tool_name"' in stripped
            or '"stop_hook_active"' in stripped
            or '"BeforeTool"' in stripped
            or '"AfterTool"' in stripped
            or '"BeforeToolSelection"' in stripped
        ):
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


def _add_flags(p: Any, flags: Sequence[str]) -> Any:
    for s in ("--cwd", "--state-dir", *flags):
        if s.endswith("?"):
            p.add_argument(s[:-1], action="store_true")
        elif s.endswith((":f", ":f0")):
            p.add_argument(s.split(":")[0], type=float, required=s.endswith(":f"), default=None)
        else:
            p.add_argument(s[:-1] if s.endswith("!") else s, required=s.endswith("!"), default="")
    return p


def _jarg(raw: str) -> Any:
    return json.loads(Path(raw[1:]).read_text(encoding="utf-8") if raw.startswith("@") else raw)


def _cli_json(a: Any, fn: Callable[[Path, str | None], Any], gate_key: str = "") -> int:
    try:
        root = Path(a.cwd).resolve() if a.cwd else Path.cwd()
        if not root.is_dir():
            raise ValueError(f"working directory not found: {a.cwd}")
        out = fn(root, a.state_dir or None)
    except (OSError, ValueError, TypeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2))
    return 1 if gate_key and isinstance(out, dict) and not out.get(gate_key) else 0


def _run_sub(
    prog: str,
    cmds: dict[str, tuple[tuple[str, ...], Callable[[Any, Path, str | None], Any]]],
    argv: list[str],
    gate: tuple[str, str] | dict[str, str] = ("", ""),
) -> int:
    import argparse

    p = argparse.ArgumentParser(prog=prog)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, (flags, _) in cmds.items():
        _add_flags(sub.add_parser(name), flags)
    a = p.parse_args(argv)
    gate_key = (
        gate.get(a.cmd, "")
        if isinstance(gate, dict)
        else (gate[1] if a.cmd == gate[0] else "")
    )
    return _cli_json(a, lambda root, sd: cmds[a.cmd][1](a, root, sd), gate_key)


def _run_loop(argv: list[str]) -> int:
    from . import scientific_loop as sl

    return _run_sub("epistemic-hooks loop", {
        "open": (("--case-id!", "--domain!", "--dataset!", "--split!", "--metric!", "--baseline!", "--slice!", "--loss:f", "--hurdle:f", "--fit-cmd!", "--probes-json", "--miss", "--decomposition", "--higher-is-better?", "--direction-json"), lambda a, r, sd: sl.open_case(r, a.case_id, domain=a.domain, dataset=a.dataset, split=a.split, metric=a.metric, baseline=a.baseline, slice=a.slice, loss=a.loss, hurdle=a.hurdle, fit_cmd=a.fit_cmd, probes=_jarg(a.probes_json) if a.probes_json else (), miss=a.miss, decomposition=a.decomposition, lower_is_better=not a.higher_is_better, direction=_jarg(a.direction_json) if a.direction_json else None, state_dir=sd)),
        "lock-spec": (("--case-id!", "--mechanism!", "--direction-json", "--probe-id", "--observed-sign", "--contrast-value:f0", "--elapsed-seconds:f0", "--allow-deferred?"), lambda a, r, sd: sl.lock_case_spec(r, a.case_id, mechanism=a.mechanism, direction=_jarg(a.direction_json) if a.direction_json else None, probe_id=a.probe_id, observed_sign=a.observed_sign or 1, contrast_value=0.0 if a.contrast_value is None else a.contrast_value, elapsed_seconds=a.elapsed_seconds, allow_deferred=a.allow_deferred, state_dir=sd)),
        "gate-fit": (("--case-id!", "--fit-cmd!", "--allow-deferred?"), lambda a, r, sd: sl.gate_registered_fit(r, a.case_id, a.fit_cmd, allow_deferred=a.allow_deferred, state_dir=sd)),
        "finish": (("--case-id!", "--split!", "--metric!", "--loss:f", "--direction-json", "--notes", "--fit-cmd", "--z-stat:f0"), lambda a, r, sd: sl.finish_trial(r, a.case_id, split=a.split, metric=a.metric, loss=a.loss, direction=_jarg(a.direction_json) if a.direction_json else None, notes=a.notes, fit_cmd=a.fit_cmd, z_stat=a.z_stat, state_dir=sd)),
    }, argv, ("gate-fit", "allowed"))


def _run_harvest(argv: list[str]) -> int:
    from . import harvester as hv

    def _check_title(a: Any, _r: Path, _sd: str | None) -> dict[str, Any]:
        text = str(a.extracted_text or "")
        if a.extracted_file:
            p = Path(a.extracted_file)
            if not p.is_file():
                raise ValueError(f"extracted file not found: {a.extracted_file}")
            text = p.read_text(encoding="utf-8", errors="replace")
        elif not text:
            raise ValueError("Either --extracted-text or --extracted-file is required")
        return hv.verify_title_match(
            a.expected_title,
            text,
            0.50 if a.min_similarity is None else a.min_similarity,
        )

    return _run_sub("epistemic-hooks harvest", {
        "reserve": (("--harvest-id!", "--worker!", "--url", "--query", "--contrary?", "--ttl-seconds:f0"), lambda a, r, sd: hv.reserve(r, a.harvest_id, a.worker, url=a.url, query=a.query, contrary=a.contrary, ttl_seconds=300.0 if a.ttl_seconds is None else a.ttl_seconds, state_dir=sd)),
        "release": (("--harvest-id!", "--worker!", "--url", "--query", "--key", "--force?"), lambda a, r, sd: hv.release(r, a.harvest_id, a.worker, url=a.url, query=a.query, key=a.key, force=a.force, state_dir=sd)),
        "record": (("--harvest-id!", "--worker!", "--topic!", "--mechanism!", "--claim!", "--sign!", "--disconfirm", "--locator!", "--primary?", "--contrary?", "--passage", "--url", "--abstract-verified?", "--paywalled?", "--doi", "--pmid", "--database-source"), lambda a, r, sd: hv.record(r, a.harvest_id, worker=a.worker, topic=a.topic, mechanism=a.mechanism, claim=a.claim, sign=a.sign, disconfirm=a.disconfirm, locator=a.locator, primary=a.primary, contrary=a.contrary, passage=a.passage, url=a.url, abstract_verified=a.abstract_verified, paywalled=True if a.paywalled else None, doi=a.doi, pmid=a.pmid, database_source=a.database_source, state_dir=sd)),
        "annotate": (("--harvest-id!", "--record-id!", "--worker!", "--note!", "--disconfirm", "--status"), lambda a, r, sd: hv.annotate(r, a.harvest_id, a.record_id, worker=a.worker, note=a.note, disconfirm=a.disconfirm, status=a.status, state_dir=sd)),
        "close-wave": (("--harvest-id!", "--no-require-contrary?"), lambda a, r, sd: hv.close_wave(r, a.harvest_id, require_contrary=not a.no_require_contrary, state_dir=sd)),
        "batch": (("--harvest-id!", "--ops-json!"), lambda a, r, sd: hv.batch(r, a.harvest_id, _jarg(a.ops_json), state_dir=sd)),
        "check-title": (("--expected-title!", "--extracted-text", "--extracted-file", "--min-similarity:f0"), _check_title),
        "export": (("--harvest-id!", "--provenance-tier", "--out"), lambda a, r, sd: hv.export(r, a.harvest_id, provenance_tier=a.provenance_tier, out_path=a.out or None, state_dir=sd)),
    }, argv, {"close-wave": "closed", "check-title": "matched"})


def _run_focus(argv: list[str]) -> int:
    import argparse

    from .scientific_loop import project_focus

    a = _add_flags(argparse.ArgumentParser(prog="epistemic-hooks focus"), ("--session-id!", "--scope!", "--case-id", "--harvest-id", "--harvest-state-dir", "--candidates-json")).parse_args(argv)
    return _cli_json(a, lambda r, sd: project_focus(r, a.session_id, a.scope, case_id=a.case_id or None, candidate_directions=_jarg(a.candidates_json) if a.candidates_json else None, harvest_id=a.harvest_id or None, harvest_state_dir=a.harvest_state_dir or None, state_dir=sd))


def main(argv: Sequence[str] | None = None) -> int:
    """Primary CLI entrypoint supporting stdin hooks, --explain, check-report, record-trial, audit-trials, compact-trials, unlock-vault, loop, harvest, and focus."""
    args_list = list(sys.argv[1:] if argv is None else argv)

    if args_list and args_list[0] == "check-report":
        return _run_check_report(args_list[1:])

    if args_list and args_list[0] == "record-trial":
        return _run_record_trial(args_list[1:])

    if args_list and args_list[0] == "audit-trials":
        return _run_audit_trials(args_list[1:])

    if args_list and args_list[0] == "compact-trials":
        return _run_compact_trials(args_list[1:])

    if args_list and args_list[0] == "unlock-vault":
        return _run_unlock_vault(args_list[1:])

    if args_list and args_list[0] in ("loop", "harvest", "focus"):
        return {"loop": _run_loop, "harvest": _run_harvest, "focus": _run_focus}[args_list[0]](args_list[1:])

    if "--explain" in args_list:
        return _run_explain(args_list)

    if "--help" in args_list or "-h" in args_list:
        print(
            "Usage:\n"
            "  epistemic-hooks                          Read hook JSON from stdin and write decision JSON\n"
            "  epistemic-hooks --explain [options]      Inspect hook classification and wire output\n"
            "  epistemic-hooks check-report [options]   Validate Git-preregistered experiment report\n"
            "  epistemic-hooks record-trial [options]   Append a monotonic trial entry to the trial ledger\n"
            "  epistemic-hooks audit-trials [options]   Inspect trial ledger K, hurdle, size, bursts, and manifests\n"
            "  epistemic-hooks compact-trials [options] Losslessly deduplicate brief_hashes in the trial ledger\n"
            "  epistemic-hooks unlock-vault [options]   Write an atomic holdout-vault unlock receipt\n"
            "  epistemic-hooks loop <cmd> [options]     Run epistemic case preregistration and fit-gate loop (open|lock-spec|gate-fit|finish)\n"
            "  epistemic-hooks harvest <cmd> [options]  Run deduplicated primary-source harvester (reserve|release|record|annotate|close-wave|batch|check-title|export)\n"
            "  epistemic-hooks focus [options]          Emit deduplicated active cases, probes, nulls, and priors\n"
        )
        return 0

    return _run_stdin_hook()
