"""Single-repo epistemic case preregistration, null-memory deferral, fit gating, and focus."""
from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, TypeVar

from ._state_store import (
    LoopIntegrityError,
    canonical_json,
    now_iso,
    parse_sign,
    read_state,
    sha256_json,
    transact_state,
)
from .config import load_config, resolve_shared_state_root
from .prereg import append_trial_record

__all__ = ["MAX_PROBE_SECONDS", "LoopIntegrityError", "finish_trial", "gate_registered_fit", "lock_case_spec", "open_case", "project_focus"]
_T = TypeVar("_T")
MAX_PROBE_SECONDS, _COS_THR = 30.0, 0.85

def _req(cond: object, msg: str) -> None:
    if not cond:
        raise LoopIntegrityError(msg)

def _fin(raw: Any, lbl: str, nn: bool = False) -> float:
    _req(not isinstance(raw, bool) and isinstance(raw, (int, float)) and math.isfinite(float(raw)) and (not nn or float(raw) >= 0.0), f"{lbl} invalid")
    return float(raw)

def _ndir(raw: Any) -> dict[str, float]:
    pairs = ((str(k).strip(), v) for k, v in raw.items()) if isinstance(raw, Mapping) else (((str(i), v) for i, v in enumerate(raw)) if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)) else ())
    vec = {k: float(v) for k, v in pairs if k and not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(float(v))}
    norm = math.sqrt(sum(v * v for v in vec.values()))
    return {k: v / norm for k, v in sorted(vec.items())} if norm > 0.0 else {}

def _cos(a: Mapping[str, float], b: Mapping[str, float]) -> float:
    return max(-1.0, min(1.0, sum(float(v) * float(b[k]) for k, v in a.items() if k in b))) if a and b else 0.0

def _comp_nulls(d: Mapping[str, Any], c: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [n for n in d.get("null_memory", []) if isinstance(n, dict) and n.get("outcome") == "retained" and n.get("eval_contract_digest") == c["eval_contract_digest"] and math.isclose(float(n.get("baseline_loss", 0.0)), float(c["baseline_loss"]), rel_tol=1e-9, abs_tol=1e-12) and math.isclose(float(n.get("hurdle", 0.0)), float(c["hurdle"]), rel_tol=1e-9, abs_tol=1e-12)]

def _loop_tx(workspace: Path | str, state_dir: Path | str | None, fn: Callable[[dict[str, Any]], _T]) -> _T:
    return transact_state(workspace, fn, env_var="EPISTEMIC_LOOP_DIR", subdir="loop", filename="loop_store.json", state_dir=state_dir)

def open_case(workspace: Path | str, case_id: str, *, domain: str, dataset: str, split: str, metric: str, baseline: str, slice: str, loss: float, hurdle: float, fit_cmd: str, probes: Mapping[str, Mapping[str, Any]] | Sequence[Mapping[str, Any]] = (), miss: Any = "", decomposition: Any = "", lower_is_better: bool = True, direction: Sequence[float] | Mapping[str, float] | None = None, state_dir: Path | str | None = None) -> dict[str, Any]:
    cid, cmd = case_id.strip(), " ".join(fit_cmd.split())
    fields = {"domain": domain.strip(), "dataset": dataset.strip(), "split": split.strip(), "metric": metric.strip(), "baseline": baseline.strip(), "slice": slice.strip()}
    if isinstance(probes, Mapping):
        items = [(str(k).strip(), v) for k, v in probes.items()]
    else:
        _req(isinstance(probes, Sequence) and not isinstance(probes, (str, bytes)), "Invalid probes")
        items = [(str(p.get("probe_id", p.get("id", ""))).strip(), p) if isinstance(p, Mapping) else ("", {}) for p in probes]
    _req(bool(cid and cmd and all(fields.values())) and all(k and isinstance(v, Mapping) for k, v in items), "Invalid case contract, fit_cmd, or probes")
    pmap = {k: {"probe_id": k, "cost_seconds": _fin(v.get("cost_seconds", v.get("cost", 1.0)), "cost_seconds", True), "contrast": str(v.get("contrast", "difference")).strip().lower() or "difference", "threshold": _fin(v.get("threshold", 0.0), "threshold", True), "description": str(v.get("description", "")).strip()} for k, v in items}
    contract = {**fields, "lower_is_better": bool(lower_is_better), "baseline_loss": _fin(loss, "loss"), "hurdle": _fin(hurdle, "hurdle", True)}
    miss_c, decomp_c = json.loads(canonical_json(miss)), json.loads(canonical_json(decomposition))
    entry: dict[str, Any] = {**contract, "case_id": cid, "eval_contract_digest": sha256_json(contract), "probes": pmap, "fit_cmd": cmd, "fit_cmd_sha256": hashlib.sha256(cmd.encode("utf-8")).hexdigest(), "miss": miss_c, "decomposition": decomp_c, "direction": _ndir(direction) or _ndir(decomp_c) or _ndir(miss_c), "spec": None, "fit_gate": {"locked": False, "consumed": False, "token": "", "consumed_at": ""}, "trial": None, "opened_at": now_iso()}
    def _apply(d: dict[str, Any]) -> dict[str, Any]:
        cases = d.setdefault("cases", {})
        _req(cid not in cases, f"Case {cid!r} already open")
        cases[cid] = entry
        return dict(entry)
    return _loop_tx(workspace, state_dir, _apply)

def lock_case_spec(workspace: Path | str, case_id: str, *, mechanism: str, direction: Sequence[float] | Mapping[str, float] | None = None, probe_id: str = "", observed_sign: int | str = 1, contrast_value: float = 0.0, elapsed_seconds: float | None = None, allow_deferred: bool = False, state_dir: Path | str | None = None) -> dict[str, Any]:
    cid, mech, pid, obs, cval = case_id.strip(), mechanism.strip(), probe_id.strip(), parse_sign(observed_sign), _fin(contrast_value, "contrast_value")
    _req(bool(cid and mech) and obs != 0, "Invalid case_id, mechanism, or observed_sign")
    elapsed = None if elapsed_seconds is None else _fin(elapsed_seconds, "elapsed_seconds", True)
    _req(elapsed is None or elapsed < MAX_PROBE_SECONDS, f"Probe elapsed_seconds >= {MAX_PROBE_SECONDS}")
    def _apply(d: dict[str, Any]) -> dict[str, Any]:
        c = d.get("cases", {}).get(cid)
        _req(isinstance(c, dict) and c["spec"] is None and c["trial"] is None, f"Case {cid!r} missing or already locked")
        if pid and c["probes"]:
            _req(pid in c["probes"] and float(c["probes"][pid]["cost_seconds"]) < MAX_PROBE_SECONDS, f"Unknown or >=30s probe {pid!r}")
        wdir = _ndir(direction) or dict(c["direction"])
        mcos = max((_cos(wdir, n.get("normalized_residual_direction", {})) for n in _comp_nulls(d, c)), default=0.0) if wdir else 0.0
        warns = [f"Direction matches exact-contract falsified null (cos={mcos:.3f}); deferred"] if mcos >= _COS_THR else []
        deferred = mcos >= _COS_THR and not allow_deferred
        spec_sha = sha256_json({"case_id": cid, "contract": c["eval_contract_digest"], "mechanism": mech, "direction": wdir, "probe_id": pid, "observed_sign": obs, "contrast_value": cval, "fit_cmd_sha256": c["fit_cmd_sha256"]})
        c["spec"] = {"case_id": cid, "mechanism": mech, "direction": wdir, "probe_id": pid, "observed_sign": obs, "contrast_value": cval, "elapsed_seconds": elapsed, "spec_sha256": spec_sha, "fit_locked": not deferred, "deferred": deferred, "warnings": warns, "comparable_null_max_cos": mcos, "locked_at": now_iso()}
        c["fit_gate"] = {"locked": not deferred, "consumed": False, "token": spec_sha, "consumed_at": ""}
        return dict(c["spec"])
    return _loop_tx(workspace, state_dir, _apply)

def gate_registered_fit(workspace: Path | str, case_id: str, fit_cmd: str, *, allow_deferred: bool = False, state_dir: Path | str | None = None) -> dict[str, Any]:
    cid, cmd = case_id.strip(), " ".join(fit_cmd.split())
    csha = hashlib.sha256(cmd.encode("utf-8")).hexdigest()
    _req(bool(cid and cmd), "case_id and fit_cmd required")
    def _apply(d: dict[str, Any]) -> dict[str, Any]:
        c, used = d.get("cases", {}).get(cid), d.setdefault("consumed_specs", {})
        reason = "unknown_case" if not isinstance(c, dict) else ("spec_not_locked" if c["spec"] is None else ("fit_already_consumed" if c["fit_gate"]["consumed"] else (("deferred_exact_contract_null" if c["spec"].get("deferred") else "fit_not_locked") if not c["fit_gate"]["locked"] and not (allow_deferred and c["spec"].get("deferred")) else ("fit_cmd_mismatch" if csha != c["fit_cmd_sha256"] else ("spec_already_consumed" if str(c["fit_gate"]["token"]) in used else "")))))
        if reason or not isinstance(c, dict):
            return {"allowed": False, "consumed": False, "reason": reason, "case_id": cid}
        now, g, spec = now_iso(), c["fit_gate"], str(c["fit_gate"]["token"])
        g["locked"], g["consumed"], g["consumed_at"], used[spec] = False, True, now, cid
        return {"allowed": True, "consumed": True, "reason": "granted", "case_id": cid, "spec_sha256": spec, "fit_cmd_sha256": csha, "consumed_at": now}
    return _loop_tx(workspace, state_dir, _apply)

def finish_trial(workspace: Path | str, case_id: str, *, split: str, metric: str, loss: float, direction: Sequence[float] | Mapping[str, float] | None = None, notes: str = "", fit_cmd: str = "", z_stat: float | None = None, state_dir: Path | str | None = None) -> dict[str, Any]:
    cid, obs_loss, z_val = case_id.strip(), _fin(loss, "loss"), (None if z_stat is None else _fin(z_stat, "z_stat"))
    ws_root = Path(workspace).resolve()
    lcfg = Path(load_config(cwd=str(ws_root)).trial_ledger_path)
    ledger_path = lcfg if lcfg.is_absolute() else ((resolve_shared_state_root(str(ws_root)) or ws_root) / lcfg)
    def _apply(d: dict[str, Any]) -> dict[str, Any]:
        c = d.get("cases", {}).get(cid)
        _req(isinstance(c, dict) and c["trial"] is None and c["spec"] is not None and c["fit_gate"]["consumed"] and split.strip() == c["split"] and metric.strip() == c["metric"], "Invalid case, unconsumed fit, duplicate trial, or contract mismatch")
        bl, hu = float(c["baseline_loss"]), float(c["hurdle"])
        imp = (bl - obs_loss) if c["lower_is_better"] else (obs_loss - bl)
        out = "adopted" if (imp >= hu if hu > 0.0 else imp > 0.0) else "retained"
        row = append_trial_record(ledger_path, cmd=fit_cmd.strip() or str(c["fit_cmd"]), label=f"{cid}:{c['spec']['mechanism']}", metric=f"{c['metric']}={obs_loss}", status="keep" if out == "adopted" else "discard", z_stat=z_val, workspace_root=ws_root)
        rec: dict[str, Any] = {"case_id": cid, "eval_contract_digest": c["eval_contract_digest"], "split": c["split"], "metric": c["metric"], "baseline": c["baseline"], "baseline_loss": bl, "observed_loss": obs_loss, "improvement": imp, "hurdle": hu, "mechanism": str(c["spec"]["mechanism"]), "normalized_residual_direction": _ndir(direction) or dict(c["spec"]["direction"]) or dict(c["direction"]), "outcome": out, "notes": notes.strip(), "trial_index": int(row["trial_index"]), "trial_ledger_path": str(ledger_path), "finished_at": now_iso()}
        c["trial"] = rec
        d.setdefault("trials", []).append(rec)
        if out == "retained":
            d.setdefault("null_memory", []).append({**{k: rec[k] for k in ("case_id", "eval_contract_digest", "baseline_loss", "hurdle", "mechanism", "normalized_residual_direction", "outcome", "improvement")}, "recorded_at": rec["finished_at"]})
        return dict(rec)
    return _loop_tx(workspace, state_dir, _apply)

def project_focus(workspace: Path | str, session_id: str, scope: str, *, case_id: str | None = None, candidate_directions: Mapping[str, Sequence[float] | Mapping[str, float]] | None = None, harvest_id: str | None = None, harvest_state_dir: Path | str | None = None, state_dir: Path | str | None = None) -> dict[str, Any]:
    sid, scp = session_id.strip(), scope.strip()
    _req(bool(sid and scp), "session_id and scope required")
    hsnap = read_state(workspace, env_var="EPISTEMIC_HARVEST_DIR", subdir="harvest", filename="harvest_store.json", state_dir=harvest_state_dir)
    priors = [{"harvest_id": hid, **{k: r[k] for k in ("record_id", "topic", "mechanism", "claim", "sign", "primary", "contrary", "locator")}} for hid, h in sorted(hsnap.get("harvests", {}).items()) if harvest_id is None or hid == harvest_id.strip() for r in h.get("records", [])][-16:]
    def _apply(d: dict[str, Any]) -> dict[str, Any]:
        active = sorted([d["cases"][case_id.strip()]] if case_id and case_id.strip() in d.get("cases", {}) else [c for c in d.get("cases", {}).values() if c.get("trial") is None], key=lambda x: str(x["case_id"]))
        nulls = list({sha256_json(n): n for c in active for n in _comp_nulls(d, c)}.values())
        payload: dict[str, Any] = {"session_id": sid, "scope": scp, "active_cases": [{"case_id": c["case_id"], "domain": c["domain"], "split": c["split"], "metric": c["metric"], "locked": c["spec"] is not None, "deferred": bool(c["spec"] and c["spec"].get("deferred")), "fit_locked": bool(c["fit_gate"]["locked"]), "mechanism": c["spec"]["mechanism"] if c["spec"] else ""} for c in active], "active_probes": [{"case_id": c["case_id"], "probe_id": p["probe_id"], "cost_seconds": p["cost_seconds"], "contrast": p["contrast"], "selected": bool(c["spec"] and p["probe_id"] == c["spec"].get("probe_id")), "resolved": c["spec"] is not None, "fit_locked": bool(c["fit_gate"]["locked"])} for c in active for p in sorted(c["probes"].values(), key=lambda x: (float(x["cost_seconds"]), str(x["probe_id"]))) if float(p["cost_seconds"]) < MAX_PROBE_SECONDS and (not c["spec"] or not c["spec"].get("probe_id") or p["probe_id"] == c["spec"].get("probe_id"))], "comparable_nulls": nulls, "harvester_priors": priors}
        if candidate_directions:
            ranked: list[tuple[bool, float, float, str, dict[str, Any]]] = [(mc >= _COS_THR, max(0.0, mc), abs(mc), str(k), {"name": str(k), "direction": nd, "comparable_null_max_cos": mc, "warning": mc >= _COS_THR}) for k, v in candidate_directions.items() for nd in (_ndir(v),) for mc in (max((_cos(nd, n.get("normalized_residual_direction", {})) for n in nulls), default=0.0) if nd else 0.0,)]
            payload["ranked_directions"] = [item[4] for item in sorted(ranked, key=lambda t: t[:4])]
        dedup, dk, dig = d.setdefault("focus_dedup", {}), f"{sid}::{scp}", sha256_json(payload)
        if dedup.get(dk) == dig:
            return {}
        dedup[dk] = dig
        return {**payload, "projection_sha256": dig}
    return _loop_tx(workspace, state_dir, _apply)
