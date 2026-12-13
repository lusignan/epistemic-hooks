"""Tests for scientific_loop, harvester, shared state store, and CLI loop/harvest/focus."""
from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from epistemic_hooks import cli, prereg  # noqa: E402
from epistemic_hooks import harvester as hv  # noqa: E402
from epistemic_hooks import scientific_loop as sl  # noqa: E402
from epistemic_hooks._state_store import read_state, resolve_state_dir  # noqa: E402


def _cli(argv: list[str]) -> tuple[int, Any, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(argv)
    txt = out.getvalue().strip()
    return rc, (json.loads(txt) if txt.startswith(("{", "[")) else txt), err.getvalue()


def _open_std_case(
    ws: Path,
    cid: str,
    *,
    sd: Path,
    split: str = "val_2025",
    loss: float = 100.0,
    hurdle: float = 2.0,
    probes: dict[str, dict[str, Any]] | tuple[dict[str, Any], ...] | None = None,
    fit_cmd: str = "python3 train.py --lr 0.01",
    direction: dict[str, float] | None = None,
) -> dict[str, Any]:
    default_probes: dict[str, dict[str, Any]] = {
        "p_slow": {"cost_seconds": 45.0, "contrast": "difference"},
        "p_fast": {"cost_seconds": 4.0, "contrast": "difference", "threshold": 0.5},
    }
    return sl.open_case(
        ws,
        cid,
        domain="systems",
        dataset="trace_v1",
        split=split,
        metric="p99_ms",
        baseline="b0",
        slice="tail",
        loss=loss,
        hurdle=hurdle,
        fit_cmd=fit_cmd,
        probes=default_probes if probes is None else probes,
        direction=direction or {"io": 1.0, "cpu": 0.0},
        state_dir=sd,
    )


class _VaultIsolatedCase(unittest.TestCase):
    def setUp(self) -> None:
        self._key_td = tempfile.TemporaryDirectory()
        self._prev_key = os.environ.get("EPISTEMIC_VAULT_KEY_PATH")
        self._key_path = Path(self._key_td.name) / "vault.key"
        os.environ["EPISTEMIC_VAULT_KEY_PATH"] = str(self._key_path)

    def tearDown(self) -> None:
        if self._prev_key is None:
            os.environ.pop("EPISTEMIC_VAULT_KEY_PATH", None)
        else:
            os.environ["EPISTEMIC_VAULT_KEY_PATH"] = self._prev_key
        self._key_td.cleanup()


class TestScientificLoop(_VaultIsolatedCase):
    def test_open_lock_spec_gate_fit_finish_and_trial_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws, sd = Path(td) / "ws", Path(td) / "loop"
            ws.mkdir()
            ledger = ws / ".agents" / "state" / "epistemic_trials.jsonl"
            self.assertEqual(prereg.read_trial_count(ledger), 0)

            _open_std_case(ws, "c1", sd=sd)
            self.assertEqual(
                sl.gate_registered_fit(ws, "c1", "python3 train.py --lr 0.01", state_dir=sd)["reason"],
                "spec_not_locked",
            )
            with self.assertRaises(sl.LoopIntegrityError):
                sl.lock_case_spec(ws, "c1", mechanism="wal_batching", probe_id="p_fast", elapsed_seconds=30.0, state_dir=sd)
            with self.assertRaises(sl.LoopIntegrityError):
                sl.lock_case_spec(ws, "c1", mechanism="wal_batching", probe_id="p_slow", elapsed_seconds=2.0, state_dir=sd)
            with self.assertRaises(sl.LoopIntegrityError):
                sl.lock_case_spec(ws, "c1", mechanism="wal_batching", probe_id="missing_probe", state_dir=sd)
            with self.assertRaises(sl.LoopIntegrityError):
                sl.lock_case_spec(ws, "c1", mechanism="wal_batching", observed_sign=0, state_dir=sd)

            spec = sl.lock_case_spec(
                ws,
                "c1",
                mechanism="wal_batching",
                probe_id="p_fast",
                observed_sign="+1",
                contrast_value=3.0,
                elapsed_seconds=3.5,
                state_dir=sd,
            )
            self.assertTrue(spec["fit_locked"] and not spec["deferred"])
            self.assertEqual(len(spec["spec_sha256"]), 64)
            with self.assertRaises(sl.LoopIntegrityError):
                sl.lock_case_spec(ws, "c1", mechanism="duplicate_lock", state_dir=sd)

            self.assertEqual(
                sl.gate_registered_fit(ws, "c1", "python3 other.py", state_dir=sd)["reason"],
                "fit_cmd_mismatch",
            )
            with self.assertRaises(sl.LoopIntegrityError):
                sl.finish_trial(ws, "c1", split="val_2025", metric="p99_ms", loss=97.0, state_dir=sd)

            g1 = sl.gate_registered_fit(ws, "c1", "python3   train.py --lr 0.01", state_dir=sd)
            self.assertTrue(g1["allowed"] and g1["consumed"])
            g2 = sl.gate_registered_fit(ws, "c1", "python3 train.py --lr 0.01", state_dir=sd)
            self.assertFalse(g2["allowed"])
            self.assertEqual(g2["reason"], "fit_already_consumed")

            with self.assertRaises(sl.LoopIntegrityError):
                sl.finish_trial(ws, "c1", split="wrong_split", metric="p99_ms", loss=97.0, state_dir=sd)
            self.assertEqual(prereg.read_trial_count(ledger), 0)

            fin = sl.finish_trial(
                ws,
                "c1",
                split="val_2025",
                metric="p99_ms",
                loss=97.0,
                notes="met hurdle",
                z_stat=2.75,
                state_dir=sd,
            )
            self.assertEqual(fin["outcome"], "adopted")
            self.assertAlmostEqual(fin["improvement"], 3.0)
            self.assertEqual(fin["trial_index"], 1)
            self.assertEqual(prereg.read_trial_count(ledger), 1)
            rows = prereg.read_trial_records(ledger)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["status"], "keep")
            self.assertEqual(rows[0]["label"], "c1:wal_batching")
            self.assertAlmostEqual(rows[0]["z_stat"], 2.75)

            # Empty probes tuple is supported for single-repo preregistration.
            _open_std_case(ws, "c2", sd=sd, probes=())
            sl.lock_case_spec(ws, "c2", mechanism="prefetch_tuned", direction={"io": 0.0, "cpu": 1.0}, state_dir=sd)
            self.assertTrue(sl.gate_registered_fit(ws, "c2", "python3 train.py --lr 0.01", state_dir=sd)["allowed"])
            fin2 = sl.finish_trial(ws, "c2", split="val_2025", metric="p99_ms", loss=99.5, fit_cmd="python3 train.py --lr 0.01 --seed 2", state_dir=sd)
            self.assertEqual(fin2["outcome"], "retained")
            self.assertEqual(fin2["trial_index"], 2)
            self.assertEqual(prereg.read_trial_count(ledger), 2)
            self.assertGreater(
                prereg.compute_deflated_z_hurdle(prereg.read_trial_count(ledger), 0.05),
                prereg.compute_deflated_z_hurdle(1, 0.05),
            )

    def test_directional_null_memory_cross_contract_and_focus_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws, sd, hsd = Path(td) / "ws", Path(td) / "loop", Path(td) / "harv"
            ws.mkdir()
            _open_std_case(ws, "null_1", sd=sd)
            sl.lock_case_spec(ws, "null_1", mechanism="io_prefetch", direction={"io": 1.0, "cpu": 0.0}, probe_id="p_fast", state_dir=sd)
            sl.gate_registered_fit(ws, "null_1", "python3 train.py --lr 0.01", state_dir=sd)
            fin1 = sl.finish_trial(ws, "null_1", split="val_2025", metric="p99_ms", loss=99.5, state_dir=sd)
            self.assertEqual(fin1["outcome"], "retained")
            self.assertEqual(prereg.read_trial_count(ws / ".agents" / "state" / "epistemic_trials.jsonl"), 1)

            _open_std_case(ws, "same_c", sd=sd)
            spec_same = sl.lock_case_spec(ws, "same_c", mechanism="io_prefetch_v2", direction={"io": 0.99, "cpu": 0.1}, probe_id="p_fast", state_dir=sd)
            self.assertTrue(spec_same["deferred"] and not spec_same["fit_locked"] and spec_same["warnings"])
            self.assertGreaterEqual(spec_same["comparable_null_max_cos"], 0.85)
            self.assertEqual(
                sl.gate_registered_fit(ws, "same_c", "python3 train.py --lr 0.01", state_dir=sd)["reason"],
                "deferred_exact_contract_null",
            )
            self.assertTrue(
                sl.gate_registered_fit(ws, "same_c", "python3 train.py --lr 0.01", allow_deferred=True, state_dir=sd)["allowed"]
            )

            _open_std_case(ws, "diff_c", sd=sd, loss=92.0)
            spec_diff = sl.lock_case_spec(ws, "diff_c", mechanism="io_prefetch_v2", direction={"io": 1.0, "cpu": 0.0}, probe_id="p_fast", state_dir=sd)
            self.assertFalse(spec_diff["deferred"])
            self.assertTrue(spec_diff["fit_locked"] and not spec_diff["warnings"])

            hv.record(
                ws, "h1", worker="w1", topic="io", mechanism="wal", claim="batches cut fsync",
                sign="+1", disconfirm="high tail", locator="https://example.org/p1",
                primary=True, contrary=False, state_dir=hsd,
            )
            f1 = sl.project_focus(
                ws, "s1", "scope_a", case_id="same_c",
                candidate_directions={"aligned": {"io": 1.0, "cpu": 0.0}, "ortho": {"io": 0.0, "cpu": 1.0}},
                harvest_state_dir=hsd, state_dir=sd,
            )
            self.assertEqual([d["name"] for d in f1["ranked_directions"]], ["ortho", "aligned"])
            self.assertTrue(f1["ranked_directions"][1]["warning"] and len(f1["harvester_priors"]) == 1)
            self.assertEqual(f1["active_cases"][0]["case_id"], "same_c")
            self.assertEqual(
                sl.project_focus(
                    ws, "s1", "scope_a", case_id="same_c",
                    candidate_directions={"aligned": {"io": 1.0, "cpu": 0.0}, "ortho": {"io": 0.0, "cpu": 1.0}},
                    harvest_state_dir=hsd, state_dir=sd,
                ),
                {},
            )
            self.assertTrue(sl.project_focus(ws, "s1", "scope_b", case_id="same_c", state_dir=sd))

    def test_vault_key_hmac_tamper_symlink_permissions_and_env_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws, sd = Path(td) / "ws", Path(td) / "loop"
            ws.mkdir()
            _open_std_case(ws, "t1", sd=sd)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(sd.stat().st_mode), 0o700)
            self.assertFalse((sd / "state_hmac.key").exists())
            self.assertTrue(self._key_path.is_file())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(self._key_path.stat().st_mode), 0o600)

            store_p = sd / "loop_store.json"
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(store_p.stat().st_mode), 0o600)
            raw = json.loads(store_p.read_text(encoding="utf-8"))
            self.assertEqual(set(raw), {"schema", "store", "payload", "hmac_sha256"})
            raw["payload"]["cases"]["t1"]["hurdle"] = 0.0
            store_p.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaises(sl.LoopIntegrityError):
                read_state(ws, env_var="EPISTEMIC_LOOP_DIR", subdir="loop", filename="loop_store.json", state_dir=sd)

            # Verify only EPISTEMIC_* env vars resolve state_dir, never EUTECTIC_*.
            prev_ep = os.environ.pop("EPISTEMIC_LOOP_DIR", None)
            prev_eu = os.environ.get("EUTECTIC_LOOP_DIR")
            try:
                os.environ["EUTECTIC_LOOP_DIR"] = str(Path(td) / "eutectic_ignored")
                resolved_default = resolve_state_dir(ws, env_var="EPISTEMIC_LOOP_DIR", subdir="loop")
                self.assertNotEqual(resolved_default, Path(td) / "eutectic_ignored")
                os.environ["EPISTEMIC_LOOP_DIR"] = str(Path(td) / "epistemic_used")
                self.assertEqual(
                    resolve_state_dir(ws, env_var="EPISTEMIC_LOOP_DIR", subdir="loop"),
                    Path(td) / "epistemic_used",
                )
            finally:
                if prev_ep is None:
                    os.environ.pop("EPISTEMIC_LOOP_DIR", None)
                else:
                    os.environ["EPISTEMIC_LOOP_DIR"] = prev_ep
                if prev_eu is None:
                    os.environ.pop("EUTECTIC_LOOP_DIR", None)
                else:
                    os.environ["EUTECTIC_LOOP_DIR"] = prev_eu

            sym = Path(td) / "sym_loop"
            try:
                sym.symlink_to(sd, target_is_directory=True)
            except OSError:
                if os.name == "posix":
                    raise
            else:
                with self.assertRaises(sl.LoopIntegrityError):
                    read_state(
                        ws,
                        env_var="EPISTEMIC_LOOP_DIR",
                        subdir="loop",
                        filename="loop_store.json",
                        state_dir=sym,
                    )

    def test_custom_configured_trial_ledger_and_missing_vault_key(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws, sd = Path(td) / "ws", Path(td) / "loop"
            (ws / ".agents").mkdir(parents=True)
            (ws / ".agents" / "epistemic.json").write_text(
                json.dumps({"trial_ledger_path": ".agents/state/custom_trials.jsonl"}),
                encoding="utf-8",
            )
            custom_ledger = ws / ".agents" / "state" / "custom_trials.jsonl"
            _open_std_case(ws, "cfg_1", sd=sd, probes=())
            sl.lock_case_spec(ws, "cfg_1", mechanism="custom_ledger_mech", state_dir=sd)
            self.assertTrue(sl.gate_registered_fit(ws, "cfg_1", "python3 train.py --lr 0.01", state_dir=sd)["allowed"])
            fin = sl.finish_trial(ws, "cfg_1", split="val_2025", metric="p99_ms", loss=95.0, state_dir=sd)
            self.assertEqual(fin["trial_index"], 1)
            self.assertEqual(Path(fin["trial_ledger_path"]), custom_ledger.resolve())
            self.assertEqual(prereg.read_trial_count(custom_ledger), 1)
            # Deleting the out-of-band vault key fails closed on existing state reads.
            self._key_path.unlink()
            with self.assertRaises(sl.LoopIntegrityError):
                read_state(ws, env_var="EPISTEMIC_LOOP_DIR", subdir="loop", filename="loop_store.json", state_dir=sd)


class TestHarvesterAndCli(_VaultIsolatedCase):
    def test_harvester_dedup_contrary_gate_and_adaptive_early_stop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws, hsd = Path(td) / "ws", Path(td) / "harv"
            ws.mkdir()
            u1 = "HTTPS://Example.COM:443/a/b/../doc?b=2&utm_source=x&a=1&fbclid=9#top"
            u2 = "https://example.com/a/doc?a=1&b=2&ref=nav"
            self.assertEqual(hv.normalize_url(u1), "https://example.com/a/doc?a=1&b=2")
            self.assertEqual(hv.normalize_url(u1), hv.normalize_url(u2))
            self.assertTrue(hv.reserve(ws, "h1", "w1", url=u1, state_dir=hsd)["reserved"])
            r_dup = hv.reserve(ws, "h1", "w2", url=u2, state_dir=hsd)
            self.assertFalse(r_dup["reserved"])
            self.assertEqual(r_dup["reason"], "reserved_by_other")
            self.assertFalse(hv.release(ws, "h1", "w2", url=u2, state_dir=hsd)["released"])
            self.assertTrue(hv.release(ws, "h1", "w1", url=u1, state_dir=hsd)["released"])
            rec1 = hv.record(
                ws, "h1", worker="w2", topic="cache", mechanism="prefetch", claim="cuts miss rate",
                sign="+", disconfirm="cold cache", locator=u1, primary=True, contrary=False,
                passage="Exact  Quote\nHere", state_dir=hsd,
            )
            self.assertTrue(rec1["recorded"])
            rec2 = hv.record(
                ws, "h1", worker="w3", topic="cache", mechanism="prefetch", claim="dup",
                sign="+", disconfirm="none", locator="https://mirror.org/x", primary=True, contrary=False,
                passage="exact quote here", state_dir=hsd,
            )
            self.assertTrue(rec2["duplicate"] and rec2["duplicate_of"] == "r1")
            self.assertEqual(hv.reserve(ws, "h1", "w3", url=u2, state_dir=hsd)["reason"], "already_harvested")
            self.assertTrue(hv.annotate(ws, "h1", "r1", worker="w1", note="checked table 2", disconfirm="warm only", status="verified", state_dir=hsd)["annotated"])
            cw_fail = hv.close_wave(ws, "h1", state_dir=hsd)
            self.assertFalse(cw_fail["closed"])
            self.assertEqual(cw_fail["reason"], "contrary_search_required")
            b_res = hv.batch(ws, "h1", [{"op": "reserve", "worker": "w1", "query": "prefetch regression", "contrary": True}, {"op": "close_wave"}], state_dir=hsd)
            self.assertTrue(b_res[1]["closed"] and not b_res[1]["early_stop"] and b_res[1]["next_wave"] == 1)
            cw_stop = hv.close_wave(ws, "h1", state_dir=hsd)
            self.assertTrue(cw_stop["closed"] and cw_stop["early_stop"] and cw_stop["new_primary"] == 0)
            self.assertEqual(hv.reserve(ws, "h1", "w1", query="another query", state_dir=hsd)["reason"], "early_stopped")

    def test_cli_loop_harvest_and_focus(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws, lsd, hsd = Path(td) / "ws", Path(td) / "loop", Path(td) / "harv"
            ws.mkdir()
            rc_h, help_txt, _ = _cli(["--help"])
            self.assertEqual(rc_h, 0)
            for tok in ("check-report", "record-trial", "unlock-vault", "loop", "harvest", "focus"):
                self.assertIn(tok, help_txt)

            probes_j = json.dumps({"p1": {"cost_seconds": 3.0, "contrast": "difference"}})
            self.assertEqual(
                _cli([
                    "loop", "open", "--cwd", str(ws), "--state-dir", str(lsd), "--case-id", "c9",
                    "--domain", "db", "--dataset", "d1", "--split", "val", "--metric", "p99",
                    "--baseline", "b0", "--slice", "all", "--loss", "50.0", "--hurdle", "2.0",
                    "--probes-json", probes_j, "--fit-cmd", "python3 run.py",
                ])[0],
                0,
            )
            rc_lock, lock_out, _ = _cli([
                "loop", "lock-spec", "--cwd", str(ws), "--state-dir", str(lsd), "--case-id", "c9",
                "--mechanism", "m1", "--probe-id", "p1", "--observed-sign", "+1",
                "--contrast-value", "6.0", "--elapsed-seconds", "2.5",
            ])
            self.assertEqual(rc_lock, 0)
            self.assertTrue(lock_out["fit_locked"])

            self.assertEqual(_cli(["harvest", "reserve", "--cwd", str(ws), "--state-dir", str(hsd), "--harvest-id", "hv9", "--worker", "w1", "--url", "https://example.org/doc?utm_medium=email"])[0], 0)
            self.assertEqual(_cli(["harvest", "record", "--cwd", str(ws), "--state-dir", str(hsd), "--harvest-id", "hv9", "--worker", "w1", "--topic", "db", "--mechanism", "m1", "--claim", "faster", "--sign", "-1", "--locator", "https://example.org/doc", "--primary"])[0], 0)
            self.assertEqual(_cli(["harvest", "annotate", "--cwd", str(ws), "--state-dir", str(hsd), "--harvest-id", "hv9", "--record-id", "r1", "--worker", "w1", "--note", "verified"])[0], 0)
            self.assertEqual(_cli(["harvest", "close-wave", "--cwd", str(ws), "--state-dir", str(hsd), "--harvest-id", "hv9"])[0], 1)
            ops_f = Path(td) / "ops.json"
            ops_f.write_text(json.dumps([{"op": "reserve", "worker": "w2", "query": "m1 fails", "contrary": True}, {"op": "close_wave"}]), encoding="utf-8")
            rc_b, out_b, _ = _cli(["harvest", "batch", "--cwd", str(ws), "--state-dir", str(hsd), "--harvest-id", "hv9", "--ops-json", f"@{ops_f}"])
            self.assertEqual(rc_b, 0)
            self.assertTrue(out_b[1]["closed"])

            rc_f1, f_out, _ = _cli(["focus", "--cwd", str(ws), "--state-dir", str(lsd), "--harvest-state-dir", str(hsd), "--session-id", "sess1", "--scope", "db"])
            self.assertEqual(rc_f1, 0)
            self.assertTrue(f_out["active_cases"] and f_out["active_probes"] and len(f_out["harvester_priors"]) == 1)
            self.assertEqual(_cli(["focus", "--cwd", str(ws), "--state-dir", str(lsd), "--harvest-state-dir", str(hsd), "--session-id", "sess1", "--scope", "db"])[1], {})

            self.assertEqual(_cli(["loop", "gate-fit", "--cwd", str(ws), "--state-dir", str(lsd), "--case-id", "c9", "--fit-cmd", "python3 run.py"])[0], 0)
            self.assertEqual(_cli(["loop", "gate-fit", "--cwd", str(ws), "--state-dir", str(lsd), "--case-id", "c9", "--fit-cmd", "python3 run.py"])[0], 1)
            rc_fin, fin_o, _ = _cli([
                "loop", "finish", "--cwd", str(ws), "--state-dir", str(lsd), "--case-id", "c9",
                "--split", "val", "--metric", "p99", "--loss", "47.0", "--z-stat", "3.1",
            ])
            self.assertEqual(rc_fin, 0)
            self.assertEqual(fin_o["outcome"], "adopted")
            self.assertEqual(fin_o["trial_index"], 1)
            self.assertEqual(prereg.read_trial_count(ws / ".agents" / "state" / "epistemic_trials.jsonl"), 1)

            rc_err, _, err_s = _cli(["loop", "lock-spec", "--cwd", str(ws), "--state-dir", str(lsd), "--case-id", "missing", "--mechanism", "m1"])
            self.assertEqual(rc_err, 2)
            self.assertIn("Error:", err_s)


if __name__ == "__main__":
    unittest.main()
