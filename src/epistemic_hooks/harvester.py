"""Deduplicated primary-source falsification harvester with contrary-search gating."""
from __future__ import annotations

import hashlib
import posixpath
import re
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ._state_store import LoopIntegrityError, now_iso, parse_sign, transact_state

__all__ = ["annotate", "batch", "close_wave", "normalize_url", "record", "release", "reserve"]
_T = TypeVar("_T")
_TRACK_EXACT = frozenset({"fbclid", "gclid", "igshid", "mc_cid", "mc_eid", "ref", "ref_src", "si", "source", "spm"})
_WS_RE = re.compile(r"\s+")


def normalize_url(url: str) -> str:
    """Canonicalize scheme, host, default port, normalized path, sorted query, and no fragment."""
    raw = url.strip()
    if not raw:
        return ""
    sp = urlsplit(raw)
    scheme, host = sp.scheme.lower(), (sp.hostname or "").lower()
    if not scheme or not host:
        return raw
    port = sp.port
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    auth = f"{sp.username}@" if sp.username else ""
    netloc = f"{auth}{host}" if (port is None or default_port) else f"{auth}{host}:{port}"
    norm_path = posixpath.normpath(sp.path or "/")
    if not norm_path.startswith("/"):
        norm_path = "/" + norm_path
    kept = sorted(
        (k, v)
        for k, v in parse_qsl(sp.query, keep_blank_values=False)
        if not k.lower().startswith("utm_") and k.lower() not in _TRACK_EXACT
    )
    return urlunsplit((scheme, netloc, "" if norm_path == "/" else norm_path, urlencode(kept, doseq=True), ""))


def _passage_sha256(passage: str, fallback: str) -> str:
    norm = _WS_RE.sub(" ", (passage.strip() or fallback.strip()).lower())
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def _tx(workspace: Path | str, state_dir: Path | str | None, fn: Callable[[dict[str, Any]], _T]) -> _T:
    return transact_state(
        workspace,
        fn,
        env_var="EPISTEMIC_HARVEST_DIR",
        subdir="harvest",
        filename="harvest_store.json",
        state_dir=state_dir,
    )


def _harvest(data: dict[str, Any], harvest_id: str) -> dict[str, Any]:
    hid = harvest_id.strip()
    if not hid:
        raise LoopIntegrityError("harvest_id must be non-empty")
    root: dict[str, Any] = data.setdefault("harvests", {})
    h: dict[str, Any] = root.setdefault(
        hid,
        {"harvest_id": hid, "wave": 0, "stopped": False, "stop_reason": "", "reservations": {}, "seen_urls": {}, "seen_passages": {}, "records": [], "annotations": [], "waves": [], "contrary_queries": []},
    )
    return h


def _res_key(url: str = "", query: str = "", key: str = "") -> tuple[str, str, str]:
    if key.strip():
        return key.strip(), "", ""
    if url.strip():
        nu = normalize_url(url)
        return f"url:{nu}", nu, ""
    if query.strip():
        nq = _WS_RE.sub(" ", query.strip().lower())
        return f"query:{nq}", "", nq
    raise LoopIntegrityError("Either url, query, or key must be non-empty")


def _apply_reserve(h: dict[str, Any], worker: str, url: str = "", query: str = "", contrary: bool = False, ttl_seconds: float = 300.0) -> dict[str, Any]:
    w = worker.strip()
    if not w:
        raise LoopIntegrityError("worker must be non-empty")
    rkey, nu, nq = _res_key(url=url, query=query)
    if h["stopped"]:
        return {"reserved": False, "duplicate": False, "stopped": True, "reason": "early_stopped", "key": rkey}
    now = time.time()
    res: dict[str, Any] = {k: v for k, v in h["reservations"].items() if float(v.get("expires_at", 0.0)) > now}
    h["reservations"] = res
    if nu and nu in h["seen_urls"]:
        return {"reserved": False, "duplicate": True, "reason": "already_harvested", "key": rkey, "normalized_url": nu}
    cur = res.get(rkey)
    if cur is not None and cur["worker"] != w:
        return {"reserved": False, "duplicate": True, "reason": "reserved_by_other", "holder": cur["worker"], "key": rkey}
    res[rkey] = {"worker": w, "url": nu, "query": nq, "contrary": bool(contrary), "expires_at": now + max(1.0, float(ttl_seconds))}
    if contrary and rkey not in h["contrary_queries"]:
        h["contrary_queries"].append(rkey)
    return {"reserved": True, "duplicate": False, "renewed": cur is not None, "key": rkey, "normalized_url": nu, "normalized_query": nq}


def _apply_release(h: dict[str, Any], worker: str, url: str = "", query: str = "", key: str = "", force: bool = False) -> dict[str, Any]:
    rkey, _, _ = _res_key(url=url, query=query, key=key)
    cur = h["reservations"].get(rkey)
    if cur is None:
        return {"released": False, "key": rkey, "reason": "not_reserved"}
    if not force and cur["worker"] != worker.strip():
        return {"released": False, "key": rkey, "reason": "held_by_other", "holder": cur["worker"]}
    del h["reservations"][rkey]
    return {"released": True, "key": rkey, "reason": "released"}


def _apply_record(
    h: dict[str, Any], *, worker: str, topic: str, mechanism: str, claim: str, sign: int | str,
    disconfirm: str, locator: str, primary: bool, contrary: bool, passage: str = "", url: str = "",
) -> dict[str, Any]:
    w, t, m, c, loc = worker.strip(), topic.strip(), mechanism.strip(), claim.strip(), locator.strip()
    s_val = parse_sign(sign)
    if not w or not t or not m or not c or not loc or s_val == 0:
        raise LoopIntegrityError("worker, topic, mechanism, claim, locator, and non-zero sign are required")
    raw_url = url.strip() or (loc if loc.lower().startswith(("http://", "https://")) else "")
    nu = normalize_url(raw_url)
    psha = _passage_sha256(passage, f"{t}|{m}|{c}|{loc}")
    if nu and h["reservations"].get(f"url:{nu}", {}).get("worker") == w:
        del h["reservations"][f"url:{nu}"]
    if psha in h["seen_passages"]:
        return {"recorded": False, "duplicate": True, "duplicate_of": h["seen_passages"][psha], "passage_sha256": psha, "normalized_url": nu}
    rid = f"r{len(h['records']) + 1}"
    rec: dict[str, Any] = {
        "record_id": rid, "wave": int(h["wave"]), "worker": w, "topic": t, "mechanism": m, "claim": c,
        "sign": s_val, "disconfirm": disconfirm.strip(), "locator": loc, "url": nu,
        "primary": bool(primary), "contrary": bool(contrary), "passage_sha256": psha, "recorded_at": now_iso(),
    }
    h["records"].append(rec)
    h["seen_passages"][psha] = rid
    if nu:
        h["seen_urls"].setdefault(nu, []).append(rid)
    return {"recorded": True, "duplicate": False, "record": rec}


def _apply_annotate(h: dict[str, Any], record_id: str, *, worker: str, note: str, disconfirm: str = "", status: str = "") -> dict[str, Any]:
    target = next((r for r in h["records"] if r["record_id"] == record_id.strip()), None)
    if target is None or not worker.strip() or not note.strip():
        raise LoopIntegrityError("Valid record_id, worker, and non-empty note are required")
    entry = {"record_id": target["record_id"], "worker": worker.strip(), "note": note.strip(), "disconfirm": disconfirm.strip(), "status": status.strip(), "annotated_at": now_iso()}
    if disconfirm.strip():
        target["disconfirm"] = disconfirm.strip()
    h["annotations"].append(entry)
    return {"annotated": True, "annotation": entry, "annotation_count": len(h["annotations"])}


def _apply_close_wave(h: dict[str, Any], *, require_contrary: bool = True) -> dict[str, Any]:
    w = int(h["wave"])
    w_recs = [r for r in h["records"] if int(r["wave"]) == w]
    new_primary = sum(1 for r in w_recs if r["primary"])
    new_contrary = sum(1 for r in w_recs if r["contrary"])
    has_contrary = bool(h["contrary_queries"]) or any(r["contrary"] for r in h["records"])
    if require_contrary and h["records"] and not has_contrary:
        return {"closed": False, "contrary_gate_passed": False, "early_stop": False, "wave": w, "new_primary": new_primary, "new_contrary": new_contrary, "reason": "contrary_search_required"}
    early_stop = new_primary == 0
    summary = {"wave": w, "new_primary": new_primary, "new_contrary": new_contrary, "new_records": len(w_recs), "contrary_gate_passed": True, "early_stop": early_stop, "closed_at": now_iso()}
    h["waves"].append(summary)
    h["wave"] = w + 1
    if early_stop:
        h["stopped"], h["stop_reason"] = True, "new_primary_zero"
    return {**summary, "closed": True, "next_wave": w + 1, "total_records": len(h["records"])}


def reserve(workspace: Path | str, harvest_id: str, worker: str, *, url: str = "", query: str = "", contrary: bool = False, ttl_seconds: float = 300.0, state_dir: Path | str | None = None) -> dict[str, Any]:
    return _tx(workspace, state_dir, lambda d: _apply_reserve(_harvest(d, harvest_id), worker, url=url, query=query, contrary=contrary, ttl_seconds=ttl_seconds))


def release(workspace: Path | str, harvest_id: str, worker: str, *, url: str = "", query: str = "", key: str = "", force: bool = False, state_dir: Path | str | None = None) -> dict[str, Any]:
    return _tx(workspace, state_dir, lambda d: _apply_release(_harvest(d, harvest_id), worker, url=url, query=query, key=key, force=force))


def record(workspace: Path | str, harvest_id: str, *, worker: str, topic: str, mechanism: str, claim: str, sign: int | str, disconfirm: str, locator: str, primary: bool, contrary: bool, passage: str = "", url: str = "", state_dir: Path | str | None = None) -> dict[str, Any]:
    return _tx(workspace, state_dir, lambda d: _apply_record(_harvest(d, harvest_id), worker=worker, topic=topic, mechanism=mechanism, claim=claim, sign=sign, disconfirm=disconfirm, locator=locator, primary=primary, contrary=contrary, passage=passage, url=url))


def annotate(workspace: Path | str, harvest_id: str, record_id: str, *, worker: str, note: str, disconfirm: str = "", status: str = "", state_dir: Path | str | None = None) -> dict[str, Any]:
    return _tx(workspace, state_dir, lambda d: _apply_annotate(_harvest(d, harvest_id), record_id, worker=worker, note=note, disconfirm=disconfirm, status=status))


def close_wave(workspace: Path | str, harvest_id: str, *, require_contrary: bool = True, state_dir: Path | str | None = None) -> dict[str, Any]:
    return _tx(workspace, state_dir, lambda d: _apply_close_wave(_harvest(d, harvest_id), require_contrary=require_contrary))


def batch(workspace: Path | str, harvest_id: str, operations: Sequence[Mapping[str, Any]], *, state_dir: Path | str | None = None) -> list[dict[str, Any]]:
    """Execute a sequence of harvester operations atomically under one store lock."""
    def _apply(data: dict[str, Any]) -> list[dict[str, Any]]:
        h, results = _harvest(data, harvest_id), []
        for item in operations:
            op = str(item.get("op", "")).strip()
            kw = {k: v for k, v in item.items() if k != "op"}
            if op == "reserve":
                results.append(_apply_reserve(h, **kw))
            elif op == "release":
                results.append(_apply_release(h, **kw))
            elif op == "record":
                results.append(_apply_record(h, **kw))
            elif op == "annotate":
                results.append(_apply_annotate(h, **kw))
            elif op == "close_wave":
                results.append(_apply_close_wave(h, **kw))
            else:
                raise LoopIntegrityError(f"Unsupported harvest batch op: {op!r}")
        return results

    return _tx(workspace, state_dir, _apply)
