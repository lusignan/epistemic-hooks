"""Deduplicated primary-source falsification harvester with contrary-search gating."""
from __future__ import annotations

import hashlib
import json
import math
import posixpath
import re
import time
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ._state_store import LoopIntegrityError, now_iso, parse_sign, read_state, transact_state

__all__ = [
    "annotate",
    "batch",
    "close_wave",
    "export",
    "normalize_url",
    "record",
    "release",
    "reserve",
    "verify_title_match",
]
_T = TypeVar("_T")
_TRACK_EXACT = frozenset({"fbclid", "gclid", "igshid", "mc_cid", "mc_eid", "ref", "ref_src", "si", "source", "spm"})
_WS_RE = re.compile(r"\s+")
_TITLE_STOPWORDS = frozenset({
    "a", "an", "the", "of", "in", "on", "at", "to", "for", "by", "with", "from",
    "and", "or", "as", "is", "are", "was", "were", "be", "this", "that", "into",
    "via", "using", "based", "over", "under", "between", "through", "its", "their",
    "our", "we",
})
_TITLE_TOKEN_RE = re.compile(r"[a-z0-9]+")
_TITLE_HEADER_CHAR_LIMIT = 4000
_DOI_EXTRACT_RE = re.compile(
    r"(?:https?://(?:dx\.)?doi\.org/|doi\s*:\s*)?(10\.\d{4,9}/[^\s<>\"'`\)\]]+)",
    re.IGNORECASE,
)
_PMID_EXTRACT_RE = re.compile(
    r"(?:https?://pubmed\.ncbi\.nlm\.nih\.gov/|pmid\s*[:#]?\s*)(\d{5,10})\b",
    re.IGNORECASE,
)
_BARE_PMID_RE = re.compile(r"^\d{5,10}$")
_ABSTRACT_NUM_RE = re.compile(r"(?<![A-Za-z0-9_.])(\d+(?:,\d{3})*(?:\.\d+)?%?)(?![A-Za-z0-9_])")
_VALID_PROVENANCE_TIERS = frozenset({"", "full_text", "abstract_verified", "secondary"})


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


def _normalize_title_tokens(text: str) -> list[str]:
    nfkc = unicodedata.normalize("NFKC", text)
    stripped = "".join(
        ch for ch in unicodedata.normalize("NFKD", nfkc) if unicodedata.category(ch) != "Mn"
    )
    raw_tokens = _TITLE_TOKEN_RE.findall(stripped.lower())
    content = [tok for tok in raw_tokens if tok not in _TITLE_STOPWORDS]
    return content if content else raw_tokens


def verify_title_match(
    expected_title: str,
    extracted_text_or_title: str,
    min_similarity: float = 0.50,
) -> dict[str, Any]:
    """Verify an extracted OA/PMC PDF title or header text matches expected_title via token similarity."""
    if isinstance(min_similarity, bool) or not isinstance(min_similarity, (int, float)):
        raise LoopIntegrityError("min_similarity must be a finite float in [0.0, 1.0]")
    threshold = float(min_similarity)
    if not math.isfinite(threshold) or not (0.0 <= threshold <= 1.0):
        raise LoopIntegrityError("min_similarity must be a finite float in [0.0, 1.0]")

    e_tokens = _normalize_title_tokens(expected_title)
    header_text = extracted_text_or_title[:_TITLE_HEADER_CHAR_LIMIT]
    t_tokens = _normalize_title_tokens(header_text)
    e_set = frozenset(e_tokens)
    t_set = frozenset(t_tokens)

    if not e_set or not t_set:
        return {
            "matched": False,
            "similarity": 0.0,
            "jaccard": 0.0,
            "overlap": 0.0,
            "global_jaccard": 0.0,
            "min_similarity": threshold,
            "expected_token_count": len(e_set),
            "extracted_token_count": len(t_set),
            "matched_tokens": [],
            "reason": "empty_title_or_text",
        }

    global_inter = e_set & t_set
    global_jaccard = len(global_inter) / len(e_set | t_set)
    global_overlap = len(global_inter) / len(e_set)

    best_jaccard = global_jaccard
    best_overlap = global_overlap
    best_inter: frozenset[str] = global_inter

    if len(t_tokens) > len(e_tokens):
        widths = sorted({len(e_tokens), min(len(t_tokens), len(e_tokens) + 2)})
        best_win_j = -1.0
        best_win_o = 0.0
        best_win_inter: frozenset[str] = frozenset()
        for width in widths:
            max_start = len(t_tokens) - width
            for start in range(max_start + 1):
                win_set = frozenset(t_tokens[start : start + width])
                inter = e_set & win_set
                if not inter:
                    continue
                win_j = len(inter) / len(e_set | win_set)
                win_o = len(inter) / len(e_set)
                if win_j > best_win_j or (win_j == best_win_j and win_o > best_win_o):
                    best_win_j = win_j
                    best_win_o = win_o
                    best_win_inter = inter
        if best_win_j >= 0.0:
            best_jaccard = max(global_jaccard, best_win_j)
            best_overlap = best_win_o
            best_inter = best_win_inter

    similarity = round(best_jaccard, 6)
    matched = best_jaccard + 1e-12 >= threshold
    return {
        "matched": matched,
        "similarity": similarity,
        "jaccard": round(best_jaccard, 6),
        "overlap": round(best_overlap, 6),
        "global_jaccard": round(global_jaccard, 6),
        "min_similarity": threshold,
        "expected_token_count": len(e_set),
        "extracted_token_count": len(t_set),
        "matched_tokens": sorted(best_inter),
        "reason": "title_matched" if matched else "title_mismatch",
    }


def _extract_doi(*sources: str) -> str:
    for raw in sources:
        text = raw.strip()
        if not text:
            continue
        m = _DOI_EXTRACT_RE.search(text)
        if m is not None:
            doi = m.group(1).rstrip(".,;:!?)]}'\"")
            if doi:
                return doi
    return ""


def _extract_pmid(explicit_pmid: str = "", *sources: str) -> str:
    ep = explicit_pmid.strip()
    if ep:
        if _BARE_PMID_RE.match(ep):
            return ep
        m = _PMID_EXTRACT_RE.search(ep)
        if m is not None:
            return m.group(1)
    for raw in sources:
        text = raw.strip()
        if not text:
            continue
        m = _PMID_EXTRACT_RE.search(text)
        if m is not None:
            return m.group(1)
    return ""


def _extract_abstract_numbers(text: str, *, limit: int = 24) -> list[str]:
    nums: list[str] = []
    seen: set[str] = set()
    for m in _ABSTRACT_NUM_RE.finditer(text):
        tok = m.group(1)
        if tok not in seen:
            seen.add(tok)
            nums.append(tok)
            if len(nums) >= limit:
                break
    return nums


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
    abstract_verified: bool = False, doi: str = "", pmid: str = "", paywalled: bool | None = None,
    database_source: str = "",
) -> dict[str, Any]:
    w, t, m, c, loc = worker.strip(), topic.strip(), mechanism.strip(), claim.strip(), locator.strip()
    s_val = parse_sign(sign)
    if not w or not t or not m or not c or not loc or s_val == 0:
        raise LoopIntegrityError("worker, topic, mechanism, claim, locator, and non-zero sign are required")
    raw_url = url.strip() or (loc if loc.lower().startswith(("http://", "https://")) else "")
    nu = normalize_url(raw_url)
    norm_doi = _extract_doi(doi, loc, raw_url)
    norm_pmid = _extract_pmid(pmid, loc, raw_url)
    is_av = bool(abstract_verified)
    effective_paywalled = is_av if paywalled is None else bool(paywalled)
    db_src = database_source.strip()
    abstract_text = passage.strip()
    if is_av:
        if not bool(primary):
            raise LoopIntegrityError("abstract_verified records require primary=True")
        if not norm_doi and not norm_pmid:
            raise LoopIntegrityError("abstract_verified records require a valid DOI or PMID")
        if not _extract_abstract_numbers(abstract_text or c):
            raise LoopIntegrityError("abstract_verified records require a numerical abstract or claim")
    psha = _passage_sha256(passage, f"{t}|{m}|{c}|{loc}")
    if nu and h["reservations"].get(f"url:{nu}", {}).get("worker") == w:
        del h["reservations"][f"url:{nu}"]
    if psha in h["seen_passages"]:
        return {"recorded": False, "duplicate": True, "duplicate_of": h["seen_passages"][psha], "passage_sha256": psha, "normalized_url": nu}
    rid = f"r{len(h['records']) + 1}"
    provenance_tier = "abstract_verified" if is_av else ("full_text" if bool(primary) else "secondary")
    rec: dict[str, Any] = {
        "record_id": rid, "wave": int(h["wave"]), "worker": w, "topic": t, "mechanism": m, "claim": c,
        "sign": s_val, "disconfirm": disconfirm.strip(), "locator": loc, "url": nu,
        "primary": bool(primary), "contrary": bool(contrary), "passage_sha256": psha,
        "provenance_tier": provenance_tier, "abstract_verified": is_av, "paywalled": effective_paywalled,
        "doi": norm_doi, "pmid": norm_pmid, "database_source": db_src,
        "recorded_at": now_iso(),
    }
    if is_av:
        rec["abstract_excerpt"] = abstract_text or c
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


def _apply_export(h: dict[str, Any], *, provenance_tier: str = "") -> dict[str, Any]:
    tier = provenance_tier.strip().lower()
    if tier not in _VALID_PROVENANCE_TIERS:
        raise LoopIntegrityError(
            f"Unsupported provenance_tier: {provenance_tier!r} "
            "(expected '', 'full_text', 'abstract_verified', or 'secondary')"
        )
    exported_records: list[dict[str, Any]] = []
    abstract_verified_claims: list[dict[str, Any]] = []
    for raw_r in h.get("records", []):
        if not isinstance(raw_r, dict):
            continue
        is_av = bool(raw_r.get("abstract_verified", False))
        rec_tier = str(
            raw_r.get("provenance_tier")
            or ("abstract_verified" if is_av else ("full_text" if raw_r.get("primary") else "secondary"))
        )
        if tier and rec_tier != tier:
            continue
        rec_loc = str(raw_r.get("locator", ""))
        rec_url = str(raw_r.get("url", ""))
        rec_doi = str(raw_r.get("doi") or _extract_doi(rec_loc, rec_url))
        rec_pmid = str(raw_r.get("pmid") or _extract_pmid("", rec_loc, rec_url))
        rec_paywalled = bool(raw_r.get("paywalled", is_av))
        rec_db = str(raw_r.get("database_source", ""))
        rec_excerpt = str(raw_r.get("abstract_excerpt", ""))
        norm_rec: dict[str, Any] = {
            **raw_r,
            "provenance_tier": rec_tier,
            "abstract_verified": is_av,
            "paywalled": rec_paywalled,
            "doi": rec_doi,
            "pmid": rec_pmid,
            "database_source": rec_db,
        }
        if is_av:
            summary_text = rec_excerpt or str(raw_r.get("claim", ""))
            extracted_nums = _extract_abstract_numbers(summary_text)
            norm_rec["abstract_excerpt"] = summary_text
            norm_rec["extracted_numbers"] = extracted_nums
            abstract_verified_claims.append({
                "record_id": str(raw_r.get("record_id", "")),
                "provenance_tier": "abstract_verified",
                "paywalled": rec_paywalled,
                "doi": rec_doi,
                "pmid": rec_pmid,
                "database_source": rec_db,
                "locator": rec_loc,
                "url": rec_url,
                "topic": str(raw_r.get("topic", "")),
                "mechanism": str(raw_r.get("mechanism", "")),
                "claim": str(raw_r.get("claim", "")),
                "sign": int(raw_r.get("sign", 0)),
                "disconfirm": str(raw_r.get("disconfirm", "")),
                "primary": bool(raw_r.get("primary", False)),
                "contrary": bool(raw_r.get("contrary", False)),
                "numerical_abstract": summary_text,
                "extracted_numbers": extracted_nums,
                "passage_sha256": str(raw_r.get("passage_sha256", "")),
                "recorded_at": str(raw_r.get("recorded_at", "")),
                "caveat": "paywalled_abstract_only",
            })
        exported_records.append(norm_rec)

    allowed_ids = {str(r.get("record_id", "")) for r in exported_records}
    raw_anns = [a for a in h.get("annotations", []) if isinstance(a, dict)]
    annotations = [a for a in raw_anns if not tier or str(a.get("record_id", "")) in allowed_ids]
    return {
        "harvest_id": str(h.get("harvest_id", "")),
        "wave": int(h.get("wave", 0)),
        "stopped": bool(h.get("stopped", False)),
        "stop_reason": str(h.get("stop_reason", "")),
        "provenance_filter": tier,
        "counts": {
            "total_records": len(exported_records),
            "primary_records": sum(1 for r in exported_records if r.get("primary")),
            "contrary_records": sum(1 for r in exported_records if r.get("contrary")),
            "full_text_records": sum(1 for r in exported_records if r.get("provenance_tier") == "full_text"),
            "abstract_verified_records": len(abstract_verified_claims),
            "annotations": len(annotations),
        },
        "records": exported_records,
        "abstract_verified_claims": abstract_verified_claims,
        "annotations": annotations,
        "waves": list(h.get("waves", [])),
    }


def reserve(workspace: Path | str, harvest_id: str, worker: str, *, url: str = "", query: str = "", contrary: bool = False, ttl_seconds: float = 300.0, state_dir: Path | str | None = None) -> dict[str, Any]:
    return _tx(workspace, state_dir, lambda d: _apply_reserve(_harvest(d, harvest_id), worker, url=url, query=query, contrary=contrary, ttl_seconds=ttl_seconds))


def release(workspace: Path | str, harvest_id: str, worker: str, *, url: str = "", query: str = "", key: str = "", force: bool = False, state_dir: Path | str | None = None) -> dict[str, Any]:
    return _tx(workspace, state_dir, lambda d: _apply_release(_harvest(d, harvest_id), worker, url=url, query=query, key=key, force=force))


def record(
    workspace: Path | str, harvest_id: str, *, worker: str, topic: str, mechanism: str, claim: str,
    sign: int | str, disconfirm: str, locator: str, primary: bool, contrary: bool,
    passage: str = "", url: str = "", abstract_verified: bool = False, doi: str = "", pmid: str = "",
    paywalled: bool | None = None, database_source: str = "", state_dir: Path | str | None = None,
) -> dict[str, Any]:
    return _tx(
        workspace,
        state_dir,
        lambda d: _apply_record(
            _harvest(d, harvest_id),
            worker=worker, topic=topic, mechanism=mechanism, claim=claim, sign=sign,
            disconfirm=disconfirm, locator=locator, primary=primary, contrary=contrary,
            passage=passage, url=url, abstract_verified=abstract_verified, doi=doi, pmid=pmid,
            paywalled=paywalled, database_source=database_source,
        ),
    )


def annotate(workspace: Path | str, harvest_id: str, record_id: str, *, worker: str, note: str, disconfirm: str = "", status: str = "", state_dir: Path | str | None = None) -> dict[str, Any]:
    return _tx(workspace, state_dir, lambda d: _apply_annotate(_harvest(d, harvest_id), record_id, worker=worker, note=note, disconfirm=disconfirm, status=status))


def close_wave(workspace: Path | str, harvest_id: str, *, require_contrary: bool = True, state_dir: Path | str | None = None) -> dict[str, Any]:
    return _tx(workspace, state_dir, lambda d: _apply_close_wave(_harvest(d, harvest_id), require_contrary=require_contrary))


def export(
    workspace: Path | str,
    harvest_id: str,
    *,
    provenance_tier: str = "",
    out_path: Path | str | None = None,
    state_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Export harvest records including structured abstract_verified claim summaries without mutating state."""
    hid = harvest_id.strip()
    if not hid:
        raise LoopIntegrityError("harvest_id must be non-empty")
    snap = read_state(
        workspace,
        env_var="EPISTEMIC_HARVEST_DIR",
        subdir="harvest",
        filename="harvest_store.json",
        state_dir=state_dir,
    )
    harvests = snap.get("harvests", {})
    h = harvests.get(hid) if isinstance(harvests, dict) else None
    if not isinstance(h, dict):
        h = {
            "harvest_id": hid, "wave": 0, "stopped": False, "stop_reason": "",
            "records": [], "annotations": [], "waves": [],
        }
    payload = _apply_export(h, provenance_tier=provenance_tier)
    if out_path is not None and str(out_path).strip():
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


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
            elif op == "export":
                results.append(_apply_export(h, **kw))
            else:
                raise LoopIntegrityError(f"Unsupported harvest batch op: {op!r}")
        return results

    return _tx(workspace, state_dir, _apply)
