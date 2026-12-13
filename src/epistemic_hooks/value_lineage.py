"""Entity- and metric-scoped numeric value lineage verifier."""
from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from decimal import Decimal

from . import _lineage_slots as _ls

__all__ = ["FigureVerdict", "LineageReport", "ScopedValueLineage"]
_FENCE_RE, _THINK_RE, _TBL_SEP_RE, _MD_RE = re.compile(r"^\s*(?:```|~~~)"), re.compile(r"<thinking>.*?</thinking>", re.I | re.S), re.compile(r"^\|?(?:\s*:?-{2,}:?\s*\|)+\s*:?-{2,}:?\s*\|?$"), re.compile(r"`|\*\*|__")
_PCT_RE, _MS_RE = re.compile(r"(?:%|pp\b|pct\b|percent|bps\b)", re.I), re.compile(r"(?:\bms\b|\bbps\b|\b1,?000\b|\b10,?000\b|milli)", re.I)
_RATIO_RE, _DIFF_RE, _COMP_RE = re.compile(r"(?:\b(?:ratio|factor|speedup|fold|times)\b|[xX\u00d7])", re.I), re.compile(r"\b(?:diff\w*|delta|drop\w*|gain\w*|gap|chang\w*|reduc\w*|margin|sum|total|offset|shift)\b", re.I), re.compile(r"\b(?:complement|error|coverage|fpr|fnr|misclass\w*|1\s*-\s*[a-z]|100\s*-\s*[a-z])\b", re.I)
_EMP_RE = re.compile(r"(?<![A-Za-z0-9_./:-])([+-]?(?:\d{1,3}(?:,\d{3})+|\d+)\.\d+(?:\s*%|[xX\u00d7])?|[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)\s*%|\d{1,6}/\d{1,6}|(?:\d{1,3}(?:,\d{3})+|\d+)[xX\u00d7])(?![A-Za-z0-9_./:-])")
_KV_ALIAS: dict[str, str] = {**{t: f for f, w in (("coverage", "cov cov90 cov80 cov95 coverage"), ("width", "wid width"), ("accuracy", "wga acc accuracy"), ("brier_score", "bs brier"), ("roc_auc", "roc auroc auc"), ("log_likelihood", "ll nll llf logloss loglik"), ("std", "sd stdev stddev std sigma"), ("se", "se stderr sem"), ("error", "err error"), ("p_value", "p pval pvalue"), ("t_stat", "t z"), ("f_stat", "f"), ("coef", "b beta coef coeff"), ("chi_square", "lr chi2 chisq"), ("corr", "r corr pearson spearman")) for t in w.split()}, **{k: k for k in ("rmse", "mse", "mae", "mape", "f1", "r2", "ece", "bic", "aic", "p50", "p90", "p95", "p99")}}
_GEN_KV: frozenset[str] = frozenset(["oos", "cv", "val", "valid", "validation", "test", "testing", "train", "training", "holdout", "backtest", "score", "scores", "metric", "metrics", "value", "values", "group", "worst", "best", "mean", "avg", "average", "total", "overall", "reported", "final", "baseline", "model", "models", "discovery", "empirical", "measured", "observed", "candidate", "delta", "change", "diff", "gap", "shift", "adj", "unadj", "raw", "net", "max", "min", "num", "count", "rate", "share", "frac", "eval", "evaluation", "held", "out", "on", "of", "in", "by", "vs", "to", "at", "is", "was"])
_D0, _D1, _D10, _D100, _D1K, _D10K, _BIG, _TINY = Decimal(0), Decimal(1), Decimal(10), Decimal(100), Decimal(1000), Decimal(10000), Decimal("1e12"), Decimal("1e-5")
_Claim = tuple[_ls.SlotRecord, int, str, int, int, str]
@dataclass(frozen=True)
class FigureVerdict:
    figure: str
    verified: bool
    kind: str
    detail: str
    bound: bool = False
@dataclass(frozen=True)
class LineageReport:
    action: str
    verdicts: tuple[FigureVerdict, ...]
    unverified: tuple[str, ...]
    untrusted: tuple[str, ...] = ()
def _eff_metric(s: _ls.SlotRecord) -> str:
    parts = [p for p in _ls._norm_key(s.key).split("_") if p]
    if ("std" in parts and "error" in parts) or (parts and parts[-1] in ("std", "sd")) or re.search(r"(?:^|_)f_\d+(?:_|$)", s.key):
        return "se" if ("std" in parts and "error" in parts) else ("std" if (parts and parts[-1] in ("std", "sd")) else "f_stat")
    return s.metric if s.metric not in ("", "mean", "std") else (next((m for p in parts if (len(p) >= 2 or len(parts) == 1) and (m := _KV_ALIAS.get(p)) and m not in ("mean", "std")), "") or (next((_KV_ALIAS[t] for t in s.context_tokens if _KV_ALIAS.get(t) in ("coverage", "width")), "") if s.slot_kind == "prose" else "") or s.metric)
def _metrics_conflict(s: _ls.SlotRecord, cm: str, em: str, line: str = "") -> bool:
    return bool(cm and em and cm != em and "mean" not in (cm, em) and {cm, em} not in ({"coef", "ci"}, {"corr", "r2"}) and not (s.slot_kind == "prose" and (em in {_KV_ALIAS.get(t, t) for t in s.context_tokens} or (em == "p_value" and bool(re.search(rf"\bp\s*[<>]=?\s*{re.escape(s.num.raw)}", line, re.I))))))
def _core_kv(key: str) -> frozenset[str]:
    return frozenset((_ls.METRIC_SYNONYMS[nk],)) if (nk := _ls._norm_key(key)) in _ls.METRIC_SYNONYMS else frozenset(t for p in nk.split("_") if p and not p.isdigit() and (t := _KV_ALIAS.get(p, p)) not in _GEN_KV)
def _norm_fig(fig: str) -> str:
    return re.sub(r"\s*ms$", "", fig.strip().replace(",", "").replace("\u2212", "-").lstrip("+"), flags=re.I)
def _scan_text(bid: str, ln: int, seg: str, ce: frozenset[str], cf: dict[str, frozenset[str]]) -> list[_ls.SlotRecord]:
    buf: list[_ls.SlotRecord] = []
    pe, pf = _ls._scan_seg(buf, bid, ln, _ls._PAREN_RE.sub(" ", seg), ce, cf, True, False)
    for pm in _ls._PAREN_RE.finditer(seg):
        _ls._scan_seg(buf, bid, ln, pm.group(1), pe, pf, True, True)
    return buf
def _extract_claims(text: str) -> list[_Claim]:
    out, lines, i, in_fence, tid = list[_Claim](), _THINK_RE.sub("", text).splitlines(), 0, False, 0
    while i < len(lines):
        raw_ln = lines[i]
        if _FENCE_RE.match(raw_ln) or in_fence or not raw_ln.strip():
            in_fence, i = (not in_fence if _FENCE_RE.match(raw_ln) else in_fence), i + 1
        elif "|" in raw_ln and i + 1 < len(lines) and _TBL_SEP_RE.match(lines[i + 1].strip()):
            tid, hdrs, i, trows = tid + 1, [_MD_RE.sub("", c).strip() for c in raw_ln.strip().strip("|").split("|")], i + 2, list[tuple[int, list[str]]]()
            while i < len(lines) and "|" in lines[i] and not _FENCE_RE.match(lines[i]):
                trows.append((i + 1, [_MD_RE.sub("", c).strip() for c in lines[i].strip().strip("|").split("|")]))
                i += 1
            tname, multi = f"t{tid}", len({e for _, cs in trows if (e := _ls.extract_entities(" ".join(c for c in cs if _ls._NUM_RE.fullmatch(c.strip()) is None))[0])}) >= 2 or len({e for h in hdrs if not _ls.metric_family(h) and _ls._norm_key(h) not in _ls._GEN_HDR and (e := _ls.extract_entities(h)[0])}) >= 2
            for ridx, (ln_no, cs) in enumerate(trows):
                (re_s, rf), rm, rctx, raw_row = _ls.extract_entities(lbl := " ".join(c for c in cs if _ls._NUM_RE.fullmatch(c.strip()) is None)), _ls.metric_family(lbl), _ls._ctx_tokens(lbl), " | ".join(cs)
                for cidx, cell in enumerate(cs):
                    hm, hk, (he, hf) = _ls.metric_family((hdr := hdrs[cidx] if cidx < len(hdrs) else "").split("+/-")[0].split("\u00b1")[0]), _ls._norm_key(hdr), _ls.extract_entities(hdr)
                    out.extend((_ls.SlotRecord(tname, ln_no, s.num, s.key or (hk if (hm or (hk and hk not in _ls._GEN_HDR) or not lbl) else _ls._norm_key(lbl)), s.metric or hm or rm, s.entities | re_s | he, _ls._merge_fams(s.entity_families, _ls._merge_fams(rf, hf)), s.context_tokens | rctx | _ls._ctx_tokens(hdr), "table_cell" if s.slot_kind == "prose" else s.slot_kind, s.is_se_slot or (s.metric or hm) == "se", multi, True), ln_no, tname, ridx, cidx, raw_row) for s in _scan_text(tname, ln_no, cell, re_s | he, _ls._merge_fams(rf, hf)))
        else:
            out.extend((s, i + 1, "", -1, -1, raw_ln) for s in _scan_text("rep", i + 1, _MD_RE.sub("", raw_ln), _ls._EMPTY_FS, {}))
            i += 1
    return out
def _pair_op(a: Decimal, b: Decimal, dp1: int, dp2: int, pn: _ls.ParsedNum, pad: Decimal, pct_ok: bool, in_tbl: bool, ratio_ok: bool, diff_ok: bool) -> str | None:
    lo, hi = pn.lo - pad, pn.hi + pad
    return (((next((nm for nm, rv in (("a-b", a - b), ("abs(a-b)", abs(a - b)), ("a+b", a + b)) if lo <= rv <= hi), None) if (in_tbl or (diff_ok and (pn.decimals >= 3 or (pn.decimals >= 1 and abs(pn.value) >= _D100)))) else None) or ("(a-b)*100" if pct_ok and pn.decimals >= 2 and lo <= (a - b) * _D100 <= hi else ("(exp(a+b)-1)*100" if pct_ok and dp1 > 0 and dp2 > 0 and abs(a + b) < _D10 and pn.lo <= Decimal(str((math.exp(float(a + b)) - 1.0) * 100.0)) <= pn.hi else None))) if ((dp1 > 0 and dp2 > 0) or (in_tbl and a > _D0 and b > _D0)) else None) or (("a/b" if ratio_ok and (pn.decimals >= 3 or pn.unit == "multiplier" or in_tbl) and lo <= a / b <= hi else ("(a-b)/b*100" if pct_ok and (lo <= ((a - b) / b) * _D100 <= hi or lo <= ((b - a) / b) * _D100 <= hi) else None)) if (b != _D0 and a != b and ((ratio_ok and (pn.decimals >= 3 or pn.unit == "multiplier" or in_tbl) and lo <= a / b <= hi) or (pct_ok and (lo <= ((a - b) / b) * _D100 <= hi or lo <= ((b - a) / b) * _D100 <= hi)))) else ("k/(k+m)" if (ratio_ok and dp1 == 0 and dp2 == 0 and a > _D0 and b > _D0 and pn.lo <= a / (a + b) <= pn.hi) else None))
class ScopedValueLineage:
    """Entity- and metric-scoped Decimal value lineage verifier."""
    def __init__(self, records: Iterable[tuple[str, str] | str]) -> None:
        self._slots, self._untrusted, self._by_val = list[_ls.SlotRecord](), set[str](), dict[Decimal, list[int]]()
        self._by_q, self._by_block, self._tok_blocks = dict[tuple[int, int], list[int]](), dict[str, list[int]](), dict[str, set[str]]()
        for idx, rec in enumerate(records):
            cmd, out = rec if isinstance(rec, tuple) else ("", rec)
            for s in _ls.extract_evidence_slots(out, f"ev{idx}", command=cmd):
                if not s.trusted_producer:
                    self._untrusted.add(f"r:{_norm_fig(s.num.raw)}" if s.num.unit == "ratio" else str(s.num.value.normalize()))
                    continue
                sid, v = len(self._slots), s.num.value
                self._slots.append(s)
                self._by_val.setdefault(v, []).append(sid)
                self._by_block.setdefault(s.block_id, []).append(sid)
                for bk in ([(-1, 0)] if abs(v) >= _BIG or (v != _D0 and abs(v) < _TINY) else [(dp, int((v * (_D10 ** dp)).to_integral_value())) for dp in (1, 2, 3, 4, 5) if s.num.decimals > dp or s.num.unit == "ratio"]):
                    self._by_q.setdefault(bk, []).append(sid)
                for tok in (s.context_tokens | s.entities):
                    self._tok_blocks.setdefault(tok, set()).add(s.block_id)
        self._dense, self._df_cap = len(self._slots) > 30, max(2, int(0.22 * len(self._by_block)))
    def _cands(self, val: Decimal, lo: Decimal, hi: Decimal, dp: int) -> list[int]:
        qdp = min(5, max(1, dp))
        bks = [(-1, 0), *((qdp, int((val * (_D10 ** qdp)).to_integral_value()) + d) for d in (-1, 0, 1))] if (abs(val) < _BIG and not (val != _D0 and abs(val) < _TINY)) else [(-1, 0)]
        return list(dict.fromkeys([*self._by_val.get(val, ()), *(sid for bk in bks for sid in self._by_q.get(bk, ()) if (ev := self._slots[sid].num).value == val or ((ev.decimals > dp or ev.unit == "ratio") and lo <= ev.value <= hi))]))
    def _scope_ok(self, cl: _Claim, ev: _ls.SlotRecord, kind: str, op: str, tbl_blocks: frozenset[str] | set[str], doc_blocks: frozenset[str] | set[str]) -> tuple[bool, bool]:
        s, line, cm, em, dp, ev_dp = cl[0], cl[5], _eff_metric(cl[0]), _eff_metric(ev), cl[0].num.decimals, ev.num.decimals
        if _ls.entities_conflict(s.entity_families, ev.entity_families) or _metrics_conflict(s, cm, em, line) or ("assert" in ev.entities and ev_dp <= 1 < dp) or (s.is_se_slot != ev.is_se_slot and ((s.is_se_slot and em and em not in ("se", "std")) or (ev.is_se_slot and cm not in ("se", "std") and not ({"se", "std", "stderr", "sd"} & s.context_tokens)))):
            return False, False
        ent_ov, tbl_co, co = bool(s.entities & ev.entities), (tc := bool(cl[2]) and ev.block_id in tbl_blocks), tc or ev.block_id in doc_blocks
        ev_lbl = frozenset(_KV_ALIAS.get(t, t) for t in (_ls._ctx_tokens(ev.key) | _ls._ctx_tokens(ev.metric) | ev.context_tokens | ev.entities | (frozenset((em,)) if em else _ls._EMPTY_FS))) | _core_kv(ev.key)
        if s.slot_kind == "kv" and s.key and (((ev.multi_entity_table and ev.entities and not ent_ov and s.key != ev.key) or (self._dense and kind == "direct_rounded" and ev.entities and not ent_ov and not co)) or (((req := _core_kv(s.key)) or cm) and not (s.key == ev.key or (cm and cm == em) or bool(req & ev_lbl) or (not ev.key and not em and ((ent_ov or co) and dp >= 3))))):
            return False, False
        met_ov, key_ov, ctx_ov = bool(cm and cm == em and cm != "mean"), bool(s.key and ev.key and ((s.key == ev.key and s.key not in _GEN_KV) or bool(_core_kv(s.key) & _core_kv(ev.key)))), s.context_tokens & ev.context_tokens
        spec_ov = any(len(self._tok_blocks.get(t, ())) <= self._df_cap for t in ctx_ov if t not in _GEN_KV)
        strong_ent = any(bool(ov := cv & ev.entity_families.get(fk, _ls._EMPTY_FS)) and (fk not in ("split", "method") or any(len(self._tok_blocks.get(t, ())) <= self._df_cap for t in ov)) for fk, cv in s.entity_families.items()) or any(len(self._tok_blocks.get(t, ())) <= self._df_cap for t in (s.entities & ev.entities) if t not in _GEN_KV)
        bound = strong_ent or met_ov or key_ov or spec_ov
        if op in ("direct", "1-x", "neg") and ev.num.unit != "ratio" and ev_dp <= 2 and ev_dp < dp and (not bound or ev_dp <= 1) and not (co and ev_dp == 1 and abs(s.num.value) >= _D10):
            return False, False
        if not self._dense:
            return True, bound or bool(ctx_ov)
        if dp <= 4 and s.multi_entity_table and s.entities and ev.entities and not (ent_ov or bool({p for e in s.entities for p in (e, *e.split("_")) if len(p) >= 2 and p not in _GEN_KV} & {p for e in ev.entities for p in (e, *e.split("_")) if len(p) >= 2 and p not in _GEN_KV}) or key_ov or spec_ov or tbl_co):
            return False, False
        return ((True if ((dp >= 6 and (bound or co or bool(ctx_ov))) or s.num.unit == "ratio" or (abs(s.num.value) >= _D1K and dp >= 1) or (co and dp >= 1)) else (bound if dp in (4, 5) else ((bound or (abs(s.num.value) >= _D100 and bool(ctx_ov))) if dp == 3 else (key_ov or (met_ov and (strong_ent or spec_ov)) or (strong_ent and (spec_ov or bool(ctx_ov))) or (abs(s.num.value) >= _D100 and (ent_ov or bool(ctx_ov))))))) if kind == "direct_exact" else ((True if ((dp >= 6 and (bound or co or bool(ctx_ov))) or (co and dp >= 2)) else (bound if dp in (3, 5) else ((bound or (bool(ctx_ov) and ev_dp >= 6)) if dp == 4 else ((key_ov or (strong_ent and (met_ov or spec_ov or abs(s.num.value) >= _D10)) or (met_ov and spec_ov) or (abs(s.num.value) >= _D100 and (strong_ent or spec_ov))) if dp == 2 else (key_ov or (met_ov and spec_ov)))))) if kind == "direct_rounded" else ((ev_dp >= dp - 2 and dp >= 3 and (bound or co)) if op == "/100" else ((bound or co or (bool(ctx_ov) and dp >= 2)) if op in ("*100", "*1000", "*10000") else (((bound or tbl_co) and (key_ov or bool(_COMP_RE.search(line))) and (dp >= 3 or tbl_co)) if op in ("1-x", "100-x", "(1-x)*100") else ((tbl_co or met_ov or key_ov) if op == "(exp(x)-1)*100" else (co or (bound if dp >= 3 else (key_ov or (met_ov and strong_ent)))))))))), bound
    def _match_pass1(self, cl: _Claim, tbl_blocks: frozenset[str] | set[str], doc_blocks: frozenset[str] | set[str]) -> tuple[FigureVerdict, Decimal, str] | None:
        v, lo, hi, dp, line, pct_ok = (pn := cl[0].num).value, pn.lo, pn.hi, pn.decimals, cl[5], pn.unit == "percent" or bool(_PCT_RE.search(cl[5]))
        cands: list[tuple[str, Decimal, Decimal, Decimal, int]] = [("direct", v, lo, hi, dp)]
        if pn.unit != "ratio":
            cands.append(("neg", -v, -hi, -lo, dp))
            if pct_ok:
                cands.extend((("*100", v / _D100, lo / _D100, hi / _D100, dp + 2), ("100-x", _D100 - v, _D100 - hi, _D100 - lo, dp), ("(1-x)*100", _D1 - v / _D100, _D1 - hi / _D100, _D1 - lo / _D100, dp + 2)))
                if (fl := float(_D1 + lo / _D100)) > 1e-9 and (fh := float(_D1 + hi / _D100)) > 1e-9:
                    cands.append(("(exp(x)-1)*100", Decimal(str(math.log(float(_D1 + v / _D100)))), Decimal(str(math.log(fl))), Decimal(str(math.log(fh))), dp + 1))
            if _D0 <= v <= _D1 and dp >= 2:
                cands.extend((("1-x", _D1 - v, _D1 - hi, _D1 - lo, dp), ("/100", v * _D100, lo * _D100, hi * _D100, max(0, dp - 2))))
            if pn.unit == "time_ms" or _MS_RE.search(line):
                cands.extend((("*1000", v / _D1K, lo / _D1K, hi / _D1K, dp + 3), ("*10000", v / _D10K, lo / _D10K, hi / _D10K, dp + 4)))
        for op, tv, tlo, thi, tdp in cands:
            for sid in self._cands(tv, tlo, thi, tdp):
                ev = self._slots[sid]
                if not ((op == "direct" and pn.unit == "multiplier" and ev.num.unit != "multiplier") or (op == "/100" and ev.num.unit != "percent" and not _PCT_RE.search(" ".join(ev.context_tokens)))) and (sc := self._scope_ok(cl, ev, (kind := ("direct_exact" if ev.num.value == v else "direct_rounded") if op == "direct" else "unary"), op, tbl_blocks, doc_blocks))[0]:
                    return FigureVerdict(pn.raw, True, kind, f"{op}@{ev.block_id}:L{ev.line_no}", sc[1]), ev.num.value, ev.block_id
        return None
    def _match_pass2(self, cl: _Claim, row_a: list[tuple[_Claim, Decimal]], by_col: dict[tuple[str, int], list[tuple[_Claim, Decimal]]]) -> FigureVerdict | None:
        s, pn = cl[0], cl[0].num
        if pn.unit == "ratio" or (s.slot_kind == "kv" and (_core_kv(s.key) or _eff_metric(s)) and pn.decimals < 3):
            return None
        pct_ok, ratio_ok, diff_ok, half = pn.unit == "percent" or bool(_PCT_RE.search(cl[5])), pn.unit == "multiplier" or bool(_RATIO_RE.search(cl[5])), bool(cl[2]) or bool(_DIFF_RE.search(cl[5])), (pn.hi - pn.lo) / Decimal(2)
        vals = [(ac, ac[0].num.value, ev_v, ac[0].num.decimals) for ac, ev_v in row_a if ac is not cl]
        if any((base != _D0 and pn.decimals >= 3 and pn.lo <= _D1 / base <= pn.hi) or (bool(cl[2]) and pct_ok and adp >= 3 and pn.lo <= base * _D10 <= pn.hi) or (pct_ok and abs(base) < _D10 and pn.lo <= Decimal(str((math.exp(float(base)) - 1.0) * 100.0)) <= pn.hi) for _, av, ev_v, adp in vals for base in (ev_v, av)):
            return FigureVerdict(pn.raw, True, "pass2", "unary_p2", True)
        if hit := next((FigureVerdict(pn.raw, True, "pass2", op, True) for i, (_, av1, ev1, dp1) in enumerate(vals) for j, (_, av2, ev2, dp2) in enumerate(vals) if i != j for a, b, pad in ((ev1, ev2, _D0), (av1, av2, min(half, _D10 ** (-min(dp1, dp2))) if dp1 > 0 and dp2 > 0 else _D0)) if (op := _pair_op(a, b, dp1, dp2, pn, pad, pct_ok, bool(cl[2]), ratio_ok, diff_ok))), None):
            return hit
        if not cl[2]:
            return None
        ca = [(ac, ev_v) for ac, ev_v in by_col.get((cl[2], cl[4]), ()) if ac is not cl]
        return FigureVerdict(pn.raw, True, "pass2", "col_agg", True) if any(2 <= len(seq) <= 20 and (pn.lo <= (sm := sum(seq, _D0)) <= pn.hi or pn.lo <= sm / Decimal(len(seq)) <= pn.hi) for grp in (ca, [(ac, ev_v) for ac, ev_v in ca if ac[3] < cl[3]]) for seq in ([v for _, v in grp], [ac[0].num.value for ac, _ in grp])) else (FigureVerdict(pn.raw, True, "pass2", "col_diff", True) if (pn.decimals >= 3 or pct_ok) and any(cac[3] != cl[3] and any(pn.lo <= d <= pn.hi for d in (ev_v - cev, cev - ev_v, av - cac[0].num.value, cac[0].num.value - av)) for ac, av, ev_v, _ in vals for cac, cev in by_col.get((cl[2], ac[4]), ())) else None)
    def _fail(self, fig: str, pn: _ls.ParsedNum) -> FigureVerdict:
        return FigureVerdict(fig, False, "untrusted", "untrusted_inline", False) if (f"r:{_norm_fig(pn.raw)}" if pn.unit == "ratio" else str(pn.value.normalize())) in self._untrusted else FigureVerdict(fig, False, "unverified", "no_match", False)
    def _run_claims(self, claims: list[_Claim]) -> dict[int, FigureVerdict]:
        verdicts, by_line, by_col = dict[int, FigureVerdict](), dict[tuple[str, int], list[tuple[_Claim, Decimal]]](), dict[tuple[str, int], list[tuple[_Claim, Decimal]]]()
        tbl_b, tbl_cnt, b_lines, b_cnt, e_lines, e_cnt = dict[str, set[str]](), dict[str, Counter[str]](), dict[str, set[int]](), Counter[str](), dict[str, set[int]](), Counter[str]()
        for idx, cl in enumerate(claims):
            if (hit := self._match_pass1(cl, _ls._EMPTY_FS, _ls._EMPTY_FS)) is not None:
                verdicts[idx] = hit[0]
                by_line.setdefault((cl[2], cl[1]), []).append((cl, hit[1]))
                by_col.setdefault((cl[2], cl[4]), []).append((cl, hit[1]))
                if hit[0].bound:
                    b_lines.setdefault(hit[2], set()).add(cl[1])
                    b_cnt[hit[2]] += 1
                    tbl_b.setdefault(cl[2], set()).add(hit[2])
            elif cl[0].num.decimals >= 3:
                s, seen_b = cl[0], set[str]()
                for sid in self._by_val.get(s.num.value, ()):
                    ev = self._slots[sid]
                    if ev.num.decimals >= s.num.decimals and ev.block_id not in seen_b and not _ls.entities_conflict(s.entity_families, ev.entity_families) and not _metrics_conflict(s, _eff_metric(s), _eff_metric(ev), cl[5]):
                        seen_b.add(ev.block_id)
                        e_lines.setdefault(ev.block_id, set()).add(cl[1])
                        e_cnt[ev.block_id] += 1
                        tbl_cnt.setdefault(cl[2], Counter())[ev.block_id] += 1
        for t, cnt in tbl_cnt.items():
            tbl_b.setdefault(t, set()).update(b for b, n in cnt.items() if n >= 2)
        doc_b = {b for b, n in b_cnt.items() if n >= 3 and len(b_lines[b]) >= 2} | {b for b, n in e_cnt.items() if n >= 4 and len(e_lines[b]) >= 3}
        for idx, cl in enumerate(claims):
            if idx not in verdicts and (doc_b or (cl[2] and tbl_b.get(cl[2]))) and (hit := self._match_pass1(cl, tbl_b.get(cl[2], _ls._EMPTY_FS) if cl[2] else _ls._EMPTY_FS, doc_b)) is not None:
                verdicts[idx] = hit[0]
                by_line.setdefault((cl[2], cl[1]), []).append((cl, hit[1]))
                by_col.setdefault((cl[2], cl[4]), []).append((cl, hit[1]))
        for idx, cl in enumerate(claims):
            if idx not in verdicts:
                verdicts[idx] = v2 if (v2 := self._match_pass2(cl, by_line.get((cl[2], cl[1]), []), by_col)) is not None else self._fail(cl[0].num.raw, cl[0].num)
                if verdicts[idx].verified:
                    by_line.setdefault((cl[2], cl[1]), []).append((cl, cl[0].num.value))
        return verdicts
    def check_figure(self, figure: str, context_text: str = "") -> FigureVerdict:
        if (pn := _ls.parse_decimal_interval(figure)) is None:
            return FigureVerdict(figure, False, "unverified", "unparseable", False)
        if context_text and (claims := _extract_claims(context_text)) and (matched := [i for i, c in enumerate(claims) if _norm_fig(c[0].num.raw).rstrip("%") == _norm_fig(figure).rstrip("%")]):
            vs = self._run_claims(claims)
            return replace(next((vs[i] for i in matched if vs[i].verified), vs[matched[0]]), figure=figure)
        cl: _Claim = (_ls.SlotRecord("rep", 1, pn, "", "", _ls._EMPTY_FS, {}, _ls._ctx_tokens(context_text), "prose", False, False, True), 1, "", -1, -1, context_text)
        return replace(hit[0], figure=figure) if (hit := self._match_pass1(cl, _ls._EMPTY_FS, _ls._EMPTY_FS)) is not None else self._fail(figure, pn)
    def verify_report(self, report_text: str, *, figures: Sequence[str] | None = None, max_unverified_ratio: float = 0.25) -> LineageReport:
        vs = self._run_claims(claims := _extract_claims(report_text))
        if figures is None:
            out_v = [vs[i] for i, cl in enumerate(claims) if _EMP_RE.fullmatch(cl[0].num.raw.strip())]
        else:
            by_k, lines, out_v = dict[str, list[int]](), report_text.splitlines(), list[FigureVerdict]()
            for i, cl in enumerate(claims):
                for k in {cl[0].num.raw, (nf := _norm_fig(cl[0].num.raw)), nf.rstrip("%"), nf.lstrip("-"), nf.lstrip("-").rstrip("%")} - {""}:
                    by_k.setdefault(k, []).append(i)
            out_v = [replace(next((vs[i] for i in m_ids if vs[i].verified), vs[m_ids[0]]), figure=fig) if (m_ids := by_k.get(fig) or by_k.get(nf := _norm_fig(fig)) or by_k.get(nf.rstrip("%")) or by_k.get(nf.lstrip("-")) or by_k.get(nf.lstrip("-").rstrip("%"))) else self.check_figure(fig, next((x for x in lines if fig in x), "")) for fig in figures]
        untr, unv = tuple(v.figure for v in out_v if v.kind == "untrusted"), tuple(v.figure for v in out_v if not v.verified)
        return LineageReport("deny" if (untr or (unv and (len(out_v) <= 5 or len(unv) / len(out_v) > max_unverified_ratio))) else ("advise" if unv else "allow"), tuple(out_v), unv, untr)
