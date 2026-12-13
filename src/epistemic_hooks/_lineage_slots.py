"""Alphanumeric entity normalization, exact Decimal intervals, and local slot ownership."""
from __future__ import annotations

import ast
import json
import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from functools import lru_cache
from typing import Any

__all__ = ["METRIC_SYNONYMS", "ParsedNum", "SlotRecord", "entities_conflict", "extract_entities", "extract_evidence_slots", "is_untrusted_inline_command", "metric_family", "parse_decimal_interval"]
_EMPTY_FS: frozenset[str] = frozenset()
_M_GROUPS = (("chi_square", "chi_square chi2 chisq chi_sq chi_squared lr lr_stat likelihood_ratio lrt deviance"), ("log_likelihood", "nll llf log_likelihood ll loglik log_lik neg_log_likelihood log_loss logloss cross_entropy"), ("f_stat", "f_om4 f_stat f_statistic f_val f_value f_test f_omnibus f"), ("t_stat", "t_unadj t_adj t_stat t_statistic t_val t_value t_score z_stat z_score t"), ("coef", "b_unadj b_adj beta beta_unadj beta_adj coef coeff coefficient slope estimate est effect ate b"), ("p_value", "p_4 p_val p_value pval pvalue p_adj p_unadj p"), ("roc_auc", "roc_auc auc auroc auc_roc c_stat c_index"), ("pr_auc", "pr_auc auprc average_precision"), ("brier_score", "brier_score brier brier_loss"), ("mean", "mean avg average mu"), ("se", "se stderr std_err standard_error sem"), ("std", "std sd stdev stddev"), ("accuracy", "accuracy acc"), ("f1", "f1 f1_score"), ("r2", "r2 r_squared"), ("corr", "corr correlation pearson spearman"), ("throughput", "throughput rps qps"), ("ci", "ci ci_lo ci_hi"))
METRIC_SYNONYMS: dict[str, str] = {**{t: f for f, w in _M_GROUPS for t in w.split()}, **{k: k for k in ("precision", "recall", "ece", "rmse", "mse", "mae", "mape", "loss", "median", "iqr", "ks", "aic", "bic", "sharpe", "latency", "p50", "p90", "p95", "p99", "p999")}}
_METHOD_CANON: dict[str, str] = {**{k: k for k in ("erm", "group_dro", "dro", "oracle", "irm", "vrex", "coral", "dann", "jtt", "dfr", "lff", "subg", "mixup", "catboost", "gbdt", "mlp", "svm", "knn", "lasso", "ridge", "elasticnet", "ols", "wls", "gls", "logreg", "arima", "garch", "cox", "resnet", "vit", "bert", "lstm", "gru")}, "groupdro": "group_dro", "xgb": "xgb", "xgboost": "xgb", "lgb": "lgbm", "lgbm": "lgbm", "lightgbm": "lgbm", "rf": "rf", "random_forest": "rf", "logistic": "logreg"}
_SPLIT_CANON, _GEN_HDR, _PY_SAFE = {"train": "train", "training": "train", "val": "val", "valid": "val", "validation": "val", "test": "test", "testing": "test"}, frozenset({"value", "val", "score", "result", "estimate", "stat", "metric"}), frozenset({"math", "sys", "decimal", "fractions", "statistics", "re", "json", "string", "itertools", "functools", "operator", "builtins"})
_NON_ENT_IDX, _STOP = frozenset({"f1", "r2", "l1", "l2", "p1", "p5", "p10", "p25", "p50", "p75", "p90", "p95", "p99", "p999", "q25", "q50", "q75", "q90", "q95", "q99", "ci90", "ci95", "ci99", "chi2", "ks2", "top1", "top3", "top5", "top10", "fp16", "fp32", "bf16", "int8", "int16", "int32", "int64", "float16", "float32", "float64", "utf8", "sha256", "md5", "py39", "py310", "py311", "py312"}), frozenset({"the", "and", "for", "with", "from", "that", "this", "are", "was", "were", "has", "have", "had", "not", "but", "all", "any", "can", "per", "via", "into", "over", "under", "between", "value", "values", "score", "scores", "metric", "metrics", "result", "results", "note", "notes", "typically", "about", "approx", "around", "total", "summary", "model", "models", "feature", "features", "entity", "column", "row", "rows", "count", "num", "number", "obs"})
_IDX_TOK_RE, _IDENT_RE, _PAREN_RE = re.compile(r"^([a-z][a-z_]*?)(?:_(\d{1,4})|(\d{1,3}))$"), re.compile(r"\b[a-z][a-z0-9_-]*\b(?!\.\d)"), re.compile(r"\(([^()\n]{1,160})\)")
_NUM_S = r"(?:[+-]?\$\s*(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?|\$[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?|\d{1,6}/\d{1,6}|[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?(?:[eE][+-]?\d+)?(?:\s*%|\s*ms\b|[xX\u00d7])?)"
_PM_S = r"(?:\s*(?:\u00b1|\+/-|\+-)\s*(" + _NUM_S + r"))?"
_KV_RE, _NUM_RE = re.compile(r'(?:^|(?<=[\s,;(\[{]))(?:"([A-Za-z0-9_ .-]{1,40})"\s*:\s*|([A-Za-z_][A-Za-z0-9_.-]{0,35})\s*=\s*|((?:[A-Za-z_][A-Za-z0-9_.-]{0,35}|(?:19|20)\d{2}[\s_-]?[qQ][1-4])(?:\s+[A-Za-z0-9_.-]{1,18})?):\s+)(' + _NUM_S + r")" + _PM_S), re.compile(r"(?<![A-Za-z0-9_./:-])(" + _NUM_S + r")" + _PM_S + r"(?![A-Za-z0-9_./:-])")
_SCRUB_RE, _DEC_RE, _IO_RE = re.compile(r"\b(?:\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?)?|v?\d+\.\d+\.\d+|\d{1,2}:\d{2}:\d{2})\b"), re.compile(r"^([+-]?)(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$"), re.compile(r"\b(?:open|read_text|read_bytes|read_csv|read_parquet|read_json|read_excel|read_sql|read_table|read_feather|read_pickle|connect|subprocess|fileinput|glob|rglob|listdir|scandir|load|loadtxt|fromfile|urlopen|get|post)\s*\(|\b(?:sys\.stdin|os\.walk|Path\()")
_APOS_RE, _NON_ALNUM_RE, _TOK_RE, _PF_TOK_RE = re.compile(r"'[a-z]+\b"), re.compile(r"[^a-z0-9]+"), re.compile(r"[a-z][a-z0-9_]*"), re.compile(r"p_\d+|f_om\d*")
_LOGREG_RE, _RF_RE, _GDRO_RE = re.compile(r"\blogistic\s+regression\b"), re.compile(r"\brandom\s+forest\b"), re.compile(r"\bgroup\s+dro\b")
_Q_Y_RE, _Q_PRE_RE = re.compile(r"\b((?:19|20)\d{2})[\s_-]?q([1-4])\b"), re.compile(r"\bq([1-4])[\s_-]?((?:19|20)?\d{2})\b")
_FAM_NUM_RE = re.compile(r"\b(group|fold|model|split|tier|cohort|cluster|regime|bucket|bin|decile|class|variant|epoch|slice|sig|signal|arm|run|seed|trial|stratum|shard|exp|case|layer|block)\s+(\d{1,4})\b(?!\.\d)")
_DIGIT_RE, _RATIO_LIT_RE = re.compile(r"\d"), re.compile(r"(\d{1,6})/(\d{1,6})")
_MS_END_RE, _MS_STRIP_RE, _PATH_SEP_RE = re.compile(r"(?:\d|\s)ms$", re.I), re.compile(r"\s*ms$", re.I), re.compile(r"[/\\]")
_INLINE_ECHO_RE, _INLINE_HEREDOC_RE, _INLINE_AWK_RE, _INLINE_AWK_FILE_RE = re.compile(r"^(?:echo|printf)\b"), re.compile(r"^cat\s*<<"), re.compile(r"^g?awk\b.*begin\s*\{"), re.compile(r"\}\s*['\"]?\s+\S+")
_ALNUM_RE, _ALPHA_WORD_RE, _LINE_NUM_RE = re.compile(r"[A-Za-z0-9]"), re.compile(r"[A-Za-z_]+"), re.compile(r"^\s*\d+:\s+(.*)$")
_PIPE_SEP_RE, _WS_COL_RE, _SINGLE_HDR_RE, _DASH_SEP_RE = re.compile(r"^\|?(?:\s*:?-{2,}:?\s*\|)+\s*:?-{2,}:?\s*\|?$"), re.compile(r"\s{2,}|\t+"), re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*"), re.compile(r"^(?:\s*-{2,}\s*){2,}$")
@dataclass(frozen=True)
class ParsedNum:
    raw: str
    value: Decimal
    lo: Decimal
    hi: Decimal
    decimals: int
    unit: str
@dataclass(frozen=True)
class SlotRecord:
    block_id: str
    line_no: int
    num: ParsedNum
    key: str
    metric: str
    entities: frozenset[str]
    entity_families: dict[str, frozenset[str]]
    context_tokens: frozenset[str]
    slot_kind: str
    is_se_slot: bool
    multi_entity_table: bool
    trusted_producer: bool
@lru_cache(maxsize=4096)
def _norm_key(text: str) -> str:
    low = text.strip().lower()
    if not low:
        return ""
    if "'" in low:
        low = _APOS_RE.sub("", low)
    return _NON_ALNUM_RE.sub("_", low).strip("_")
@lru_cache(maxsize=4096)
def _ctx_tokens(text: str) -> frozenset[str]:
    low = text.lower()
    if "'" in low:
        low = _APOS_RE.sub("", low)
    return frozenset(p for t in _TOK_RE.findall(low) if len(t) >= 2 and t not in _STOP for p in (t, *t.split("_")) if len(p) >= 2 and p not in _STOP)
def _merge_fams(a: Mapping[str, frozenset[str]], b: Mapping[str, frozenset[str]]) -> dict[str, frozenset[str]]:
    if not a:
        return dict(b) if b else {}
    if not b:
        return dict(a)
    out = dict(a)
    for k, v in b.items():
        out[k] = out[k] | v if k in out else v
    return out
@lru_cache(maxsize=4096)
def metric_family(text: str) -> str:
    """Normalize a metric label or phrase into its canonical metric family name."""
    if not (key := _norm_key(text)) or key in METRIC_SYNONYMS:
        return METRIC_SYNONYMS.get(key, "")
    parts = [p for p in key.split("_") if p]
    if parts[-1] in ("se", "stderr", "sem") or (key.startswith(("p_", "f_om")) and _PF_TOK_RE.fullmatch(key)):
        return "se" if parts[-1] in ("se", "stderr", "sem") else ("p_value" if key.startswith("p_") else "f_stat")
    return next((METRIC_SYNONYMS[g] for n in (3, 2) for i in range(len(parts) - n + 1) if (g := "_".join(parts[i : i + n])) in METRIC_SYNONYMS), next((METRIC_SYNONYMS[p] for p in parts if len(p) >= 2 and p in METRIC_SYNONYMS), ""))
@lru_cache(maxsize=4096)
def _extract_entities_cached(text: str) -> tuple[frozenset[str], dict[str, frozenset[str]]]:
    work = text.lower()
    if "'" in work:
        work = _APOS_RE.sub("", work)
    if "group" in work:
        work = _GDRO_RE.sub("group_dro", work)
    if "random" in work:
        work = _RF_RE.sub("random_forest", work)
    if "logistic" in work:
        work = _LOGREG_RE.sub("logreg", work)
    ents: set[str] = set()
    fams: dict[str, set[str]] = {}
    def _put(fam: str, val: str, ent: str) -> str:
        ents.add(ent)
        fams.setdefault(fam, set()).add(val)
        return " "
    if _DIGIT_RE.search(work):
        if "q" in work:
            work = _Q_Y_RE.sub(lambda m: _put("quarter", f"{m.group(1)}q{m.group(2)}", f"{m.group(1)}q{m.group(2)}"), work)
            work = _Q_PRE_RE.sub(lambda m: _put("quarter", (c := f"{m.group(2) if len(m.group(2)) == 4 else '20' + m.group(2)}q{m.group(1)}"), c), work)
        work = _FAM_NUM_RE.sub(lambda m: _put((f := "sig" if m.group(1) == "signal" else m.group(1)), str(int(m.group(2))), f"{f}_{m.group(2)}"), work)
    seen: set[str] = set()
    for m in _IDENT_RE.finditer(work):
        tok = m.group(0).replace("-", "_").strip("_")
        if not tok or tok in seen:
            continue
        seen.add(tok)
        if tok in _STOP or tok in METRIC_SYNONYMS or tok in _NON_ENT_IDX or (tok.startswith(("p_", "f_om")) and _PF_TOK_RE.fullmatch(tok)):
            continue
        if tok in _METHOD_CANON or tok in _SPLIT_CANON:
            _put("method" if tok in _METHOD_CANON else "split", (c := _METHOD_CANON.get(tok, _SPLIT_CANON.get(tok, tok))), c)
        elif tok[-1].isdigit() and (im := _IDX_TOK_RE.match(tok)) and (fam := im.group(1).rstrip("_")) not in METRIC_SYNONYMS:
            _put("sig" if fam == "signal" else fam, str(int(im.group(2) or im.group(3) or "0")), tok)
        elif "_" in tok and metric_family(tok):
            for s in (p for p in tok.split("_") if p in _SPLIT_CANON or p in _METHOD_CANON):
                _put("split" if s in _SPLIT_CANON else "method", (c := _SPLIT_CANON.get(s, _METHOD_CANON.get(s, s))), c)
        elif len(tok) >= 3 or "_" in tok:
            ents.add(tok)
    return frozenset(ents), {k: frozenset(v) for k, v in fams.items()}
def extract_entities(text: str) -> tuple[frozenset[str], dict[str, frozenset[str]]]:
    """Extract alphanumeric entities and indexed/competing entity families."""
    ents, fams = _extract_entities_cached(text)
    return ents, dict(fams) if fams else {}
def entities_conflict(claim_families: Mapping[str, frozenset[str]], ev_families: Mapping[str, frozenset[str]]) -> bool:
    """Return True when claim and evidence share an entity family with disjoint members."""
    return any(bool(cv and (ev := ev_families.get(fam)) and cv.isdisjoint(ev)) for fam, cv in claim_families.items())
@lru_cache(maxsize=4096)
def parse_decimal_interval(raw: str) -> ParsedNum | None:
    """Parse a numeric literal with unit into exact Decimal value and rounding half-width."""
    if not (s := raw.strip()):
        return None
    norm = s.replace("\u2212", "-")
    if "/" in norm and (rm := _RATIO_LIT_RE.fullmatch(norm)):
        return None if (d_i := int(rm.group(2))) == 0 else ParsedNum(s, (v := Decimal(int(rm.group(1))) / Decimal(d_i)), v, v, 0, "ratio")
    unit, body = ("percent", norm[:-1].strip()) if norm.endswith("%") else (("time_ms", _MS_STRIP_RE.sub("", norm).strip()) if norm.endswith(("ms", "MS", "Ms", "mS")) and _MS_END_RE.search(norm) else (("multiplier", norm[:-1].strip()) if norm[-1] in ("x", "X", "\u00d7") else (("currency", (norm[1:] if norm[0] == "$" else norm[0] + norm[2:]).strip()) if norm.startswith("$") or (len(norm) >= 2 and norm[0] in "+-" and norm[1] == "$") else ("scalar", norm))))
    if not (dm := _DEC_RE.match(body)) or abs(exp := int(dm.group(3)) if dm.group(3) else 0) > 30:
        return None
    try:
        val, fl = Decimal(body.replace(",", "")), len(dm.group(2) or "")
        return ParsedNum(s, val, val - (half := Decimal("0.5") * (Decimal(10) ** (exp - fl))), val + half, max(0, fl - exp), unit)
    except (InvalidOperation, ArithmeticError, ValueError):
        return None
def is_untrusted_inline_command(cmd: str) -> bool:
    """Return True if a shell command merely echoes/prints inline literals without data I/O."""
    if not (text := cmd.strip()) or _IO_RE.search(text):
        return False
    low = text.lower()
    if (_INLINE_ECHO_RE.match(low) and "|" not in text) or _INLINE_HEREDOC_RE.match(low) or (_INLINE_AWK_RE.match(low) and not _INLINE_AWK_FILE_RE.search(low)):
        return True
    try:
        toks = shlex.split(text)
    except ValueError:
        return False
    head = _PATH_SEP_RE.split(toks[0])[-1].lower() if toks else ""
    if head.endswith(".exe"):
        head = head[:-4]
    if head in ("echo", "printf") or (head in ("node", "perl", "ruby") and "-e" in toks):
        return True
    if head in ("sh", "bash", "zsh") and "-c" in toks:
        return (idx := toks.index("-c")) + 1 < len(toks) and is_untrusted_inline_command(toks[idx + 1])
    if head.startswith("python") and "-c" in toks and (idx := toks.index("-c")) + 1 < len(toks) and not _IO_RE.search(toks[idx + 1]):
        try:
            return not any(any(n not in _PY_SAFE for n in ([a.name.split(".")[0] for a in nd.names] if isinstance(nd, ast.Import) else [nd.module or ""])) for nd in ast.walk(ast.parse(toks[idx + 1])) if isinstance(nd, (ast.Import, ast.ImportFrom)))
        except SyntaxError:
            return True
    return False
def _emit(out: list[SlotRecord], bid: str, ln: int, raw: str, se: str | None, key: str, met: str, ents: frozenset[str], fams: dict[str, frozenset[str]], ctx: frozenset[str], kind: str, multi: bool, ok: bool) -> None:
    if (pn := parse_decimal_interval(raw)) is not None:
        out.append(SlotRecord(bid, ln, pn, key, met, ents, fams, ctx, kind, met == "se", multi, ok))
    if se and (spn := parse_decimal_interval(se)) is not None:
        out.append(SlotRecord(bid, ln, spn, f"{key}_se" if key and not key.endswith("_se") else "se", "se", ents, fams, ctx | frozenset({"se"}), kind, True, multi, ok))
def _cell_num(cell: str) -> re.Match[str] | None:
    return m if (m := _NUM_RE.fullmatch(cell.strip())) is not None and parse_decimal_interval(m.group(1)) is not None else None
def _parse_table(out: list[SlotRecord], bid: str, hdrs: list[str], rows: list[tuple[int, list[str]]], ok: bool) -> None:
    multi = len({e for _, cs in rows if (e := extract_entities(" ".join(c for c in cs if _cell_num(c) is None))[0])}) >= 2 or len({e for h in hdrs if not metric_family(h) and _norm_key(h) not in _GEN_HDR and (e := extract_entities(h)[0])}) >= 2
    for ln, cs in rows:
        off, lbl = (1 if len(cs) == len(hdrs) + 1 else 0), " ".join(c for c in cs if _cell_num(c) is None)
        (re_s, rf), rm, rctx = extract_entities(lbl), metric_family(lbl), _ctx_tokens(lbl)
        for ci, c in enumerate(cs):
            if (m := _cell_num(c)) is not None:
                hdr = hdrs[ci - off] if 0 <= ci - off < len(hdrs) else ""
                hm, hk, (he, hf) = metric_family(hdr), _norm_key(hdr), extract_entities(hdr)
                _emit(out, bid, ln, m.group(1), m.group(2), hk if (hm or (hk and hk not in _GEN_HDR) or not lbl) else _norm_key(lbl), hm or rm, re_s | he, _merge_fams(rf, hf), rctx | _ctx_tokens(hdr), "table_cell", multi, ok)
def _walk_json(out: list[SlotRecord], bid: str, ln: int, obj: Any, path: tuple[str, ...], pe: frozenset[str], pf: dict[str, frozenset[str]], multi: bool, ok: bool) -> None:
    if isinstance(obj, dict):
        sv = " ".join(v for v in obj.values() if isinstance(v, str) and parse_decimal_interval(v) is None)
        le, lf = extract_entities(sv)
        ce, cf, dm = pe | le, _merge_fams(pf, lf), multi or len({e for k, v in obj.items() if isinstance(v, dict) and (e := extract_entities(str(k))[0])}) >= 2
        for k, v in obj.items():
            if not isinstance(v, bool):
                ke, kf = extract_entities(str(k))
                e, f = ce | ke, _merge_fams(cf, kf)
                if isinstance(v, (int, float)) or (isinstance(v, str) and parse_decimal_interval(v) is not None):
                    _emit(out, bid, ln, str(v), None, _norm_key(str(k)), metric_family(str(k)) or metric_family(" ".join(path)), e, f, _ctx_tokens(f"{' '.join(path)} {k} {sv}"), "json", dm, ok)
                elif isinstance(v, (dict, list)):
                    _walk_json(out, bid, ln, v, (*path, str(k)), e, f, dm, ok)
    elif isinstance(obj, list):
        lm = multi or len({e for d in obj if isinstance(d, dict) and (e := extract_entities(" ".join(v for v in d.values() if isinstance(v, str)))[0])}) >= 2
        for item in obj:
            if isinstance(item, (dict, list)):
                _walk_json(out, bid, ln, item, path, pe, pf, lm, ok)
            elif not isinstance(item, bool) and isinstance(item, (int, float, str)):
                _emit(out, bid, ln, str(item), None, (key := _norm_key(path[-1]) if path else ""), metric_family(key), pe, pf, _ctx_tokens(" ".join(path)), "json", lm, ok)
def _try_json(out: list[SlotRecord], bid: str, ln: int, raw: str, ok: bool) -> bool:
    try:
        _walk_json(out, bid, ln, json.loads(raw), (), _EMPTY_FS, {}, False, ok)
        return True
    except ValueError:
        return False
def _scan_seg(out: list[SlotRecord], bid: str, ln: int, seg: str, pe: frozenset[str], pf: dict[str, frozenset[str]], ok: bool, is_paren: bool) -> tuple[frozenset[str], dict[str, frozenset[str]]]:
    if not _DIGIT_RE.search(seg):
        if is_paren:
            return pe, pf
        be, bf = _extract_entities_cached(seg)
        return pe | be, _merge_fams(pf, bf)
    kvs = list(_KV_RE.finditer(seg)) if (":" in seg or "=" in seg) else []
    base = _KV_RE.sub(" ", seg) if kvs else seg
    scrub = _SCRUB_RE.sub(" ", base) if ("-" in base or ":" in base or base.count(".") >= 2) else base
    nums = list(_NUM_RE.finditer(scrub))
    if not kvs and not nums:
        if is_paren:
            return pe, pf
        be, bf = _extract_entities_cached(base)
        return pe | be, _merge_fams(pf, bf)
    (be, bf), bctx, pctx = _extract_entities_cached(base), _ctx_tokens(base), _EMPTY_FS
    ents, fams = pe | be, _merge_fams(pf, bf)
    pkvs = [(m, (rk := (m.group(1) or m.group(2) or m.group(3) or "").strip()), metric_family(rk), _extract_entities_cached(rk)) for m in kvs]
    if pkvs:
        m0, rk0, met0, (ke0, kf0) = pkvs[0]
        if m0.group(3) is not None and not met0 and ke0 and not _ALNUM_RE.search(seg[: m0.start()]) and not entities_conflict(kf0, fams) and not any(ke and (not met or entities_conflict(kf0, kf)) for _, _, met, (ke, kf) in pkvs[1:]):
            ents, fams, pctx, bctx = ents | ke0, _merge_fams(fams, kf0), (pc := _ctx_tokens(rk0)), bctx | pc
    for m, rk, met, (ke, kf) in pkvs:
        _emit(out, bid, ln, m.group(4), m.group(5), _norm_key(rk), met, ents | ke, _merge_fams(fams, kf), bctx | _ctx_tokens(rk), "json" if m.group(1) is not None else "kv", False, ok)
    p_key = _norm_key(pw[0]) if (is_paren and nums and (pw := _ALPHA_WORD_RE.findall(scrub))) else ""
    for m in nums:
        win = scrub if is_paren else scrub[max(0, m.start() - 48) : min(len(scrub), m.end() + 24)]
        met = metric_family(scrub if is_paren else scrub[max(0, m.start() - 40) : m.start()]) or metric_family(win)
        _emit(out, bid, ln, m.group(1), m.group(2), met or p_key, met, ents, fams, _ctx_tokens(win) | pctx, "prose", False, ok)
    return ents, fams
def extract_evidence_slots(text: str, block_id: str = "ev0", *, trusted_producer: bool = True, command: str = "") -> list[SlotRecord]:
    """Extract locally scoped numeric SlotRecords from tables, JSON, KV pairs, and prose."""
    out: list[SlotRecord] = []
    ok, raw_lines = trusted_producer and not (bool(command) and is_untrusted_inline_command(command)), text.splitlines()
    ms = [_LINE_NUM_RE.match(ln) if ":" in ln else None for ln in raw_lines]
    seq = sum(m is not None for m in ms) >= 2
    lines = [m.group(1) if (m is not None and (seq or _cell_num(m.group(1)) is None)) else ln for ln, m in zip(raw_lines, ms)]
    if (joined := "\n".join(lines).strip()).startswith(("{", "[")) and _try_json(out, block_id, 1, joined, ok):
        return out
    i, n = 0, len(lines)
    while i < n:
        if not (ln := lines[i].strip()) or (ln.startswith("{") and ln.endswith("}") and _try_json(out, block_id, i + 1, ln, ok)):
            i += 1
            continue
        if i + 1 < n:
            trows: list[tuple[int, list[str]]] = []
            if "|" in ln and _PIPE_SEP_RE.match(lines[i + 1].strip()):
                hdrs, i = [c.strip() for c in ln.strip("|").split("|")], i + 2
                while i < n and "|" in lines[i]:
                    trows.append((i + 1, [c.strip() for c in lines[i].strip().strip("|").split("|")]))
                    i += 1
                _parse_table(out, block_id, hdrs, trows, ok)
                continue
            hc = ln.split() if (single := len(ws_hdr := _WS_COL_RE.split(ln)) < 2 and len(parts := ln.split()) >= 2 and all(_SINGLE_HDR_RE.fullmatch(t) for t in parts)) else ws_hdr
            if len(hc) >= 2 and all(_cell_num(c) is None and len(c) <= 40 for c in hc):
                j = i + 2 if _DASH_SEP_RE.match(lines[i + 1].strip()) else i + 1
                while j < n and lines[j].strip():
                    if len(rc := (lines[j].strip().split() if single else _WS_COL_RE.split(lines[j].strip()))) not in (len(hc), len(hc) + 1) or not any(_cell_num(c) is not None for c in rc):
                        break
                    trows.append((j + 1, rc))
                    j += 1
                if trows:
                    _parse_table(out, block_id, hc, trows, ok)
                    i = j
                    continue
        if _DIGIT_RE.search(lines[i]):
            if "(" in lines[i]:
                pe, pf = _scan_seg(out, block_id, i + 1, _PAREN_RE.sub(" ", lines[i]), _EMPTY_FS, {}, ok, False)
                for pm in _PAREN_RE.finditer(lines[i]):
                    _scan_seg(out, block_id, i + 1, pm.group(1), pe, pf, ok, True)
            else:
                _scan_seg(out, block_id, i + 1, lines[i], _EMPTY_FS, {}, ok, False)
        i += 1
    return out
