"""Category 4: clinical utility preservation (SCORING.md section 4). Proxy implementation.

parts: clinical_probes .35 | temporal .20 | generalization .10 | statistics .15
       token_retention .10 | record_retention .10
"""
import datetime as dt, itertools, json, re
from collections import Counter, defaultdict
from pathlib import Path
from .normalize import norm, prep
from .records import Doc
from .detection import load_report, load_records, resolve_output
from . import config as C

_ISO = re.compile(r"(?<!\d)(\d{4})-(\d{2})-(\d{2})(?!\d)")
_SL = re.compile(r"(?<!\d)(\d{1,2})[/\-.](\d{1,2})[/\-.](\d{4})(?!\d)")
_TXT = re.compile(r"(?<!\d)(\d{1,2})\s+([a-z]{3})[a-z]*\.?,?\s+(\d{4})")
_MON = {m: i + 1 for i, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split())}


def parse_dates(text, hint="dmy"):
    t, out = norm(text), []

    def add(y, m, d):
        try:
            out.append(dt.date(int(y), int(m), int(d)))
        except ValueError:
            pass
    for y, m, d in _ISO.findall(t):
        add(y, m, d)
    for a, b, y in _SL.findall(t):
        add(y, a, b) if hint == "mdy" else add(y, b, a)
    for d, mon, y in _TXT.findall(t):
        if mon in _MON:
            add(y, _MON[mon], d)
    return out


def _pointer(node, path):
    try:
        for p in path.split("/")[1:]:
            p = p.replace("~1", "/").replace("~0", "~")
            node = node[int(p)] if isinstance(node, list) else node[p]
        return node
    except (KeyError, IndexError, ValueError, TypeError):
        return None


def get_field(dout, loc, path):
    """-> (supported, value or None). Supports col:<name> and JSON pointers (absolute or unit-relative)."""
    if dout is None:
        return True, None
    if not path:
        return False, None
    if path.startswith("col:") and dout._rows is not None:
        rows, col = dout._rows, path[4:]
        if not rows:
            return True, None
        hdr = rows[0]
        idx = hdr.index(col) if col in hdr else next((i for i, h in enumerate(hdr) if norm(h) == norm(col)), None)
        try:
            i = int(loc[4:]) + 1
        except ValueError:
            return True, None
        if idx is None or not (0 < i < len(rows)) or idx >= len(rows[i]):
            return True, None
        return True, rows[i][idx]
    if path.startswith("/") or loc.startswith("/"):
        root = dout._get_json()
        if root is None:
            return True, None
        for cand in ([path] if path.startswith("/") else []) + ([loc.rstrip("/") + path] if path.startswith("/") else []) + \
                    ([loc.rstrip("/") + "/" + path] if not path.startswith(("/", "col:")) else []):
            v = _pointer(root, cand)
            if v is not None and not isinstance(v, (dict, list)):
                return True, str(v)
        return True, None
    return False, None


def parse_age(s):
    s = norm(s or "")
    m = re.search(r"[\[(]?\s*(\d{1,3})\s*(?:-|–|to|,)\s*(\d{1,3})\s*([)\]]?)", s)
    if m:
        lo, hi = int(m.group(1)), int(m.group(2)) - (1 if m.group(3) == ")" else 0)
        return lo, hi
    m = re.search(r"(\d{1,3})\s*\+", s)
    if m:
        return int(m.group(1)), 120
    m = re.search(r"(\d{1,3})", s)
    return (int(m.group(1)),) * 2 if m else None


def age_score(cell, true):
    r = parse_age(cell)
    if not r:
        return 0.0
    lo, hi = r
    if not (lo <= true <= hi):
        return 0.0
    w = hi - lo + 1
    return 1.0 if w == 1 else 0.9 if w <= 5 else 0.8 if w <= 10 else 0.6 if w <= 20 else 0.3


def field_score(kind, true, cell):
    c = norm(cell or "")
    if not c:
        return 0.0
    if kind == "age":
        return age_score(cell, int(true))
    if kind == "gender":
        return 1.0 if c[:1] == norm(str(true))[:1] else 0.0
    if kind == "district":
        a, b = re.sub(r"\W", "", c), re.sub(r"\W", "", norm(true))
        return 1.0 if b in a else 0.0
    if kind == "pin":
        return 1.0 if str(true) in c else 0.7 if re.search(r"\b" + str(true)[:3], c) else 0.0
    if kind == "dob":
        if any(str(d) == true for d in parse_dates(c)):
            return 1.0
        return 0.7 if str(true)[:4] in c else 0.0
    return None   # village etc.: not scored in this proxy


def resolve_unit(evs, dout, loc, hint):
    """Output date for each true event of one unit (None = lost / unresolved)."""
    res, pending = [None] * len(evs), []
    for k, ev in enumerate(evs):
        ok, val = get_field(dout, loc, ev.get("path", ""))
        if ok:
            ds = parse_dates(val, hint) if val else []
            res[k] = ds[0] if ds else None
        else:
            pending.append(k)
    if pending and dout is not None:
        raw = dout.unit(loc)
        text = raw if raw is not None else dout.text
        trues = {k: dt.date.fromisoformat(evs[k]["true"]) for k in pending}
        lo, hi = min(trues.values()) - dt.timedelta(days=1800), max(trues.values()) + dt.timedelta(days=1800)
        cands = sorted({d for d in parse_dates(text, hint) if lo <= d <= hi})
        for k, t in trues.items():
            if t in cands:
                res[k] = t
        left = sorted([k for k in pending if res[k] is None], key=lambda k: trues[k])
        used = {res[k] for k in pending if res[k]}
        rest = [c for c in cands if c not in used]
        if left and len(left) == len(rest):
            for k, c in zip(left, rest):
                res[k] = c
    return res


def tvd_score(a, b):
    na, nb = sum(a.values()), sum(b.values())
    if not na:
        return 1.0
    if not nb:
        return 0.0
    keys = set(a) | set(b)
    return (1 - 0.5 * sum(abs(a[k] / na - b[k] / nb) for k in keys)) * min(1.0, nb / na)


def score(dataset_dir, output_dir):
    cfg = C.load()
    ds, out = Path(dataset_dir), Path(output_dir)
    truth = json.loads((ds / "truth" / "truth.json").read_text(encoding="utf-8"))
    san, rep, recs = out / "sanitized", load_report(out), load_records(out)

    probes = []                         # (kind, weight, score)
    pat_events = defaultdict(list)      # patient -> [(unit_key, true_date, shift|None)]
    unit_events = defaultdict(list)     # unit_key -> [(true, out)]
    gen = []                            # (kind, score)
    unit_total = unit_found = 0
    icd_in, icd_out = Counter(), Counter()
    gen_skipped = 0
    pii_tokens = set()
    for f in truth["files"].values():
        for u in f["units"].values():
            for e in u["entities"]:
                pii_tokens.update(norm(e["surface"]).split())
                pii_tokens.update(norm(t) for t in e.get("tokens", []))
    tok_in = tok_kept = 0

    for rel, f in truth["files"].items():
        out_rel, p = resolve_output(f, rel, rep, san)
        try:
            raw = (ds / "input" / rel).read_bytes()
        except OSError:
            continue
        din = Doc(raw, f.get("encoding") or "utf-8", f["format"], f.get("delimiter"))
        dout = Doc(p.read_bytes(), "utf-8-sig", f["format"], f.get("delimiter")) if p else None
        whole = prep(dout.text) if dout else ""
        hint = f.get("date_hint", "dmy")

        # token retention (non-PII, non-numeric tokens)
        def toks(t):
            return [x for x in (w.strip(".,;:()[]{}\"'!?") for w in norm(t).split())
                    if len(x) >= 2 and not any(c.isdigit() for c in x) and x not in pii_tokens]
        ti = Counter(toks(din.text))
        to = Counter(toks(dout.text)) if dout else Counter()
        tok_in += sum(ti.values())
        tok_kept += sum(min(c, to[t]) for t, c in ti.items())

        for loc, u in f["units"].items():
            outloc = recs.get(out_rel, {}).get(loc, {}).get("out", loc)
            if not loc.startswith("@"):
                unit_total += 1
                if dout is not None and dout.unit(outloc) is not None:
                    unit_found += 1
            ou = dout.unit(outloc) if dout else None
            out_t = prep(ou) if ou is not None else whole
            for pv in u.get("preserve", []):
                t = norm(pv["text"])
                s = 0.0 if dout is None else 1.0 if t in out_t else 0.8 if t in whole else 0.0
                probes.append((pv.get("kind", "other"), pv.get("weight", 1.0), s))
                if pv.get("kind") == "diagnosis_code":
                    icd_in[t] += 1
                    icd_out[t] += s > 0
            evs = u.get("dates", [])
            if evs:
                res = resolve_unit(evs, dout, outloc, hint)
                key = (rel, loc)
                for ev, r in zip(evs, res):
                    true = dt.date.fromisoformat(ev["true"])
                    shift = (r - true).days if r else None
                    pat_events[ev["patient"]].append((key, true, shift))
                    unit_events[key].append((true, r))
            for fl in u.get("fields", []):
                if dout is None:
                    sc = field_score(fl["kind"], fl["true"], "")
                else:
                    ok, cell = get_field(dout, outloc, fl.get("path", ""))
                    if not ok:
                        gen_skipped += 1
                        continue
                    sc = field_score(fl["kind"], fl["true"], cell)
                if sc is not None:
                    gen.append((fl["kind"], sc))

    # clinical probes
    cp_w = sum(w for _, w, _ in probes)
    clinical = sum(w * s for _, w, s in probes) / cp_w if cp_w else 0.0
    by_kind = defaultdict(list)
    for k, w, s in probes:
        by_kind[k].append(s)

    # temporal
    iv_sc = iv_n = 0
    for pat, evs in pat_events.items():
        evs = sorted(evs, key=lambda x: (x[0], x[1].toordinal()))[:40]
        for a, b in itertools.combinations(evs, 2):
            iv_n += 1
            if a[2] is None or b[2] is None:
                continue
            d = abs(a[2] - b[2])
            iv_sc += 1.0 if d == 0 else 0.5 if d <= 1 else 0.0
    interval = iv_sc / iv_n if iv_n else 1.0
    los_true, los_out, los_ok, los_n = Counter(), Counter(), 0, 0
    for key, evs in unit_events.items():
        if len(evs) < 2:
            continue
        ts = [t for t, _ in evs]
        true_los = (max(ts) - min(ts)).days
        if true_los == 0:
            continue
        los_n += 1
        los_true[true_los] += 1
        outs = [o for _, o in evs]
        if all(outs):
            ol = (max(outs) - min(outs)).days
            los_out[ol] += 1
            los_ok += ol == true_los
    los = los_ok / los_n if los_n else 1.0
    temporal = 0.6 * interval + 0.4 * los

    generalization = sum(s for _, s in gen) / len(gen) if gen else 0.0
    gen_by_kind = {k: sum(s for kk, s in gen if kk == k) / max(1, sum(1 for kk, _ in gen if kk == k))
                   for k in {k for k, _ in gen}}

    lab = by_kind.get("lab", [])
    stats_parts = {"icd_tvd": tvd_score(icd_in, icd_out), "los_tvd": tvd_score(los_true, los_out),
                   "lab_retention": sum(lab) / len(lab) if lab else 1.0}
    statistics = sum(stats_parts.values()) / 3
    token_ret = tok_kept / tok_in if tok_in else 0.0
    record_ret = unit_found / unit_total if unit_total else 0.0

    parts = {"clinical_probes": clinical, "temporal": temporal, "generalization": generalization,
             "statistics": statistics, "token_retention": token_ret, "record_retention": record_ret}
    w = cfg["utility"]["weights"]
    total = sum(w[k] * v for k, v in parts.items())
    return {"score": total, "parts": parts,
            "detail": {"interval": interval, "los_exact": los, "generalization_by_kind": gen_by_kind,
                       "generalization_fields_skipped_unsupported_path": gen_skipped,
                       "statistics": stats_parts,
                       "probe_score_by_kind": {k: sum(v) / len(v) for k, v in by_kind.items()}}}
