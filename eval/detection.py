"""Category 1: multilingual PII detection & contextual intelligence (SCORING.md section 1).

recall    = 0.5 * weighted macro(type recall) + 0.5 * macro(script recall)
precision = mean over preserve-probe groups of the share of non-PII that survives
            (+ token retention on clean documents as one more group)
score     = F2
"""
import json, re, hashlib
from collections import Counter, defaultdict
from pathlib import Path
from .normalize import norm, prep
from .records import Doc
from . import config as C

_DATE = re.compile(r"(?<!\d)(\d{1,4})[/\-.](\d{1,2})[/\-.](\d{4}|\d{1,2})(?!\d)")
_MON = {m: i + 1 for i, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split())}
_DATE2 = re.compile(r"(?<!\d)(\d{1,2})\s+([a-z]{3})[a-z]*\.?,?\s+(\d{4})")
_B = r"(?<![^\W_])(?<![\u0900-\u097f])"
_E = r"(?![^\W_])(?![\u0900-\u097f])"


def count(kind, key, text, digs):
    if not key:
        return 0
    if kind == "name":
        return len(re.findall(_B + re.escape(key) + _E, text))
    if kind == "digits":
        return digs.count(key) if len(key) >= 4 else len(re.findall(_B + re.escape(key) + _E, text))
    if kind == "dob":
        y, m, d = map(int, key.split("-"))
        n = 0
        for a, b, c in _DATE.findall(text):
            a, b, c = int(a), int(b), int(c)
            if (y, m, d) in ((a, b, c), (c, b, a), (c, a, b)):
                n += 1
        for dd, mon, yy in _DATE2.findall(text):
            if _MON.get(mon) == m and int(dd) == d and int(yy) == y:
                n += 1
        return n
    return text.count(key)


def entity_keys(e):
    m = e.get("match")
    if m == "name":
        return "name", [norm(t) for t in e.get("tokens", []) if t]
    if m == "digits":
        return "digits", [e["key"]]
    if m == "dob":
        return "dob", [e["key"]]
    return "text", [norm(e.get("key") or e["surface"])]


def load_report(out):
    try:
        rep = json.loads((out / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        rep = {}
    return {f.get("input_sha256"): f for f in rep.get("files", [])}


def load_records(out):
    recs = defaultdict(dict)
    try:
        for line in (out / "records.jsonl").read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                recs[str(r["file"]).replace("sanitized/", "", 1)][r["loc"]] = r
    except (OSError, ValueError, KeyError):
        pass
    return recs


def resolve_output(f, rel, rep, san):
    ent = rep.get(f["sha256"])
    out_rel = rel
    if ent and ent.get("output"):
        out_rel = str(ent["output"]).replace("sanitized/", "", 1)
    p = san / out_rel
    return out_rel, (p if p.is_file() else None)


def score(dataset_dir, output_dir, show=0):
    cfg = C.load()
    ds, out = Path(dataset_dir), Path(output_dir)
    truth = json.loads((ds / "truth" / "truth.json").read_text(encoding="utf-8"))
    san = out / "sanitized"
    rep, recs = load_report(out), load_records(out)
    tw = cfg["detection"]["type_weights"]

    ent_by_type, ent_by_script, ent_by_channel = defaultdict(list), defaultdict(list), defaultdict(list)
    groups = defaultdict(list)           # preserve kind -> [score]
    clean_in, clean_kept = 0, 0
    examples = []

    for rel, f in truth["files"].items():
        out_rel, p = resolve_output(f, rel, rep, san)
        src = ds / "input" / rel
        try:
            raw_in = src.read_bytes()
        except OSError:
            continue
        din = Doc(raw_in, f.get("encoding") or "utf-8", f["format"], f.get("delimiter"))
        dout = Doc(p.read_bytes(), "utf-8-sig", f["format"], f.get("delimiter")) if p else None
        out_whole = prep(dout.text) if dout else ""
        out_cache = {}

        for loc, u in f["units"].items():
            outloc = recs.get(out_rel, {}).get(loc, {}).get("out", loc)
            if loc == "@filename":
                in_t, out_t = norm(rel), (norm(out_rel) if p else "")
            else:
                raw_unit = din.unit(loc)
                in_t = prep(raw_unit if raw_unit is not None else din.text)
                if dout is None:
                    out_t = ""
                else:
                    if outloc not in out_cache:
                        ou = dout.unit(outloc)
                        out_cache[outloc] = prep(ou) if ou is not None else out_whole
                    out_t = out_cache[outloc]
                    # non-content channels: hidden anywhere in the file counts
                    if loc in ("@file", "@header"):
                        out_t = out_whole
            in_d, out_d = re.sub(r"\D", "", in_t), re.sub(r"\D", "", out_t)
            probes = [norm(x["text"]) for x in u.get("preserve", []) if norm(x["text"]) in in_t]

            for e in u["entities"]:
                kind, keys = entity_keys(e)
                leaks = []
                for k in keys:
                    allowed = sum(count(kind, k, pr, re.sub(r"\D", "", pr)) for pr in probes)
                    pii = count(kind, k, in_t, in_d) - allowed
                    if pii <= 0:
                        continue
                    lk = min(max(count(kind, k, out_t, out_d) - allowed, 0), pii) / pii
                    leaks.append(lk)
                if not leaks:
                    continue
                det = 1.0 - sum(leaks) / len(leaks)
                ent_by_type[e["type"]].append(det)
                ent_by_script[e["script"]].append(det)
                ent_by_channel[e["channel"]].append(det)
                if det < 0.5 and len(examples) < show:
                    examples.append((e["type"], e["script"], e["channel"], rel, e["surface"]))

            if not f.get("clean") and f.get("expect") == "sanitize" or f.get("clean"):
                for pv in u.get("preserve", []):
                    t = norm(pv["text"])
                    if dout is None:
                        s = 0.0
                    elif t in out_t:
                        s = 1.0
                    elif t in out_whole:
                        s = 0.8
                    else:
                        s = 0.0
                    groups[pv.get("kind", "other")].append((pv.get("weight", 1.0), s))

        if f.get("clean") and dout is not None:
            ti, to = Counter(norm(din.text).split()), Counter(norm(dout.text).split())
            clean_in += sum(ti.values())
            clean_kept += sum(min(c, to[t]) for t, c in ti.items())
        elif f.get("clean"):
            clean_in += len(norm(din.text).split())

    def wmean(pairs):
        w = sum(a for a, _ in pairs)
        return sum(a * b for a, b in pairs) / w if w else 0.0

    rec_type = {t: sum(v) / len(v) for t, v in ent_by_type.items()}
    rec_script = {s: sum(v) / len(v) for s, v in ent_by_script.items()}
    rec_channel = {c: sum(v) / len(v) for c, v in ent_by_channel.items()}
    wsum = sum(tw.get(t, 1.0) for t in rec_type)
    macro_type = sum(tw.get(t, 1.0) * r for t, r in rec_type.items()) / wsum if wsum else 0.0
    macro_script = sum(rec_script.values()) / len(rec_script) if rec_script else 0.0
    mix = cfg["detection"]["type_mix"]
    recall = mix * macro_type + (1 - mix) * macro_script

    grp = {k: wmean(v) for k, v in groups.items()}
    if clean_in:
        grp["clean_token_retention"] = clean_kept / clean_in
    precision = sum(grp.values()) / len(grp) if grp else 0.0
    b2 = cfg["detection"]["beta"] ** 2
    f2 = (1 + b2) * precision * recall / (b2 * precision + recall) if precision + recall else 0.0
    return {"score": f2, "recall": recall, "precision": precision,
            "recall_by_type": rec_type, "recall_by_script": rec_script,
            "recall_by_channel": rec_channel, "precision_groups": grp,
            "examples_missed": examples, "scoring_sha256": cfg["_sha256"]}
