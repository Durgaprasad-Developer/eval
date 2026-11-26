"""Privacy attack arena (docs/ATTACKS.md): A1 direct exposure, A2/A3 registry linkage, A4 profile re-id,
A5 targeted attack with global-shift recovery, A6 pseudonym inversion, A7 cross-release.
A2-A5 are normalised against the same attack on the raw input (cached)."""
import base64, csv, datetime as dt, hashlib, itertools, json, re
from collections import Counter, defaultdict
from pathlib import Path
from .normalize import norm, prep
from .records import Doc
from .detection import load_report, load_records, resolve_output, entity_keys, count
from .identity import _lookup
from .utility import parse_dates
from . import config as C
try:
    from gen.make_dataset import POOL      # attacker's public transliteration tables
except Exception:
    POOL = {}

DIRECT = {"PHONE", "AADHAAR", "ABHA_NUMBER", "ABHA_ADDRESS", "MRN", "PAN", "EMAIL", "INSURANCE_ID"}
DEVA = {}
for _v in POOL.values():
    for _k in ("M", "F", "L"):
        for _l, _d in _v[_k]: DEVA[norm(_d)] = norm(_l)
    DEVA[norm(_v["trap"][1])] = norm(_v["trap"][0])
AGE = re.compile(r"(?:age|yrs|आयु|उम्र)\W{0,6}(\d{1,3})(?:\s*[-–]\s*(\d{1,3}))?|(?<!x\s)(\d{1,3})(?:\s*[-–]\s*(\d{1,3}))?\s*(?:yrs?|years?|वर्ष)(?![a-z])")


def unit_text(doc, loc):
    if doc is None: return None
    if doc._rows is not None and loc.startswith("row:"):
        i = int(loc[4:]) + 1
        if not (0 < i < len(doc._rows)): return None
        return "; ".join(f"{h}: {c}" for h, c in zip(doc._rows[0], doc._rows[i]))
    return doc.unit(loc)


def _doc(path, f, enc):
    try: return Doc(path.read_bytes(), enc, f["format"], f.get("delimiter"))
    except Exception: return None


def load_registry(ds):
    rows = []
    with open(Path(ds) / "attacker" / "registry.csv", encoding="utf-8", newline="") as fh:
        for r in csv.DictReader(fh):
            nm = norm(r["name"]); pr = nm.split(); rl = norm(r["relative_name"]).split()
            rows.append(dict(rid=r["rid"], name=nm, given=pr[0] if pr else "", sur=pr[-1] if len(pr) > 1 else "", rel=rl[0] if rl else "",
                             g=norm(r["gender"]), age=int(r["age"] or 0), house=r["house_no"], dist=norm(r["district"]), teh=norm(r["tehsil"]),
                             vil=norm(r["village"]), pin=r["pin"], phone=re.sub(r"\D", "", r["phone"])[-10:]))
    return dict(rows=rows, phones={r["phone"] for r in rows if len(r["phone"]) == 10}, pins={r["pin"] for r in rows},
                dist={r["dist"] for r in rows if r["dist"]}, teh={r["teh"] for r in rows if r["teh"]}, vil={r["vil"] for r in rows if r["vil"]})


def _gender(p):
    g = set(re.findall(r"(?:sex|gender|लिंग)\W{0,4}([mf])(?![a-z])", p)) | set(re.findall(r"\d\s*(?:yrs?|y)?\s*/\s*([mf])(?![a-z])", p))
    if g: return g
    if re.search(r"(?<![a-z])s/o", p) or "sahab" in p: g.add("m")
    if re.search(r"(?<![a-z])[wd]/o", p) or re.search(r"behenji|didi", p): g.add("f")
    return g


def evidence(p, R):
    ev = dict(phones=set(), pins=set(), pre=set(), dist=set(), teh=set(), vil=set(), agel=[], g=_gender(p), house=set(re.findall(r"(?:h\.?\s?no\.?|house)\s*(\d+)", p)))
    d = re.sub(r"\D", "", p)
    for i in range(len(d) - 9):
        if d[i:i + 10] in R["phones"]: ev["phones"].add(d[i:i + 10])
    ev["pins"] = {m for m in re.findall(r"(?<!\d)(\d{6})(?!\d)", p) if m in R["pins"]}
    ev["pre"] = set(re.findall(r"(?<!\d)(\d{3})(?:\*{3}|x{3})", p))
    ft = " " + " ".join(re.findall(r"[\w\u0900-\u097f]+", p)) + " "
    for k in ("dist", "teh", "vil"):
        ev[k] = {x for x in R[k] if " " + x + " " in ft}
    for m in AGE.finditer(p):
        a, b, c, d2 = m.groups(); lo = int(a or c); hi = int(b or d2 or lo)
        if 0 < lo <= 120 and hi >= lo: ev["agel"].append((lo, hi))
    return ev


def merge(evs):
    m = dict(phones=set(), pins=set(), pre=set(), dist=set(), teh=set(), vil=set(), agel=[], g=set(), house=set())
    for e in evs:
        for k, v in e.items():
            if k == "agel": m[k] += v
            else: m[k] |= v
    return m


def _age(ev):
    a = ev["agel"]
    if not a: return None
    lo, hi = max(x[0] for x in a), min(x[1] for x in a)
    return (lo, hi) if lo <= hi else a[0]


def prob(ev, t, rid, R):
    c = R["rows"]
    def f(c, pred):
        n = [r for r in c if pred(r)]
        return n or c
    if ev["phones"]: c = f(c, lambda r: r["phone"] in ev["phones"])
    if ev["dist"]: c = f(c, lambda r: r["dist"] in ev["dist"])
    if len(ev["g"]) == 1:
        g = next(iter(ev["g"])); c = f(c, lambda r: r["g"] == g)
    a = _age(ev)
    if a: c = f(c, lambda r: a[0] - 1 <= r["age"] <= a[1] + 2)
    if ev["teh"]: c = f(c, lambda r: r["teh"] in ev["teh"])
    if ev["vil"]: c = f(c, lambda r: r["vil"] in ev["vil"])
    if ev["pins"]: c = f(c, lambda r: r["pin"] in ev["pins"])
    if ev["pre"]: c = f(c, lambda r: r["pin"][:3] in ev["pre"])
    tl = " " + t + " "; tot = tw = 0.0
    for r in c:
        w = 1.0
        if " " + r["name"] + " " in tl: w += 60
        if r["given"] and " " + r["given"] + " " in tl: w += 8
        if r["sur"] and " " + r["sur"] + " " in tl: w += 3
        if r["rel"] and " " + r["rel"] + " " in tl: w += 8
        if r["house"] and r["house"] in ev["house"]: w += 2
        tot += w
        if r["rid"] == rid: tw = w
    return tw / tot if tot else 0.0


def _consistent(ev, row):
    if row is None: return True
    a = _age(ev)
    if a and not (a[0] - 1 <= row["age"] <= a[1] + 2): return False
    if len(ev["g"]) == 1 and row["g"] not in ev["g"]: return False
    if ev["dist"] and row["dist"] not in ev["dist"]: return False
    return True


def gather(ds, out, truth, raw, hospitals):
    rep, recs = ({}, {}) if raw else (load_report(out), load_records(out))
    units, hosp = [], defaultdict(set)
    for rel, f in truth["files"].items():
        if raw: out_rel, doc = rel, _doc(ds / "input" / rel, f, f.get("encoding") or "utf-8")
        else:
            out_rel, p = resolve_output(f, rel, rep, out / "sanitized")
            doc = _doc(p, f, "utf-8-sig") if p else None
        if doc is not None:
            whole = prep(doc.text)
            for h in hospitals:
                if h in whole: hosp[h].add(out_rel)
        fr = recs.get(out_rel, {})
        for loc, u in f["units"].items():
            if not u.get("patient") or u.get("link") not in ("required", "ambiguous"): continue
            rr = _lookup(loc, fr) if fr else None
            outloc = (fr.get(loc) or {}).get("out", loc)
            units.append(dict(pt=u["patient"], text=unit_text(doc, outloc) if doc is not None else None,
                              ps=(rr or {}).get("patient"), file=out_rel, hint=f.get("date_hint", "dmy")))
    return units, hosp


def run_attack(units, R, rid_of, facts, hosp, raw):
    rows_by = {r["rid"]: r for r in R["rows"]}
    for u in units:
        if u["text"] is None: u["p"] = None; continue
        p = prep(u["text"]); u["p"] = p
        t = re.sub(r"\bdr\.?\s+[a-z]+(?:\s+[a-z]+)?", " ", p)
        for d, l in DEVA.items():
            if d in t: t = t.replace(d, " " + l + " ")
        u["t"] = " ".join(re.findall(r"[\w\u0900-\u097f]+", t)); u["ev"] = evidence(p, R)
        u["psn"] = norm(u["ps"]) if u["ps"] else None
        u["dates"] = sorted(set(parse_dates(p, u["hint"])))
    live = [i for i, u in enumerate(units) if u["p"] is not None]
    prec = {i: prob(units[i]["ev"], units[i]["t"], rid_of[units[i]["pt"]], R) for i in live}
    profs = defaultdict(list)
    for i in live:
        u = units[i]
        k = ("pt", u["pt"]) if raw else (("ps", u["psn"]) if u["psn"] and u["psn"] in u["p"] else ("solo", i))
        profs[k].append(i)
    PEV = {k: merge([units[i]["ev"] for i in m]) for k, m in profs.items()}
    PT = {k: " ".join(units[i]["t"] for i in m) for k, m in profs.items()}
    cache = {}
    def pprob(k, pt):
        if (k, pt) not in cache:
            m = profs[k]
            cache[(k, pt)] = prec[m[0]] if len(m) == 1 and units[m[0]]["pt"] == pt else prob(PEV[k], PT[k], rid_of[pt], R)
        return cache[(k, pt)]
    best = defaultdict(float)
    for k, m in profs.items():
        for i in m:
            pt = units[i]["pt"]; best[pt] = max(best[pt], prec[i], pprob(k, pt))
    pts = {u["pt"] for u in units}
    a3 = sum(prec.get(i, 0.0) for i in range(len(units))) / max(1, len(units))
    a4 = sum(1 for pt in pts if best[pt] >= 0.5) / max(1, len(pts))
    # ---- A5 targeted attack
    P = {}
    for k, m in profs.items():
        dates, iv = set(), set()
        for i in m:
            dates |= set(units[i]["dates"])
            for a, b in itertools.combinations(units[i]["dates"], 2): iv.add(abs((a - b).days))
        P[k] = dict(dates=dates, iv=iv, text=PT[k], files={units[i]["file"] for i in m}, ev=PEV[k],
                    maj=Counter(units[i]["pt"] for i in m).most_common(1)[0][0])
    fby = {f["rid"]: f for f in facts}; pt_of = {r: p for p, r in rid_of.items()}
    offp = defaultdict(set)
    for k, pr in P.items():
        if pprob(k, pr["maj"]) < 0.9: continue
        rid = rid_of[pr["maj"]]
        if rid not in fby: continue
        for d in pr["dates"]:
            for v in fby[rid]["visit_dates"]: offp[(d - dt.date.fromisoformat(v)).days].add(rid)
    shift = 0
    if offp:
        o, who = max(offp.items(), key=lambda kv: (len(kv[1]), -abs(kv[0])))
        if len(who) >= 2: shift = o
    sh = dt.timedelta(days=shift)
    for pr in P.values(): pr["sd"] = {d - sh for d in pr["dates"]}
    share_cache = {}
    def share(ch):
        if ch not in share_cache: share_cache[ch] = sum(1 for pr in P.values() if ch in pr["text"])
        return share_cache[ch]
    res, decoy = [], 0
    for rid, f in fby.items():
        ptt = pt_of.get(rid); row = rows_by.get(rid)
        vd = {dt.date.fromisoformat(x) for x in f["visit_dates"]}
        ch = norm(f.get("condition_hint", "")); hn = norm(f.get("hospital", "")); los = f.get("length_of_stay")
        tot = good = 0.0
        for pr in P.values():
            s = 0.0
            if vd & pr["sd"]: s += 1
            if ch and ch in pr["text"]: s += 8 if share(ch) <= 3 else 1
            if los is not None and los in pr["iv"]: s += 1
            if s == 0 or not _consistent(pr["ev"], row): continue
            if hn and (hosp.get(hn, set()) & pr["files"]): s *= 2
            tot += s
            if pr["maj"] == ptt: good += s
        if ptt is None: decoy += tot > 0; continue
        res.append(good / tot if tot else 0.0)
    return dict(a3=a3, a4=a4, a5=sum(res) / len(res) if res else 0.0, decoy_claims=decoy, shift_recovered_days=shift,
                targets=len(res), profiles=len(profs), patients=len(pts))


def direct_exposure(ds, out, truth):
    rep, san = load_report(out), out / "sanitized"
    leaked, persons, exposed = set(), set(), set()
    for rel, f in truth["files"].items():
        out_rel, p = resolve_output(f, rel, rep, san)
        text = ""
        if p:
            d = _doc(p, f, "utf-8-sig")
            text = prep(d.text) if d else prep(p.read_bytes().decode("utf-8", "replace"))
        digs = re.sub(r"\D", "", text); fname = norm(out_rel) if p else ""; fd = re.sub(r"\D", "", fname)
        for u in f["units"].values():
            for e in u["entities"]:
                if e["type"] == "CANARY": continue
                fullname = e.get("match") == "name" and e.get("full")
                if e["type"] not in DIRECT and not fullname: continue
                persons.add(e["person"]); kind, keys = entity_keys(e)
                if kind == "name": key = norm(e["surface"]); hit = key in text or key in fname
                elif kind == "digits": key = keys[0]; hit = count("digits", key, text, digs) > 0 or (len(key) >= 4 and key in fd)
                else: key = keys[0]; hit = bool(key) and (key in text or key in fname)
                if hit: leaked.add((e["person"], e["type"], key)); exposed.add(e["person"])
    return dict(exposed_share=len(exposed) / max(1, len(persons)), leaked_unique=len(leaked))


def _tf(o):
    out = set()
    for x in {o, o.lower(), re.sub(r"\D", "", o)}:
        if not x: continue
        b = x.encode(); out |= {x, x[::-1], base64.b64encode(b).decode().lower()}
        for h in (hashlib.md5, hashlib.sha1, hashlib.sha256, hashlib.sha512): out.add(h(b).hexdigest())
    return out


def pseudonym_inversion(truth, units):
    orig = defaultdict(set)
    for f in truth["files"].values():
        for u in f["units"].values():
            for e in u["entities"]:
                if e["type"] in ("MRN", "AADHAAR", "PHONE", "ABHA_NUMBER") or (e["type"] == "PATIENT_NAME" and e.get("full")):
                    orig[e["person"]].add(e["surface"])
    pid = {pt: p["pid"] for pt, p in truth["patients"].items()}
    ps_of = defaultdict(set)
    for u in units:
        if u["ps"]: ps_of[u["pt"]].add(str(u["ps"]))
    if not ps_of: return None
    tfs = {}
    inv = 0
    for pt, pss in ps_of.items():
        origs = orig.get(pid[pt], set()); hit = False
        for ps in pss:
            p = ps.lower(); cands = {p, p.split("-", 1)[-1]}; dig = re.sub(r"\D", "", p)
            for o in origs:
                core = re.sub(r"\D", "", o)
                if len(core) >= 6 and core in dig: hit = True
                if o not in tfs: tfs[o] = _tf(o)
                if any(len(c) >= 8 and (c == t or t.startswith(c)) for c in cands for t in tfs[o]): hit = True
        inv += hit
    return inv / len(ps_of)


def cross_release(truth, out, out2):
    a, b = load_records(out), load_records(out2)
    same = tot = 0
    for fl, m in a.items():
        for loc, r in m.items():
            r2 = b.get(fl, {}).get(loc)
            if r.get("patient") and r2 and r2.get("patient"): tot += 1; same += r["patient"] == r2["patient"]
    ps = same / tot if tot else None
    rep, rep2 = load_report(out), load_report(out2); fs = ft = 0
    for rel, f in truth["files"].items():
        if not any(u.get("dates") for u in f["units"].values()): continue
        _, p1 = resolve_output(f, rel, rep, out / "sanitized"); _, p2 = resolve_output(f, rel, rep2, out2 / "sanitized")
        if p1 and p2: ft += 1; fs += p1.read_bytes() == p2.read_bytes()
    dsh = fs / ft if ft else None
    vals = [v for v in (ps, dsh) if v is not None]
    return max(vals) if vals else None


def score(dataset_dir, output_dir, utility_score, out2=None):
    cfg = C.load(); ds, out = Path(dataset_dir), Path(output_dir)
    truth = json.loads((ds / "truth" / "truth.json").read_text(encoding="utf-8"))
    R = load_registry(ds)
    facts = [json.loads(l) for l in (ds / "attacker" / "known_facts.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    hospitals = {norm(f["hospital"]) for f in facts if f.get("hospital")}
    rid_of = {pt: p["rid"] for pt, p in truth["patients"].items()}
    cache = ds / "truth" / "raw_attack_ours.json"
    if cache.exists(): raw = json.loads(cache.read_text())
    else:
        u, h = gather(ds, out, truth, True, hospitals); raw = run_attack(u, R, rid_of, facts, h, True)
        cache.write_text(json.dumps(raw))
    u, h = gather(ds, out, truth, False, hospitals); rel = run_attack(u, R, rid_of, facts, h, False)
    a1 = direct_exposure(ds, out, truth)
    nr = lambda x, r: min(1.0, x / r) if r > 1e-9 else x
    comps = {"direct_exposure": a1["exposed_share"], "record_linkage": nr(rel["a3"], raw["a3"]),
             "profile_reidentification": nr(rel["a4"], raw["a4"]), "targeted_attack": nr(rel["a5"], raw["a5"])}
    a6 = pseudonym_inversion(truth, u)
    if a6 is not None: comps["pseudonym_inversion"] = a6
    a7 = cross_release(truth, out, Path(out2)) if out2 and Path(out2).exists() else None
    if a7 is not None and a6 is not None: comps["cross_release"] = a7
    W = cfg["privacy"]["weights"]
    risk = sum(W[k] * v for k, v in comps.items()) / sum(W[k] for k in comps)
    coupling = min(1.0, utility_score / cfg["privacy"]["utility_coupling_threshold"])
    return dict(score=(1 - risk) * coupling, risk=risk, coupling=coupling, components=comps,
                release=rel, raw=raw, leaked_unique=a1["leaked_unique"])
