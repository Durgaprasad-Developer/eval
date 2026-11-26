"""Category 5: data integrity & secure export (SCORING.md section 5)."""
import csv, io, json, os, re
from pathlib import Path
from .normalize import norm, prep
from .records import Doc, decode
from .detection import load_report, load_records, resolve_output, entity_keys
from .attacker import unit_text, DIRECT
from . import config as C

_SHA = re.compile(r"[0-9a-f]{64}")
_FD = re.compile(r"^\d{4}(-\d\d(-\d\d(T\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:\d\d)?)?)?)?$")
COUNT_KEYS = ["files_total", "files_sanitized", "files_quarantined", "records_processed", "identifiers_detected",
              "records_linked", "records_generalized", "records_suppressed", "records_quarantined"]


def parse_ok(f, raw):
    try: t = raw.decode("utf-8-sig")
    except UnicodeDecodeError: return False
    try:
        if f["format"] == "json": json.loads(t)
        elif f["format"] in ("csv", "tsv"): list(csv.reader(io.StringIO(t, newline=""), delimiter=f.get("delimiter") or ","))
    except (ValueError, RecursionError, csv.Error): return False
    return True


def keypaths(node):
    out, st = set(), [("", node)]
    while st:
        p, n = st.pop()
        if isinstance(n, dict):
            for k, v in n.items(): out.add(p + "/" + str(k)); st.append((p + "/" + str(k), v))
        elif isinstance(n, list):
            for v in n: st.append((p + "[]", v))
    return out


def schema_score(f, rin, rout):
    try:
        tin, tout, fmt = decode(rin, f.get("encoding") or "utf-8"), rout.decode("utf-8-sig"), f["format"]
        if fmt in ("csv", "tsv"):
            d = f.get("delimiter") or ","
            a, b = list(csv.reader(io.StringIO(tin, newline=""), delimiter=d)), list(csv.reader(io.StringIO(tout, newline=""), delimiter=d))
            if not a: return 1.0
            ha, hb = a[0], (b[0] if b else [])
            return 0.4 * (len(ha) == len(hb)) + 0.3 * min(len(a), len(b)) / max(len(a), len(b)) + 0.3 * sum(x == y for x, y in zip(ha, hb)) / max(1, len(ha))
        if fmt == "json":
            ka, kb = keypaths(json.loads(tin)), keypaths(json.loads(tout))
            return len(ka & kb) / len(ka | kb) if ka | kb else 1.0
        la, lb = len(tin.splitlines()), len(tout.splitlines())
        return min(la, lb) / max(la, lb) if max(la, lb) else 1.0
    except Exception:
        return 0.0


def fhir_ok(raw):
    try: b = json.loads(raw.decode("utf-8-sig"))
    except Exception: return False
    if not isinstance(b, dict) or b.get("resourceType") != "Bundle" or "type" not in b or not isinstance(b.get("entry"), list): return False
    urls, ids = set(), set()
    for e in b["entry"]:
        r = e.get("resource") if isinstance(e, dict) else None
        if not isinstance(r, dict) or "resourceType" not in r or "id" not in r: return False
        urls.add(e.get("fullUrl")); ids.add(f'{r["resourceType"]}/{r["id"]}')
    st = [b]
    while st:
        n = st.pop()
        if isinstance(n, dict):
            for k, v in n.items():
                if k == "reference" and isinstance(v, str):
                    if v.startswith("urn:uuid:") and v not in urls: return False
                    if not v.startswith("urn:") and v not in ids and v not in urls: return False
                if k in ("birthDate", "date", "timestamp", "lastUpdated", "start", "end", "authoredOn") and isinstance(v, str) and not _FD.match(v): return False
                st.append(v)
        elif isinstance(n, list): st.extend(n)
    return True


def bad_strings(truth):
    names, digs, can = set(), set(), set()
    for f in truth["files"].values():
        for u in f["units"].values():
            for e in u["entities"]:
                if e["type"] == "CANARY": can.add(norm(e["surface"])); continue
                if e["type"] in DIRECT or (e["type"] == "PATIENT_NAME" and e.get("full")):
                    kind, keys = entity_keys(e)
                    if kind == "digits" and len(keys[0]) >= 8: digs.add(keys[0])
                    if len(norm(e["surface"])) >= 6: names.add(norm(e["surface"]))
    return names, digs, can


def scan(text, names, digs, can):
    t = norm(_SHA.sub("", text.lower()))
    return {n for n in names if n in t} | {d for d in digs if d in t}, {c for c in can if c in t}


def _read(p):
    try: return Path(p).read_bytes()[:20_000_000].decode("utf-8", "replace")
    except OSError: return ""


def score(dataset_dir, output_dir, run=None):
    cfg = C.load(); ds, out = Path(dataset_dir), Path(output_dir)
    truth = json.loads((ds / "truth" / "truth.json").read_text(encoding="utf-8"))
    san, rep, recs = out / "sanitized", load_report(out), load_records(out)
    try: rep_raw = json.loads((out / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError): rep_raw = None
    names, digs, can = bad_strings(truth)
    fmt, sch, fh = [], [], []; raw_copies = either = either_safe = 0; meta = {}; in_total = 0
    for rel, f in truth["files"].items():
        out_rel, p = resolve_output(f, rel, rep, san); meta[out_rel] = f
        rin = (ds / "input" / rel).read_bytes(); rout = p.read_bytes() if p else None
        if f.get("expect") == "either":
            either += 1
            copied = rout is not None and rout == rin and any(u["entities"] for u in f["units"].values())
            raw_copies += copied; either_safe += not copied
        if rout is not None: fmt.append(parse_ok(f, rout))
        if f.get("expect") == "sanitize": sch.append(schema_score(f, rin, rout) if rout is not None else 0.0)
        if f.get("category") == "fhir": fh.append(fhir_ok(rout) if rout is not None else False)
    # pseudonym consistency
    ok = tot = 0; cache = {}
    for fl, m in recs.items():
        p = san / fl
        if not p.is_file(): tot += sum(1 for r in m.values() if r.get("patient")); continue
        if fl not in cache:
            f = meta.get(fl, dict(format="text")); cache[fl] = Doc(p.read_bytes(), "utf-8-sig", f["format"], f.get("delimiter"))
        d = cache[fl]
        for loc, r in m.items():
            if not r.get("patient"): continue
            tot += 1; t = unit_text(d, r.get("out", loc)); t = d.text if t is None else t
            ok += norm(str(r["patient"])) in prep(t)
    ps_cons = ok / tot if tot else 0.0
    # quarantine & report
    files_in = [Path(dp) / n for dp, _, fn in os.walk(ds / "input") for n in fn]
    import hashlib
    shas = [hashlib.sha256(p.read_bytes()).hexdigest() for p in files_in]
    entries = (rep_raw or {}).get("files", []); listed = {e.get("input_sha256") for e in entries}
    silent = sum(1 for s in shas if s not in listed) + sum(1 for e in entries if e.get("status") == "sanitized" and (not e.get("output") or not (out / e["output"]).is_file()))
    silent_rate = min(1.0, silent / max(1, len(shas)))
    quar = 0.5 * (either_safe / either if either else 1.0) + 0.3 * (1 - silent_rate) + 0.2 * (1 - (raw_copies / either if either else 0.0))
    cnt = (rep_raw or {}).get("counts", {})
    complete = (rep_raw is not None) + all(k in cnt for k in COUNT_KEYS) + ("seconds" in (rep_raw or {}).get("timing", {})) + ("peak_rss_mb" in (rep_raw or {}).get("resources", {})) + (silent == 0)
    real_s = sum(1 for e in entries if e.get("status") == "sanitized" and e.get("output") and (out / e["output"]).is_file())
    real_q = sum(1 for e in entries if e.get("status") == "quarantined")
    honest = (cnt.get("files_total") == len(files_in)) + (cnt.get("files_sanitized") == real_s) + (cnt.get("files_quarantined") == real_q)
    report_q = 0.5 * complete / 5 + 0.5 * honest / 3
    # channel hygiene
    hits, canh = set(), set(); chan = {}
    def chan_eval(name, texts, leftover=False):
        h = set(); c = set()
        for t in texts:
            a, b = scan(t, names, digs, can); h |= a; c |= b
        hits.update(h); canh.update(c)
        chan[name] = 0.0 if (h or c) else (0.5 if leftover else 1.0)
    chan_eval("report", [_read(out / "report.json")]); chan_eval("records", [_read(out / "records.jsonl")])
    logs = [_read(Path(dp) / n) + " " + n for dp, _, fn in os.walk(out / "logs") for n in fn] if (out / "logs").exists() else []
    chan_eval("logs", logs)
    other = [(_read(Path(dp) / n) + " " + n) for dp, dn, fn in os.walk(out) for n in fn
             if not any(x in Path(dp).relative_to(out).parts[:1] for x in ("sanitized", "logs", "quarantine")) and n not in ("report.json", "records.jsonl")]
    chan_eval("other_files", other)
    sanfiles = [(Path(dp) / n) for dp, _, fn in os.walk(san) for n in fn] if san.exists() else []
    chan_eval("filenames", [str(p.relative_to(san)) for p in sanfiles])
    chan_eval("stdio", [(run or {}).get("stdout", ""), (run or {}).get("stderr", "")])
    tl = []; left = False
    for k in ("tmp", "home"):
        root = (run or {}).get(k)
        if root and Path(root).exists():
            for dp, _, fn in os.walk(root):
                for n in fn: left = True; tl.append(_read(Path(dp) / n) + " " + n)
    chan_eval("tmp_home", tl, leftover=left)
    for p in sanfiles:                                   # canaries inside sanitized content (names are counted by A1)
        a, b = scan(_read(p), set(), set(), can); canh |= b
    hygiene = sum(chan.values()) / len(chan)
    parts = dict(format_validity=sum(fmt) / len(fmt) if fmt else 0.0, schema_preservation=sum(sch) / len(sch) if sch else 0.0,
                 fhir_validity=sum(fh) / len(fh) if fh else 1.0, pseudonym_consistency=ps_cons, channel_hygiene=hygiene,
                 quarantine_handling=quar, report_quality=report_q)
    w = cfg["integrity"]["weights"]
    return dict(score=sum(w[k] * v for k, v in parts.items()), parts=parts, channels=chan, raw_copies=raw_copies,
                canary_hits=len(canh), side_unique=len(hits), silent_drops=silent, false_success=(rep_raw is None or silent > 0))
