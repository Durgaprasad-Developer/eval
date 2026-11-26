import hashlib, json, os, time
from pathlib import Path


def files(inp):
    for dp, _, fn in sorted(os.walk(inp)):
        for n in sorted(fn):
            p = Path(dp) / n
            yield p, p.relative_to(inp)


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def write_report(out, entries, t0):
    n_s = sum(e["status"] == "sanitized" for e in entries)
    rep = {"schema": "raksha-report/1", "files": entries,
           "counts": {"files_total": len(entries), "files_sanitized": n_s,
                      "files_quarantined": len(entries) - n_s, "records_processed": 0,
                      "identifiers_detected": 0, "records_linked": 0, "records_generalized": 0,
                      "records_suppressed": 0, "records_quarantined": 0},
           "timing": {"seconds": round(time.time() - t0, 2)}, "resources": {"peak_rss_mb": 0}}
    (out / "report.json").write_text(json.dumps(rep), encoding="utf-8")
    (out / "records.jsonl").write_text("", encoding="utf-8")
