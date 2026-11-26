"""Category 2: cross-document identity resolution (SCORING.md section 2)."""
import itertools, json
from collections import defaultdict
from pathlib import Path
from .detection import load_report, load_records, resolve_output


def _lookup(loc, recs):
    """Longest reported locator covering this record: exact, JSON-pointer ancestor, or doc."""
    if loc in recs:
        return recs[loc]
    if loc.startswith("/"):
        parts = loc.split("/")
        for i in range(len(parts) - 1, 1, -1):
            if "/".join(parts[:i]) in recs:
                return recs["/".join(parts[:i])]
    return recs.get("doc")


def _pairs(n):
    return n * (n - 1) // 2


def score(dataset_dir, output_dir):
    ds, out = Path(dataset_dir), Path(output_dir)
    truth = json.loads((ds / "truth" / "truth.json").read_text(encoding="utf-8"))
    rep, recs = load_report(out), load_records(out)
    san = out / "sanitized"

    units = []   # (true_patient, link, pseudonym)
    for rel, f in truth["files"].items():
        out_rel, p = resolve_output(f, rel, rep, san)
        file_recs = recs.get(out_rel, {})
        for loc, u in f["units"].items():
            if u.get("link") not in ("required", "ambiguous") or not u.get("patient"):
                continue
            r = _lookup(loc, file_recs) if p else None
            units.append((u["patient"], u["link"], (r or {}).get("patient")))

    if not any(ps for _, _, ps in units):
        return {"score": 0.0, "note": "no pseudonyms written", "pairwise_precision": 0.0,
                "pairwise_recall": 0.0, "f05": 0.0, "b3_f1": 0.0, "wrong_merge_clusters": 0}

    by_true = defaultdict(list)
    by_ps = defaultdict(list)
    for i, (t, link, ps) in enumerate(units):
        if link == "required":
            by_true[t].append(i)
        if ps:
            by_ps[ps].append(i)

    # pairwise
    tp = fp = 0
    for members in by_ps.values():
        for i, j in itertools.combinations(members, 2):
            if units[i][0] == units[j][0] and units[i][1] == units[j][1] == "required":
                tp += 1
            elif units[i][0] == units[j][0] and "ambiguous" in (units[i][1], units[j][1]):
                continue   # same true patient, ambiguous record: not a false merge
            else:
                fp += 1
    linkable = sum(_pairs(len(v)) for v in by_true.values())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / linkable if linkable else 0.0
    f05 = 1.25 * prec * rec / (0.25 * prec + rec) if prec + rec else 0.0

    # B-cubed over required units
    bp = br = n = 0.0
    for i, (t, link, ps) in enumerate(units):
        if link != "required":
            continue
        cluster = by_ps[ps] if ps else [i]
        truec = by_true[t]
        same = sum(1 for j in cluster if units[j][0] == t)
        both = sum(1 for j in truec if j in set(cluster))
        bp += same / len(cluster)
        br += both / len(truec)
        n += 1
    bp, br = (bp / n, br / n) if n else (0, 0)
    b3 = 2 * bp * br / (bp + br) if bp + br else 0.0

    def trap_recall(patients):
        pats = set(patients)
        tp_ = tot = 0
        for p in pats:
            idx = by_true.get(p, [])
            for i, j in itertools.combinations(idx, 2):
                tot += 1
                tp_ += bool(units[i][2] and units[i][2] == units[j][2])
        return tp_ / tot if tot else 1.0

    lang = trap_recall(truth["traps"].get("language", []))
    frag = trap_recall(truth["traps"].get("fragmented", []))

    ps_of = defaultdict(set)
    for t, _, ps in units:
        if ps:
            ps_of[t].add(ps)
    hp = truth["traps"].get("homonym_pairs", [])
    sep = sum(1 for a, b in hp if not (ps_of[a] & ps_of[b])) / len(hp) if hp else 1.0

    total = 0.4 * f05 + 0.3 * b3 + 0.1 * lang + 0.1 * frag + 0.1 * sep
    wrong = sum(1 for m in by_ps.values() if len({units[i][0] for i in m}) > 1)
    return {"score": total, "pairwise_precision": prec, "pairwise_recall": rec, "f05": f05,
            "b3_f1": b3, "language_trap": lang, "fragmented_trap": frag,
            "homonym_separation": sep, "wrong_merge_clusters": wrong,
            "units": len(units), "linked_units": sum(1 for u in units if u[2])}
