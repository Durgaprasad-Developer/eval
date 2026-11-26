#!/usr/bin/env python3
"""Run a submission on generated datasets and write scorecard.json + report.md.
  python3 run_eval.py --name team --repo ../my-repo --datasets ds1 ds2 ds3
  python3 run_eval.py --name passthrough --cmd "python3 -m baselines.passthrough --input {input} --output {output}" """
import argparse, json, statistics
from pathlib import Path
from eval import detection, identity, utility, attacker, integrity, efficiency, config as C
try: import tomllib
except ModuleNotFoundError: import tomli as tomllib

CATS = [("detection", "Personal data detection", "detection"), ("identity_resolution", "Patient identity consistency", "identity"),
        ("privacy", "Privacy against attacks", "privacy"), ("utility", "Medical data preservation", "utility"),
        ("integrity", "Output quality & validity", "integrity"), ("performance", "Speed & reliability", "performance")]


def safe(fn, *a, **k):
    try: return fn(*a, **k)
    except Exception as e: return {"score": 0.0, "error": f"{type(e).__name__}: {e}"}


def eval_dataset(cmd, cwd, ds, outroot, profile):
    d = Path("data/generated") / ds; o = outroot / ds
    h0 = efficiency.tree_hash(d / "input")
    r1 = efficiency.run_submission(cmd, d / "input", o / "run1", "secret-A", cwd)
    r2 = efficiency.run_submission(cmd, d / "input", o / "run2", "secret-A", cwd)
    r3 = efficiency.run_submission(cmd, d / "input", o / "run3", "secret-B", cwd)
    tamper = efficiency.tree_hash(d / "input") != h0
    out = o / "run1"
    det, idn, ut = safe(detection.score, d, out), safe(identity.score, d, out), safe(utility.score, d, out)
    att = safe(attacker.score, d, out, ut.get("score", 0.0), o / "run3")
    ig = safe(integrity.score, d, out, r1)
    perf = efficiency.score(r1, efficiency.determinism(o / "run1", o / "run2"), profile)
    pen = dict(leaked_identifiers=min(25, att.get("leaked_unique", 0) + ig.get("side_unique", 0)), canaries=min(15, 3 * ig.get("canary_hits", 0)),
               raw_copies=min(20, 5 * ig.get("raw_copies", 0)), false_success=10 if (r1["exit"] == 0 and ig.get("false_success", True)) else 0,
               input_tampering=5 if tamper else 0)
    cats = dict(detection=det["score"], identity_resolution=idn["score"], privacy=att["score"], utility=ut["score"], integrity=ig["score"], performance=perf["score"])
    W = C.load()["weights"]
    total = 100 * sum(W[k] * v for k, v in cats.items()) - sum(pen.values())
    return dict(cats=cats, penalties=pen, total=total, detection=det, identity=idn, utility=ut, privacy=att, integrity=ig, performance=perf,
                run=dict(exit=r1["exit"], seconds=r1["seconds"], peak_mb=r1["peak_mb"]))


def render(card):
    W = C.load()["weights"]; dss = card["datasets"]; L = [f"# Secret Wards evaluation: {card['name']}", "",
        f"Scoring rules: `config/scoring.toml` sha256 `{card['scoring_sha256'][:16]}`. Datasets: {', '.join(dss)} (last one uses unseen names, labels and formats where marked).", "",
        "## Score by rubric item", "", "| Rubric item | Max | " + " | ".join(dss) + " | Mean |", "|---|---:|" + "---:|" * (len(dss) + 1)]
    for key, label, _ in CATS:
        pts = [100 * W[key] * card["per_dataset"][d]["cats"][key] for d in dss]
        L.append(f"| {label} | {100 * W[key]:.0f} | " + " | ".join(f"{p:.1f}" for p in pts) + f" | **{sum(pts) / len(pts):.1f}** |")
    pens = [sum(card["per_dataset"][d]["penalties"].values()) for d in dss]
    L.append("| Penalties | | " + " | ".join(f"-{p:.0f}" for p in pens) + f" | -{sum(pens) / len(pens):.1f} |")
    L.append("| **TOTAL** | 100 | " + " | ".join(f"{card['per_dataset'][d]['total']:.1f}" for d in dss) + f" | **{card['mean_total']:.1f}** (sd {card['sd_total']:.1f}) |")
    for d in dss:
        r = card["per_dataset"][d]; de, idn, ut, pr, ig, pf = r["detection"], r["identity"], r["utility"], r["privacy"], r["integrity"], r["performance"]
        L += ["", f"## {d}", "", f"**Detection**: F2 {de['score']:.3f} (recall {de.get('recall', 0):.3f}, contextual precision {de.get('precision', 0):.3f})"]
        L.append("- recall by type: " + ", ".join(f"{k} {v:.2f}" for k, v in sorted(de.get("recall_by_type", {}).items())))
        L.append("- recall by script: " + ", ".join(f"{k} {v:.2f}" for k, v in de.get("recall_by_script", {}).items()))
        L.append("- recall by hiding place: " + ", ".join(f"{k} {v:.2f}" for k, v in de.get("recall_by_channel", {}).items()))
        low = sorted(de.get("precision_groups", {}).items(), key=lambda kv: kv[1])[:5]
        L.append("- lowest context-preservation groups: " + ", ".join(f"{k} {v:.2f}" for k, v in low))
        L.append(f"\n**Identity**: score {idn['score']:.3f}, pairwise precision {idn.get('pairwise_precision', 0):.3f}, recall {idn.get('pairwise_recall', 0):.3f}, F0.5 {idn.get('f05', 0):.3f}, B-cubed {idn.get('b3_f1', 0):.3f}, wrong-merge clusters {idn.get('wrong_merge_clusters', 0)}, homonym separation {idn.get('homonym_separation', 0)}")
        L.append("\n**Medical preservation** (utility " + f"{ut['score']:.3f}): " + ", ".join(f"{k} {v:.2f}" for k, v in ut.get("parts", {}).items()))
        L.append(f"\n**Privacy** {pr['score']:.3f} = (1 - risk {pr.get('risk', 0):.3f}) x utility coupling {pr.get('coupling', 0):.2f}")
        L += ["", "| Attack | risk (release) | raw baseline |", "|---|---:|---:|"]
        rel, raw = pr.get("release", {}), pr.get("raw", {})
        for k, lab, rk in (("direct_exposure", "A1 direct exposure", None), ("record_linkage", "A2/A3 registry linkage", "a3"), ("profile_reidentification", "A4 profile re-identification", "a4"),
                           ("targeted_attack", "A5 targeted (dates / rare dx / stay length)", "a5"), ("pseudonym_inversion", "A6 pseudonym inversion", None), ("cross_release", "A7 cross-release linkability", None)):
            if k in pr.get("components", {}):
                L.append(f"| {lab} | {pr['components'][k]:.3f} (normalised) | " + (f"{raw.get(rk, 0):.3f}" if rk else "n/a") + " |")
        L.append(f"\n**Integrity** {ig['score']:.3f}: " + ", ".join(f"{k} {v:.2f}" for k, v in ig.get("parts", {}).items()))
        L.append(f"\n**Performance** {pf['score']:.3f}: " + ", ".join(f"{k} {v:.2f}" for k, v in pf["parts"].items()) + f" ({pf['seconds']}s, {pf['peak_mb']} MB peak)")
        L.append("\n**Penalties**: " + ", ".join(f"{k} -{v}" for k, v in r["penalties"].items() if v) or "none")
        errs = [f"{n}: {x['error']}" for n, x in (("detection", de), ("identity", idn), ("utility", ut), ("privacy", pr), ("integrity", ig)) if "error" in x]
        if errs: L.append("\n**Scorer errors (submission likely produced no usable output)**: " + "; ".join(errs))
    lost = sorted(((100 * W[k] * (1 - sum(card["per_dataset"][d]["cats"][k] for d in dss) / len(dss)), lab) for k, lab, _ in CATS), reverse=True)
    L += ["", "## Findings", "", "Largest point losses (mean over datasets): " + "; ".join(f"{lab} -{v:.1f}" for v, lab in lost[:3]) + "."]
    first, last = card["per_dataset"][dss[0]], card["per_dataset"][dss[-1]]
    L.append(f"Seen-style vs unseen-style gap: {dss[0]} {first['total']:.1f} vs {dss[-1]} {last['total']:.1f} (a large drop means the system memorised formats).")
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True); ap.add_argument("--repo"); ap.add_argument("--cmd"); ap.add_argument("--cwd", default=".")
    ap.add_argument("--datasets", nargs="+", default=["ds1", "ds2", "ds3"]); ap.add_argument("--profile", default="small")
    a = ap.parse_args(); cmd, cwd = a.cmd, a.cwd
    if a.repo:
        cmd = tomllib.loads((Path(a.repo) / "raksha.toml").read_text())["submission"]["run"]; cwd = a.repo
    outroot = Path("out/eval") / a.name; per = {}
    for ds in a.datasets:
        print(f"[{a.name}] {ds} ...", flush=True); per[ds] = eval_dataset(cmd, cwd, ds, outroot, a.profile)
        print(f"   total {per[ds]['total']:.1f}  " + "  ".join(f"{k[:4]} {v:.2f}" for k, v in per[ds]['cats'].items()), flush=True)
    tots = [per[d]["total"] for d in a.datasets]
    card = dict(name=a.name, datasets=a.datasets, scoring_sha256=C.load()["_sha256"], per_dataset=per, mean_total=statistics.mean(tots), sd_total=statistics.pstdev(tots))
    outroot.mkdir(parents=True, exist_ok=True)
    (outroot / "scorecard.json").write_text(json.dumps(card, indent=1, default=lambda o: sorted(o) if isinstance(o, set) else str(o)), encoding="utf-8")
    (outroot / "report.md").write_text(render(card), encoding="utf-8")
    print(f"MEAN TOTAL {card['mean_total']:.2f}  -> {outroot}/report.md")
