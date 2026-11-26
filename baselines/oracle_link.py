"""Test fixture: passthrough copy + PERFECT (or deliberately bad) records.jsonl built from truth."""
import argparse, json, shutil
from pathlib import Path
ap = argparse.ArgumentParser()
ap.add_argument("--dataset"); ap.add_argument("--src"); ap.add_argument("--output")
ap.add_argument("--mode", choices=["perfect", "merge_all", "merge_homonyms"], default="perfect")
a = ap.parse_args()
t = json.load(open(Path(a.dataset) / "truth" / "truth.json"))
out = Path(a.output)
shutil.rmtree(out, ignore_errors=True); shutil.copytree(a.src, out)
hp = {x for pair in t["traps"]["homonym_pairs"] for x in pair}
lines = []
for rel, f in t["files"].items():
    for loc, u in f["units"].items():
        if u.get("link") != "required" or not u.get("patient"):
            continue
        p = {"perfect": "PSN-" + u["patient"], "merge_all": "PSN-ALL",
             "merge_homonyms": "PSN-H" if u["patient"] in hp else "PSN-" + u["patient"]}[a.mode]
        lines.append(json.dumps({"file": "sanitized/" + rel, "loc": loc, "patient": p}))
(out / "records.jsonl").write_text("\n".join(lines) + "\n")
