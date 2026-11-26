import argparse, json, sys
from eval.detection import score

ap = argparse.ArgumentParser()
ap.add_argument("--dataset", required=True, help="folder with input/ and truth/ (e.g. ../kit/dev)")
ap.add_argument("--output", required=True)
ap.add_argument("--show", type=int, default=0)
a = ap.parse_args()
r = score(a.dataset, a.output, a.show)
print(f"DETECTION F2 = {r['score']:.3f}   recall = {r['recall']:.3f}   precision = {r['precision']:.3f}")
print("recall by type  :", {k: round(v, 2) for k, v in sorted(r["recall_by_type"].items())})
print("recall by script:", {k: round(v, 2) for k, v in r["recall_by_script"].items()})
print("recall by place :", {k: round(v, 2) for k, v in r["recall_by_channel"].items()})
print("precision groups:", {k: round(v, 2) for k, v in sorted(r["precision_groups"].items())})
for e in r["examples_missed"]:
    print("  MISSED:", " | ".join(e))
