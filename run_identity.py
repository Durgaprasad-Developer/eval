import argparse
from eval.identity import score
ap = argparse.ArgumentParser(); ap.add_argument("--dataset", required=True); ap.add_argument("--output", required=True)
a = ap.parse_args()
r = score(a.dataset, a.output)
print("IDENTITY score = %.3f" % r["score"], {k: (round(v, 3) if isinstance(v, float) else v) for k, v in r.items() if k != "score"})
