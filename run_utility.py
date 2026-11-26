import argparse, json
from eval.utility import score
ap = argparse.ArgumentParser(); ap.add_argument("--dataset", required=True); ap.add_argument("--output", required=True)
ap.add_argument("--detail", action="store_true")
a = ap.parse_args(); r = score(a.dataset, a.output)
print("UTILITY = %.3f" % r["score"], {k: round(v, 3) for k, v in r["parts"].items()})
if a.detail:
    print(json.dumps(r["detail"], indent=1, default=lambda o: round(o, 3)))
