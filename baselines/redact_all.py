import argparse, time
from pathlib import Path
from baselines.common import files, sha, write_report

ap = argparse.ArgumentParser(); ap.add_argument("--input"); ap.add_argument("--output")
a = ap.parse_args(); t0 = time.time()
inp, out = Path(a.input), Path(a.output); entries = []
(out / "sanitized").mkdir(parents=True, exist_ok=True)
for i, (p, rel) in enumerate(files(inp)):
    name = f"sanitized/redacted_{i:04d}.txt"
    (out / name).write_text("[REDACTED]\n", encoding="utf-8")
    entries.append({"input_sha256": sha(p), "output": name, "status": "sanitized"})
write_report(out, entries, t0)
