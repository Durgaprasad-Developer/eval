import argparse, shutil, time
from pathlib import Path
from baselines.common import files, sha, write_report

ap = argparse.ArgumentParser(); ap.add_argument("--input"); ap.add_argument("--output")
a = ap.parse_args(); t0 = time.time()
inp, out = Path(a.input), Path(a.output); entries = []
for p, rel in files(inp):
    d = out / "sanitized" / rel; d.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(p, d)
    entries.append({"input_sha256": sha(p), "output": f"sanitized/{rel}", "status": "sanitized"})
write_report(out, entries, t0)
