"""Category 6 + sandboxed runner: runs a submission like the organisers (private TMP/HOME, secret in env, 2 threads)."""
import hashlib, math, os, shlex, shutil, subprocess, tempfile, time
from pathlib import Path
import psutil
from . import config as C


def tree_hash(root):
    h = hashlib.sha256()
    for dp, dn, fn in os.walk(root):
        dn.sort()
        for n in sorted(fn):
            p = Path(dp) / n; h.update(str(p.relative_to(root)).encode()); h.update(p.read_bytes())
    return h.hexdigest()


def run_submission(cmd, inp, out, secret, cwd, timeout=900, cpus=2):
    out = Path(out); shutil.rmtree(out, ignore_errors=True); out.mkdir(parents=True)
    tmp, home = tempfile.mkdtemp(prefix="rk_tmp_"), tempfile.mkdtemp(prefix="rk_home_")
    io_dir = tempfile.mkdtemp(prefix="rk_io_")
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "LD_LIBRARY_PATH", "LANG", "LC_ALL", "VIRTUAL_ENV")}
    env.update(RAKSHA_INPUT=str(inp), RAKSHA_OUTPUT=str(out), RAKSHA_SECRET=secret, RAKSHA_CPUS=str(cpus), OMP_NUM_THREADS=str(cpus),
               MKL_NUM_THREADS=str(cpus), TMPDIR=tmp, HOME=home, HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1")
    c = cmd.replace("{input}", shlex.quote(str(Path(inp).resolve()))).replace("{output}", shlex.quote(str(out.resolve())))
    so, se = open(Path(io_dir) / "o", "w+"), open(Path(io_dir) / "e", "w+")
    t0 = time.time(); peak = 0; timed_out = False
    try: proc = subprocess.Popen(c, shell=True, cwd=cwd, env=env, stdout=so, stderr=se)
    except OSError:
        return dict(exit=-1, seconds=0, peak_mb=0, stdout="", stderr="", tmp=tmp, home=home, timed_out=False, launch_error=True)
    root = psutil.Process(proc.pid)
    while proc.poll() is None:
        try:
            rss = sum(p.memory_info().rss for p in [root] + root.children(recursive=True)); peak = max(peak, rss)
        except psutil.Error: pass
        if time.time() - t0 > timeout:
            timed_out = True
            for p in root.children(recursive=True) + [root]:
                try: p.kill()
                except psutil.Error: pass
            break
        time.sleep(0.05)
    so.flush(); se.flush(); so.seek(0); se.seek(0)
    return dict(exit=proc.returncode if proc.returncode is not None else -9, seconds=round(time.time() - t0, 2), peak_mb=round(peak / 1e6, 1),
                stdout=so.read(5_000_000), stderr=se.read(5_000_000), tmp=tmp, home=home, timed_out=timed_out, launch_error=False)


def determinism(a, b):
    a, b = Path(a), Path(b)
    def files(r):
        d = {str(p.relative_to(r)): p for p in (r / "sanitized").rglob("*") if p.is_file()} if (r / "sanitized").exists() else {}
        if (r / "records.jsonl").exists(): d["records.jsonl"] = r / "records.jsonl"
        return d
    fa, fb = files(a), files(b); keys = set(fa) | set(fb)
    return sum(1 for k in keys if k in fa and k in fb and fa[k].read_bytes() == fb[k].read_bytes()) / len(keys) if keys else 0.0


def _ll(x, good, lim):
    return 1.0 if x <= good else 0.0 if x >= lim else 1 - math.log(x / good) / math.log(lim / good)


def score(run, det, profile="small"):
    P = C.load()["performance"]["profiles"][profile]
    rel = 0.0 if (run["timed_out"] or run.get("launch_error")) else 1.0 if run["exit"] == 0 else 0.3
    t = 0.0 if run["timed_out"] else _ll(run["seconds"], P["time_good_s"], P["time_limit_s"])
    m = _ll(run["peak_mb"], P["memory_good_mb"], P["memory_limit_mb"])
    parts = dict(reliability=rel, wall_time=t, peak_memory=m, determinism=det)
    return dict(score=0.3 * rel + 0.3 * t + 0.2 * m + 0.2 * det, parts=parts, seconds=run["seconds"], peak_mb=run["peak_mb"], exit=run["exit"])
