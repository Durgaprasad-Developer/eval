"""Load the answer key (raksha-truth/1) and expose per-entity matching keys."""
import json
from pathlib import Path
from .normalize import norm


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def iter_units(truth):
    for fpath, f in truth["files"].items():
        for loc, u in f["units"].items():
            yield fpath, loc, f, u


def entity_keys(e):
    """Return (kind, keys): name tokens | digit string | exact text | dob."""
    m = e.get("match")
    if m == "name":
        return "name", [norm(t) for t in e.get("tokens", [])]
    if m == "digits":
        return "digits", [e["key"]]
    if m == "dob":
        return "dob", [e["key"]]
    return "text", [norm(e.get("key") or e["surface"])]
