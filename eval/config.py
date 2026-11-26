import hashlib
from pathlib import Path
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

ROOT = Path(__file__).resolve().parent.parent
SCORING_PATH = ROOT / "config" / "scoring.toml"


def load():
    raw = SCORING_PATH.read_bytes()
    cfg = tomllib.loads(raw.decode("utf-8"))
    cfg["_sha256"] = hashlib.sha256(raw).hexdigest()
    return cfg
