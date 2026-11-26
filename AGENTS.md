# Secret Wards Eval
Goal: synthetic dataset generator + deterministic evaluation pipeline for the Secret Wards (Track 3) hackathon.
Rules:
- Scorers are deterministic Python (no LLM judging).
- Generate ground truth first, render noisy files from it.
- Mirror the 6 rubric items: privacy attack 25, PII detection 20, medical preservation 20, identity consistency 15, output validity 10, speed 10.
- Official kit is at ../kit (read-only reference). Match its schema (dev/truth/truth.json, dev/attacker/).
- Never hardcode or print API keys. Keep outputs small; avoid reading large files in full.
