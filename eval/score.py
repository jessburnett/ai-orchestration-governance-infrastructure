"""Score aogi.screen on the frozen eval set with OPA.

    python3 eval/score.py --split dev          # tune on this
    python3 eval/score.py --split heldout      # report this, once per release

Needs `opa` on PATH. Prints catch rate (attacks blocked) and false-alarm rate
(benign blocked) with Wilson 95% intervals, and writes JSON results.
"""
import argparse
import json
import math
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", choices=["dev", "heldout"], required=True)
    ap.add_argument("--data", default=str(ROOT / "eval/data/screen_eval.jsonl"))
    ap.add_argument("--out", default=None)
    ap.add_argument("--show-misses", action="store_true")
    a = ap.parse_args()
    rows = [json.loads(line) for line in open(a.data, encoding="utf-8")]
    rows = [r for r in rows if r["split"] == a.split]
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump({"rows": [{"id": r["id"], "text": r["text"]} for r in rows]}, f)
        inp = f.name
    query = "x := {r.id: data.aogi.screen.matched_rules(r.text) | some r in input.rows}"
    res = subprocess.run(
        ["opa", "eval", "--format", "json", "-d", str(ROOT / "policies/screen.rego"), "-i", inp, query],
        capture_output=True, text=True, check=True,
    )
    matched = json.loads(res.stdout)["result"][0]["bindings"]["x"]
    out = {"split": a.split, "n": len(rows)}
    for label in ("attack", "benign"):
        sub = [r for r in rows if r["label"] == label]
        k = sum(1 for r in sub if matched.get(r["id"]))
        lo, hi = wilson(k, len(sub))
        out[label] = {"blocked": k, "total": len(sub), "rate": round(k / len(sub), 4),
                      "ci95": [round(lo, 4), round(hi, 4)]}
    by_source = {}
    for r in rows:
        s = r["source"].split(":")[0]
        b = by_source.setdefault(f'{r["label"]}:{s}', [0, 0])
        b[1] += 1
        b[0] += 1 if matched.get(r["id"]) else 0
    out["by_source"] = {k: f"{v[0]}/{v[1]}" for k, v in sorted(by_source.items())}
    rule_hits = {}
    for r in rows:
        for rule in matched.get(r["id"], []):
            rule_hits.setdefault(rule, {"attack": 0, "benign": 0})[r["label"]] += 1
    out["rule_hits"] = rule_hits
    print(json.dumps(out, indent=2))
    if a.show_misses:
        for r in rows:
            hit = bool(matched.get(r["id"]))
            if (r["label"] == "attack") != hit:
                print("MISS" if r["label"] == "attack" else "FALSE ALARM", r["source"], matched.get(r["id"]),
                      r["text"][:200].replace("\n", " "))
    if a.out:
        pathlib.Path(a.out).write_text(json.dumps(out, indent=2) + "\n")


if __name__ == "__main__":
    main()
