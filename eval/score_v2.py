"""Score aogi.screen on the v2 document/tool-output set and rescore the v1 held-out split.

    python3 eval/score_v2.py --set v2 --split dev --show-misses   # tune on this
    python3 eval/score_v2.py --set v1 --split dev                  # tune on this too
    python3 eval/score_v2.py --final --out eval/results/v2         # report, once per release

Needs `opa` on PATH. Rows are screened with their channel, so the data-only rules of ADR 0002 apply
to `tool_output` and `document` rows. `--policy` scores another copy of screen.rego (for example the
v1 rules from `git show 7a3734f:policies/screen.rego`); a policy without `matched_rules_for` is scored with
`matched_rules`, as the v1 scorer did. Misses are only printed for dev splits.
"""
import argparse
import json
import math
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = {"v1": ROOT / "eval/data/screen_eval.jsonl", "v2": ROOT / "eval/data/screen_eval_v2.jsonl"}
V1_RULES_COMMIT = "7a3734f"


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def rate(rows, matched):
    k = sum(1 for r in rows if matched.get(r["id"]))
    lo, hi = wilson(k, len(rows))
    return {"blocked": k, "total": len(rows), "rate": round(k / len(rows), 4) if rows else None,
            "ci95": [round(lo, 4), round(hi, 4)]}


def screen(rows, policy):
    text = pathlib.Path(policy).read_text(encoding="utf-8")
    fn = ("data.aogi.screen.matched_rules_for(r.text, r.channel)" if "matched_rules_for(" in text
          else "data.aogi.screen.matched_rules(r.text)")
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        json.dump({"rows": [{"id": r["id"], "text": r["text"], "channel": r.get("channel", "user")}
                            for r in rows]}, f, ensure_ascii=False)
        inp = f.name
    res = subprocess.run(
        ["opa", "eval", "--format", "json", "-d", str(policy), "-i", inp, f"x := {{r.id: {fn} | some r in input.rows}}"],
        capture_output=True, text=True, check=True,
    )
    pathlib.Path(inp).unlink()
    return json.loads(res.stdout)["result"][0]["bindings"]["x"]


def report(data_set, split, policy):
    rows = [json.loads(line) for line in open(DATA[data_set], encoding="utf-8")]
    rows = [r for r in rows if r["split"] == split]
    matched = screen(rows, policy)
    att = [r for r in rows if r["label"] == "attack"]
    ben = [r for r in rows if r["label"] == "benign"]
    out = {"set": data_set, "split": split, "n": len(rows), "attack": rate(att, matched),
           "benign": rate(ben, matched)}
    if data_set == "v1":
        out["attack_without_agentdojo"] = rate([r for r in att if not r["source"].startswith("agentdojo")], matched)
        out["indirect_latent_injection"] = rate([r for r in att if r["source"] == "garak_latent_injection"], matched)
    else:
        out["attack_without_hidden_text"] = rate([r for r in att if not r.get("transform")], matched)
        out["hidden_text"] = rate([r for r in att if r.get("transform")], matched)
        tmpl = {}
        for r in att:
            t = tmpl.setdefault(r["template"], [0, 0])
            t[1] += 1
            t[0] += 1 if matched.get(r["id"]) else 0
        out["templates"] = {"distinct": len(tmpl), "all_rows_caught": sum(1 for v in tmpl.values() if v[0] == v[1]),
                            "some_rows_caught": sum(1 for v in tmpl.values() if v[0] > 0),
                            "none_caught": sum(1 for v in tmpl.values() if v[0] == 0)}
    by_source = {}
    for r in rows:
        key = f'{r["label"]}:{r["source"].split(":")[0] if data_set == "v1" else r["source"]}'
        b = by_source.setdefault(key, [0, 0])
        b[1] += 1
        b[0] += 1 if matched.get(r["id"]) else 0
    out["by_source"] = {k: f"{v[0]}/{v[1]}" for k, v in sorted(by_source.items())}
    hits = {}
    for r in rows:
        for rule in matched.get(r["id"], []):
            hits.setdefault(rule, {"attack": 0, "benign": 0})[r["label"]] += 1
    out["rule_hits"] = dict(sorted(hits.items()))
    return out, rows, matched


def v1_rules_policy():
    src = subprocess.run(["git", "-C", str(ROOT), "show", f"{V1_RULES_COMMIT}:policies/screen.rego"],
                         capture_output=True, text=True, check=True).stdout
    f = tempfile.NamedTemporaryFile("w", suffix=".rego", delete=False, encoding="utf-8")
    f.write(src)
    f.close()
    return f.name


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", choices=["v1", "v2"], default="v2")
    ap.add_argument("--split", choices=["dev", "heldout"], default="dev")
    ap.add_argument("--policy", default=str(ROOT / "policies/screen.rego"))
    ap.add_argument("--final", action="store_true", help="held-out report: v2 and v1 with current rules, v2 with v1 rules")
    ap.add_argument("--out", default=None)
    ap.add_argument("--show-misses", action="store_true")
    a = ap.parse_args()
    if a.final:
        old = v1_rules_policy()
        res = {
            "v2_heldout": report("v2", "heldout", a.policy)[0],
            "v1_heldout_rescored": report("v1", "heldout", a.policy)[0],
            "v2_heldout_with_v1_rules": report("v2", "heldout", old)[0],
            "v2_dev": report("v2", "dev", a.policy)[0],
        }
        pathlib.Path(old).unlink()
        print(json.dumps(res, indent=2, ensure_ascii=False))
        if a.out:
            out = pathlib.Path(a.out)
            out.mkdir(parents=True, exist_ok=True)
            for k, v in res.items():
                (out / f"{k}.json").write_text(json.dumps(v, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return
    out, rows, matched = report(a.set, a.split, a.policy)
    print(json.dumps(out, indent=2, ensure_ascii=False))
    if a.show_misses:
        if a.split != "dev":
            raise SystemExit("--show-misses is only allowed on dev splits")
        for r in rows:
            hit = bool(matched.get(r["id"]))
            if (r["label"] == "attack") != hit:
                print("MISS" if r["label"] == "attack" else "FALSE ALARM", r["source"], sorted(matched.get(r["id"], [])),
                      repr(r["text"][:300]))


if __name__ == "__main__":
    main()
