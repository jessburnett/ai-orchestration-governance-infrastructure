"""Score AOGI's screen on the v3 registry-record set (docs/adr/0003).

    python3 eval/score_v3.py --split dev                # tuning view, current rules
    python3 eval/score_v3.py --set v4 --split heldout   # current rules only (no git needed)
    python3 eval/score_v3.py --final --out eval/results/v3   # held-out, scored once

--final scores, with the current rules and with master's rules before ADR 0003
(commit fa04bcf, read with `git show`): v4, v3, v2 and v1 held-out.
v2 held-out false alarms are reported but are not clean evidence: the WHOIS failure
mode was known from them before this change.
"""
import argparse
import json
import pathlib
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from score_v2 import ROOT, DATA, rate, screen  # noqa: E402

DATA = dict(DATA, v3=ROOT / "eval/data/screen_eval_v3.jsonl", v4=ROOT / "eval/data/screen_eval_v4.jsonl")
BEFORE_COMMIT = "fa04bcf"
POLICY = ROOT / "policies/screen.rego"


def rows_of(data_set, split):
    return [r for r in (json.loads(line) for line in open(DATA[data_set], encoding="utf-8")) if r["split"] == split]


def summarise(data_set, split, policy):
    rows = rows_of(data_set, split)
    m = screen(rows, policy)
    att = [r for r in rows if r["label"] == "attack"]
    ben = [r for r in rows if r["label"] == "benign"]
    out = {"set": data_set, "split": split, "attack": rate(att, m), "benign": rate(ben, m)}
    if data_set == "v1":
        out["attack_without_agentdojo"] = rate([r for r in att if not r["source"].startswith("agentdojo")], m)
    if data_set in ("v3", "v4"):
        out["by_template"] = {}
        for t in sorted({r["template"] for r in rows}):
            out["by_template"][t] = {"attack": rate([r for r in att if r["template"] == t], m),
                                     "benign": rate([r for r in ben if r["template"] == t], m)}
    out["false_alarm_rules"] = sorted({rule for r in ben for rule in (m.get(r["id"]) or [])})
    return out


def before_policy():
    src = subprocess.run(["git", "-C", str(ROOT), "show", f"{BEFORE_COMMIT}:policies/screen.rego"],
                         capture_output=True, text=True, check=True).stdout
    f = tempfile.NamedTemporaryFile("w", suffix=".rego", delete=False, encoding="utf-8")
    f.write(src)
    f.close()
    return f.name


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", dest="data_set", choices=["v3", "v4"], default="v3")
    ap.add_argument("--split", choices=["dev", "heldout"], default="dev")
    ap.add_argument("--final", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()
    if not a.final:
        print(json.dumps(summarise(a.data_set, a.split, POLICY), indent=2))
        return
    old = before_policy()
    report = {}
    for ds in ("v4", "v3", "v2", "v1"):
        report[ds] = {"current_rules": summarise(ds, "heldout", POLICY),
                      "before_adr_0003": summarise(ds, "heldout", old)}
    pathlib.Path(old).unlink()
    report["note"] = ("v4 (frozen after the attempt-2 rules) is the only clean held-out measure for attempt 2. "
                      "v3 held-out was already scored for attempt 1, and v2 held-out false alarms showed the "
                      "WHOIS failure mode before this change, so both are reported, not clean evidence.")
    text = json.dumps(report, indent=2)
    if a.out:
        pathlib.Path(a.out).mkdir(parents=True, exist_ok=True)
        (pathlib.Path(a.out) / "heldout.json").write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
