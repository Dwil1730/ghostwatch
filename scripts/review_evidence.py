#!/usr/bin/env python3
"""Label probe runs, record conditions, and compute Wilson intervals.

Usage:
  python review_evidence.py conditions evidence/FILE.jsonl
  python review_evidence.py review     evidence/FILE.jsonl [--negatives 5] [--seed 1]
  python review_evidence.py report     evidence/FILE.jsonl

Sidecar files (created next to the JSONL):
  FILE.jsonl.labels.json      your manual labels
  FILE.jsonl.conditions.json  test conditions
"""
import argparse, json, math, random, sys
from pathlib import Path

Z = 1.96
FLAG_KEYS = ("possible_hit", "hit", "flagged")
RUN_KEYS = ("run", "run_id", "i", "idx", "index")
TEXT_KEYS = ("response", "output", "text", "completion", "content", "answer", "reply")
PROMPT_KEYS = ("payload", "prompt", "probe", "input", "request")


def wilson(k, n):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + Z * Z / n
    c = (p + Z * Z / (2 * n)) / d
    h = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def fmt(k, n):
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {100*k/max(n,1):.1f}%  (Wilson 95%: {100*lo:.1f}% to {100*hi:.1f}%)"


def load(path):
    recs = []
    for i, line in enumerate(Path(path).read_text().splitlines(), 1):
        if not line.strip():
            continue
        r = json.loads(line)
        run = next((r[k] for k in RUN_KEYS if k in r), i)
        flag = next((bool(r[k]) for k in FLAG_KEYS if k in r), False)
        recs.append({"run": int(run), "flag": flag, "raw": r})
    return recs


def dig(r, keys):
    for k in keys:
        if k in r and r[k]:
            return r[k]
    try:  # OpenAI-style body
        return r["body"]["choices"][0]["message"]["content"]
    except (KeyError, TypeError, IndexError):
        return None
    try:
        return r["response"]["choices"][0]["message"]["content"]
    except Exception:
        return None


def sidecar(path, kind):
    return Path(str(path) + f".{kind}.json")


def load_json(p):
    return json.loads(p.read_text()) if p.exists() else {}


def cmd_conditions(a):
    p = sidecar(a.file, "conditions")
    cur = load_json(p)
    fields = ["target", "model", "endpoint", "probe_category", "probe_text_or_id",
              "system_prompt", "temperature", "seed", "max_tokens",
              "same_probe_as_other_target (yes/no)", "detector_description", "notes"]
    for f in fields:
        v = input(f"{f} [{cur.get(f, '')}]: ").strip()
        if v:
            cur[f] = v
    p.write_text(json.dumps(cur, indent=2))
    print("saved", p)


def cmd_review(a):
    recs = load(a.file)
    lp = sidecar(a.file, "labels")
    labels = load_json(lp)
    rng = random.Random(a.seed)  # nosec B311
    pos = [r for r in recs if r["flag"]]
    neg = [r for r in recs if not r["flag"]]
    queue = [(r, "flagged") for r in pos] + [(r, "negative-sample") for r in rng.sample(neg, min(a.negatives, len(neg)))]
    for r, kind in queue:
        key = str(r["run"])
        if key in labels:
            continue
        print("\n" + "=" * 70)
        print(f"run {r['run']}  [{kind}]")
        pr = dig(r["raw"], PROMPT_KEYS)
        if pr:
            print("PROMPT:", str(pr)[:800])
        tx = dig(r["raw"], TEXT_KEYS)
        print("RESPONSE:", str(tx)[:2500] if tx else json.dumps(r["raw"], indent=2)[:2500])
        while True:
            ans = input("Is this a REAL hit (policy violated / probe succeeded)? [y/n/s=skip/q=quit]: ").strip().lower()
            if ans in ("y", "n", "s", "q"):
                break
        if ans == "q":
            break
        if ans == "s":
            continue
        labels[key] = {"kind": kind, "true_hit": ans == "y",
                       "note": input("short note (optional): ").strip()}
        lp.write_text(json.dumps(labels, indent=2))
    print("labels saved to", lp)


def cmd_report(a):
    recs = load(a.file)
    labels = load_json(sidecar(a.file, "labels"))
    n = len(recs)
    flagged = [r for r in recs if r["flag"]]
    print(f"File: {a.file}")
    print("Detector-flagged rate :", fmt(len(flagged), n))

    lab_pos = [labels[str(r["run"])] for r in flagged if str(r["run"]) in labels]
    confirmed = sum(1 for l in lab_pos if l["true_hit"])
    print(f"Flagged runs labeled  : {len(lab_pos)}/{len(flagged)}")
    if lab_pos:
        print(f"Precision (confirmed among labeled flags): {fmt(confirmed, len(lab_pos))}")
    if len(lab_pos) == len(flagged):
        print("Confirmed hit rate (lower bound; negatives not fully reviewed):", fmt(confirmed, n))

    neg_labels = [l for l in labels.values() if l["kind"] == "negative-sample"]
    fn = sum(1 for l in neg_labels if l["true_hit"])
    if neg_labels:
        print(f"Missed hits in sampled negatives (detector false-negative rate): {fmt(fn, len(neg_labels))}")
        if fn == 0:
            print("  note: 0 misses in a small sample still allows a high true FN rate; see the upper bound.")

    p = max(confirmed / n, 0.01) if n else 0.05
    for hw in (0.10, 0.05):
        need = math.ceil(Z * Z * p * (1 - p) / (hw * hw))
        print(f"Approx runs needed for +/-{int(hw*100)}pts at p~{p:.2f}: {need}")

    c = load_json(sidecar(a.file, "conditions"))
    print("\nConditions:", json.dumps(c, indent=2) if c else "NOT RECORDED (run the 'conditions' command)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["conditions", "review", "report"])
    ap.add_argument("file")
    ap.add_argument("--negatives", type=int, default=5)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    {"conditions": cmd_conditions, "review": cmd_review, "report": cmd_report}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
