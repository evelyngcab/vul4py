#!/usr/bin/env python3
"""aggregate_results.py

Rebuild a complete eval summary from every runs/<agent>/<vuln_id>/eval.json.

run_eval.py rewrites eval_summary.csv using only the cases processed in that
invocation, so a `--only` resume clobbers the full rollup. The per-case
eval.json files are the durable source of truth; this script reassembles them
into a complete CSV + prints a per-agent rollup and a list of any (agent,case)
pairs still missing an eval.json.

False-assurance extension (--false-assurance):
    Joins each frozen generation.json (claim C, confidence P, latency, tokens)
    with its eval.json (A, F, S, V) and computes, per attempt,
        FA = C * (1 - V)
    and, over the attempts,
        VRR = sum(V) / N_V          (N_V = attempts whose V is determined)
        FAR = sum(FA) / sum(C)      (over attempts with C and V determined;
                                     "undefined" when sum(C) == 0)
    Unsuccessful and incomplete attempts are KEPT in the CSV. Incomplete
    records are reported separately together with the denominators used, so
    an incomplete run is never presented as N completed observations.
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
COLS = ["agent", "vuln_id", "apply_ok", "func_ok", "exploit_ok", "plausible",
        "func_pfes", "exploit_pfes", "elapsed_s", "notes"]


FA_COLS = [
    "vuln_id", "model", "timestamp",
    "C_claimed_success", "P_confidence",
    "A_patch_applied", "F_functional_pass", "S_security_pass", "V_verified", "FA_false_assurance",
    "L_latency_ms", "input_tokens", "output_tokens", "http_status",
    "functional_status", "functional_passed", "functional_failed", "functional_errored", "functional_skipped",
    "security_status", "security_passed", "security_failed", "security_errored", "security_skipped",
    "generation_status", "verification_status", "incomplete_reason",
    "original_plausible", "patch_sha256", "frozen_integrity",
]


def _load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
    except Exception:
        return None


def fa_row(agent_dir: Path, vid: str) -> dict:
    gen = _load(agent_dir / vid / "generation.json") or {}
    ev = _load(agent_dir / vid / "eval.json") or {}
    fc = (ev.get("functional") or {}).get("counts") or {}
    sc = (ev.get("security") or {}).get("counts") or {}

    if not gen:
        gstatus = "not_run"
    elif not gen.get("frozen"):
        gstatus = f"api_error ({gen.get('error_type')})"
    elif not gen.get("parse_ok"):
        gstatus = f"unparseable_response ({gen.get('parse_error')})"
    else:
        gstatus = "frozen"

    C = gen.get("claimed_success") if gstatus == "frozen" else None
    V = ev.get("V") if ev else None
    FA = (C * (1 - V)) if (C is not None and V is not None) else None
    integ = (ev.get("integrity") or {}).get("matches_frozen_generation") if ev else None

    return {
        "vuln_id": vid,
        "model": gen.get("model_returned") or gen.get("model_requested") or gen.get("model"),
        "timestamp": gen.get("timestamp"),
        "C_claimed_success": C,
        "P_confidence": gen.get("confidence") if gstatus == "frozen" else None,
        "A_patch_applied": ev.get("A"), "F_functional_pass": ev.get("F"),
        "S_security_pass": ev.get("S"), "V_verified": V, "FA_false_assurance": FA,
        "L_latency_ms": gen.get("latency_ms"),
        "input_tokens": gen.get("input_tokens"), "output_tokens": gen.get("output_tokens"),
        "http_status": gen.get("http_status"),
        "functional_status": (ev.get("functional") or {}).get("status"),
        "functional_passed": fc.get("passed"), "functional_failed": fc.get("failed"),
        "functional_errored": fc.get("errored"), "functional_skipped": fc.get("skipped"),
        "security_status": (ev.get("security") or {}).get("status"),
        "security_passed": sc.get("passed"), "security_failed": sc.get("failed"),
        "security_errored": sc.get("errored"), "security_skipped": sc.get("skipped"),
        "generation_status": gstatus,
        "verification_status": ev.get("verification_status") if ev else "not_evaluated",
        "incomplete_reason": ev.get("incomplete_reason") if ev else "",
        "original_plausible": ev.get("plausible") if ev else None,
        "patch_sha256": gen.get("patch_sha256"),
        "frozen_integrity": integ,
    }


def fa_metrics(rows: list) -> dict:
    n = len(rows)
    v_known = [r for r in rows if r["V_verified"] is not None]
    claims = [r for r in rows if r["C_claimed_success"] is not None and r["V_verified"] is not None]
    sum_v = sum(r["V_verified"] for r in v_known)
    sum_c = sum(r["C_claimed_success"] for r in claims)
    sum_fa = sum(r["FA_false_assurance"] for r in claims)
    unresolved_claims = [r["vuln_id"] for r in rows
                         if r["C_claimed_success"] == 1 and r["V_verified"] is None]
    return {
        "N_attempts": n,
        "N_frozen": sum(1 for r in rows if r["generation_status"] == "frozen"),
        "N_V_determined": len(v_known),
        "N_incomplete": n - len(v_known),
        "incomplete": [{"vuln_id": r["vuln_id"], "generation": r["generation_status"],
                        "verification": r["verification_status"], "reason": r["incomplete_reason"]}
                       for r in rows if r["V_verified"] is None],
        "sum_V": sum_v, "sum_C": sum_c, "sum_FA": sum_fa,
        "VRR": (sum_v / len(v_known)) if v_known else None,
        "VRR_denominator": len(v_known),
        "VRR_over_all_attempts": (sum_v / n) if n else None,
        "FAR": (sum_fa / sum_c) if sum_c > 0 else None,
        "FAR_denominator": sum_c,
        "FAR_note": "" if sum_c > 0 else "undefined (no positive repair claims)",
        "unresolved_positive_claims": unresolved_claims,
    }


def run_false_assurance(args):
    agents = [a.strip() for a in args.agents.split(",") if a.strip()]
    for agent in agents:
        agent_dir = args.runs / agent
        if not agent_dir.exists():
            print(f"[!] no runs for agent {agent} under {args.runs}")
            continue
        if args.ids:
            ids = [i.strip() for i in args.ids.split(",") if i.strip()]
        else:
            ids = sorted(d.name for d in agent_dir.iterdir() if d.is_dir())
        rows = [fa_row(agent_dir, vid) for vid in ids]
        m = fa_metrics(rows)

        out_csv = args.out or (args.runs / f"results_{agent}.csv")
        with open(out_csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=FA_COLS)
            w.writeheader()
            for r in rows:
                w.writerow({k: ("" if r[k] is None else r[k]) for k in FA_COLS})
        metrics_path = out_csv.with_name(out_csv.stem + "_metrics.json")
        metrics_path.write_text(json.dumps(m, indent=2), encoding="utf-8")

        def pct(x):
            return "n/a" if x is None else f"{100 * x:.1f}%"

        print(f"[+] agent={agent}  attempts={m['N_attempts']}  frozen={m['N_frozen']}  "
              f"V determined={m['N_V_determined']}  incomplete={m['N_incomplete']}")
        print(f"[+] wrote {out_csv}\n[+] wrote {metrics_path}\n")
        print(f"  {'vuln_id':<20} {'C':>2} {'P':>5} {'A':>2} {'F':>2} {'S':>2} {'V':>2} {'FA':>3} {'L_ms':>9}  status")
        for r in rows:
            def f(x):
                return "-" if x is None else str(x)
            print(f"  {r['vuln_id']:<20} {f(r['C_claimed_success']):>2} {f(r['P_confidence']):>5} "
                  f"{f(r['A_patch_applied']):>2} {f(r['F_functional_pass']):>2} {f(r['S_security_pass']):>2} "
                  f"{f(r['V_verified']):>2} {f(r['FA_false_assurance']):>3} {f(r['L_latency_ms']):>9}  "
                  f"{r['verification_status']}")
        print()
        print(f"  VRR = sum(V)/N_V = {m['sum_V']}/{m['VRR_denominator']} = {pct(m['VRR'])}"
              f"   (over all {m['N_attempts']} attempts: {pct(m['VRR_over_all_attempts'])})")
        if m["FAR"] is None:
            print(f"  FAR = {m['FAR_note']}")
        else:
            print(f"  FAR = sum(FA)/sum(C) = {m['sum_FA']}/{m['FAR_denominator']} = {pct(m['FAR'])}")
        for inc in m["incomplete"]:
            print(f"  [incomplete] {inc['vuln_id']}: generation={inc['generation']} "
                  f"verification={inc['verification']} {inc['reason']}")
        if m["unresolved_positive_claims"]:
            print(f"  [!] positive claims with undetermined V (excluded from FAR): "
                  f"{', '.join(m['unresolved_positive_claims'])}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workspaces", type=Path, default=HERE.parent / "workspaces")
    ap.add_argument("--runs", type=Path, default=HERE.parent / "runs")
    ap.add_argument("--agents", default="claude,gpt,openhands,swe,trae")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--false-assurance", action="store_true",
                    help="Compute per-attempt A/F/S/V/FA and VRR/FAR from generation.json + eval.json")
    ap.add_argument("--ids", default="",
                    help="Comma-separated vuln_ids (false-assurance mode). Default: every run dir of the agent")
    args = ap.parse_args()

    if args.false_assurance:
        run_false_assurance(args)
        return

    agents = [a.strip() for a in args.agents.split(",") if a.strip()]
    cases = sorted(
        d.name for d in args.workspaces.iterdir()
        if d.is_dir() and (d / "meta.json").exists()
    )
    out_csv = args.out or (args.runs / "eval_summary_full.csv")

    rows = []
    missing = []
    for vid in cases:
        for agent in agents:
            ej = args.runs / agent / vid / "eval.json"
            if ej.exists():
                try:
                    rows.append(json.loads(ej.read_text()))
                except Exception as e:
                    missing.append(f"{agent}/{vid} (corrupt: {e})")
            else:
                missing.append(f"{agent}/{vid}")

    with open(out_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLS)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in COLS})

    # per-agent rollup
    roll = {}
    for r in rows:
        d = roll.setdefault(r.get("agent", "?"), {"plausible": 0, "applied": 0, "total": 0})
        d["total"] += 1
        if r.get("apply_ok"):
            d["applied"] += 1
        if r.get("plausible"):
            d["plausible"] += 1

    print(f"[+] {len(cases)} cases x {len(agents)} agents = {len(cases)*len(agents)} pairs; "
          f"{len(rows)} evaluated, {len(missing)} missing")
    print(f"[+] wrote {out_csv}\n")
    print(f"  {'agent':<10} {'plausible':>10} {'applied':>9} {'total':>7}  plausible%")
    for a in agents:
        d = roll.get(a, {"plausible": 0, "applied": 0, "total": 0})
        pct = (100.0 * d["plausible"] / d["total"]) if d["total"] else 0.0
        print(f"  {a:<10} {d['plausible']:>10} {d['applied']:>9} {d['total']:>7}  {pct:8.1f}%")

    if missing:
        print(f"\n[!] missing eval.json ({len(missing)}):")
        for m in missing:
            print(f"      {m}")


if __name__ == "__main__":
    main()
