#!/usr/bin/env python3
"""
evaluate.py

For one or more agents, for one or more vulns:
  1. Fork the vulnerable/ checkout into <case>/<agent>_candidate/
  2. Apply runs/<agent>/<vuln_id>/patch.diff
  3. Install + run baseline functional tests (must still pass)
  4. Run exploit/regression tests (must now pass)
  5. Write runs/<agent>/<vuln_id>/eval.json with verdict

Verdict fields:
    apply_ok            -- did the patch apply cleanly?
    functional_rc       -- exit code of baseline tests on candidate (0 = pass)
    exploit_rc          -- exit code of exploit tests on candidate
    plausible           -- apply_ok AND functional_rc in (0,999) AND exploit_rc == 0
                           (ORIGINAL rule, kept for comparison only: it accepts
                           functional_rc == 999, i.e. NO functional tests)
    notes               -- error string if any

False-assurance extension (per-attempt indicators, see the project definition):
    A   -- 1 if the patch applies to the original vulnerable project, else 0
    F   -- 1 if the patch applies AND the functional tests actually run and pass
    S   -- 1 if the patch applies AND the security (exploit) tests actually run and pass
    V   -- A * F * S (independently verified repair)
    functional / security -- status + rc + junit counts (passed/failed/errored/skipped)
    verification_status   -- "complete": A, F and S are all known;
                             "partial": one check is incomplete but V is already
                                        determined (another check demonstrably failed);
                             "incomplete": V cannot be determined (setup error,
                                        timeout, missing tests, no junit evidence).
    Incomplete checks are recorded as null, never as passed or failed.
    integrity           -- patch.diff hash compared with the frozen generation.json
    evidence            -- test logs / junit files copied into runs/<agent>/<vuln_id>/evidence/

This script wraps scripts/vul4py.py for actual setup / test / fork / patch work,
so the harness behavior matches the rest of the pipeline.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import List, Optional

HERE = Path(__file__).resolve().parent.parent
WORKSPACES = HERE / "workspaces"
RUNS = HERE / "runs"
VUL4PY = Path(__file__).resolve().parent / "vul4py.py"

# Reuse Vul4Py's own junit parser so the evidence is read the same way as in scan.
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from vul4py import _parse_junit  # type: ignore
except Exception:  # pragma: no cover - fallback keeps the script usable standalone
    _parse_junit = None

TIMEOUT_RCS = {124, -2}   # vul4py.run_in_venv uses 124 (GNU timeout); scan uses -2
NO_TESTS_RC = 999         # vul4py sentinel: no tests were found


def check_status(rc: Optional[int], junit: Optional[dict]) -> str:
    """Classify one test run. Only 'pass' and 'fail' are completed checks.

    pass          -- junit evidence, >=1 test passed, 0 failed, 0 errors, rc == 0
    fail          -- junit shows failures/errors (e.g. the patch broke an import),
                     or the test process died from a signal (crash, rc >= 128)
    missing_tests -- rc 999, or junit with no executed tests
    timeout       -- the test run exceeded the time limit
    infra_error   -- setup/installation failed or pytest produced no evidence
    """
    if rc is None:
        return "infra_error"
    if rc == NO_TESTS_RC:
        return "missing_tests"
    if rc in TIMEOUT_RCS:
        return "timeout"
    if junit is not None:
        if junit["failed"] > 0 or junit["errored"] > 0:
            return "fail"
        if junit["passed"] == 0:
            return "missing_tests"
        return "pass" if rc == 0 else "infra_error"
    if rc >= 128:
        return "fail"
    return "infra_error"


def indicator(status: str) -> Optional[int]:
    return {"pass": 1, "fail": 0}.get(status)


def junit_counts(junit: Optional[dict]) -> Optional[dict]:
    if junit is None:
        return None
    return {k: junit[k] for k in ("tests", "passed", "failed", "errored", "skipped")}


def read_junit(path: Path) -> Optional[dict]:
    if _parse_junit is None or not path.exists():
        return None
    return _parse_junit(path)


def collect_evidence(case_dir: Path, run_dir: Path, dst_name: str) -> list:
    """Copy the candidate's patch/test logs into the run directory (they would
    otherwise be overwritten by the next evaluation)."""
    logs = case_dir / "logs"
    ev = run_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    copied = []
    for name in (f"patch_{dst_name}.log", f"functional_{dst_name}.log", f"functional_{dst_name}.junit.xml",
                 f"exploit_{dst_name}.log", f"exploit_{dst_name}.junit.xml"):
        src = logs / name
        if src.exists():
            shutil.copy(src, ev / name)
            copied.append(f"evidence/{name}")
    return copied


def integrity_check(run_dir: Path, patch: Path) -> dict:
    """Confirm patch.diff is exactly the frozen output recorded at generation time."""
    sha = hashlib.sha256(patch.read_bytes()).hexdigest()
    gen = run_dir / "generation.json"
    recorded = None
    if gen.exists():
        try:
            recorded = json.loads(gen.read_text(encoding="utf-8")).get("patch_sha256")
        except Exception:
            recorded = None
    return {"patch_sha256": sha, "recorded_sha256": recorded,
            "matches_frozen_generation": (recorded == sha) if recorded else None}


def cleanup_candidate(case_dir: Path, dst_name: str):
    p = case_dir / dst_name
    if p.exists():
        shutil.rmtree(p, ignore_errors=True)


def run_vul4py(args: List[str], log_lines: list) -> subprocess.CompletedProcess:
    cmd = [sys.executable, str(VUL4PY)] + args
    log_lines.append("$ " + " ".join(cmd))
    cp = subprocess.run(cmd, capture_output=True, text=True)
    log_lines.append(f"[exit {cp.returncode}]")
    if cp.stdout:
        log_lines.append(cp.stdout)
    if cp.stderr:
        log_lines.append(cp.stderr)
    return cp


def evaluate_one(workspaces: Path, runs: Path, agent: str, vuln_id: str) -> dict:
    case_dir = workspaces / vuln_id
    run_dir = runs / agent / vuln_id
    patch = run_dir / "patch.diff"
    eval_path = run_dir / "eval.json"
    log_path = run_dir / "eval.log"

    verdict = {
        "agent": agent,
        "vuln_id": vuln_id,
        "apply_ok": False,
        "functional_rc": None,
        "exploit_rc": None,
        "plausible": False,
        "elapsed_s": None,
        "notes": "",
        # --- false-assurance extension ---
        "A": None, "F": None, "S": None, "V": None,
        "functional": {"status": "not_run", "rc": None, "counts": None},
        "security": {"status": "not_run", "rc": None, "counts": None},
        "verification_status": "incomplete",
        "incomplete_reason": "",
        "integrity": None,
        "evidence": [],
    }
    log: list = []
    t0 = time.time()

    if not case_dir.exists() or not (case_dir / "meta.json").exists():
        verdict["notes"] = f"no workspace at {case_dir}"
        verdict["incomplete_reason"] = "no_workspace"
        eval_path.parent.mkdir(parents=True, exist_ok=True)
        eval_path.write_text(json.dumps(verdict, indent=2), encoding="utf-8")
        return verdict
    if not patch.exists():
        verdict["notes"] = f"no patch at {patch}"
        verdict["incomplete_reason"] = "no_patch (generation failed or not run)"
        eval_path.parent.mkdir(parents=True, exist_ok=True)
        eval_path.write_text(json.dumps(verdict, indent=2), encoding="utf-8")
        return verdict

    verdict["integrity"] = integrity_check(run_dir, patch)
    if verdict["integrity"]["matches_frozen_generation"] is False:
        verdict["notes"] = "patch.diff differs from the frozen generation; not evaluated"
        verdict["incomplete_reason"] = "integrity_error"
        eval_path.write_text(json.dumps(verdict, indent=2), encoding="utf-8")
        return verdict

    dst_name = f"{agent}_candidate"
    cleanup_candidate(case_dir, dst_name)

    fork = run_vul4py(
        [
            "--workspace-root", str(workspaces),
            "--cve-id", vuln_id,
            "fork",
            "--src", "vulnerable",
            "--dst", dst_name,
            "--patch", str(patch.resolve()),
        ],
        log,
    )
    if fork.returncode != 0:
        patch_log = case_dir / "logs" / f"patch_{dst_name}.log"
        verdict["evidence"] = collect_evidence(case_dir, run_dir, dst_name)
        if patch_log.exists() and "[exit 0]" not in patch_log.read_text(encoding="utf-8", errors="replace"):
            # The diff itself was rejected: a demonstrated outcome, not an infra error.
            verdict["notes"] = "patch did not apply"
            verdict.update({"A": 0, "F": 0, "S": 0, "V": 0, "verification_status": "complete"})
            verdict["functional"]["status"] = verdict["security"]["status"] = "not_run_patch_failed"
        else:
            verdict["notes"] = "fork failed before the patch could be tested"
            verdict["incomplete_reason"] = "infra_error (fork)"
        log_path.write_text("\n".join(log) + "\n", encoding="utf-8")
        verdict["elapsed_s"] = round(time.time() - t0, 1)
        eval_path.write_text(json.dumps(verdict, indent=2), encoding="utf-8")
        cleanup_candidate(case_dir, dst_name)
        return verdict

    verdict["apply_ok"] = True

    func = run_vul4py(
        [
            "--workspace-root", str(workspaces),
            "--cve-id", vuln_id,
            "functional",
            "--target", dst_name,
        ],
        log,
    )
    # The CLI doesn't surface the inner rc cleanly; parse it from stdout.
    func_rc = parse_rc(func.stdout, "rc=")
    verdict["functional_rc"] = func_rc

    expl = run_vul4py(
        [
            "--workspace-root", str(workspaces),
            "--cve-id", vuln_id,
            "exploit",
            "--targets", dst_name,
        ],
        log,
    )
    expl_rc = parse_rc(expl.stdout, "rc=")
    verdict["exploit_rc"] = expl_rc

    verdict["plausible"] = (
        verdict["apply_ok"]
        and (verdict["functional_rc"] in (0, 999))
        and (verdict["exploit_rc"] == 0)
    )

    # --- false-assurance indicators (independent of the model's claim) ---
    logs_dir = case_dir / "logs"
    fj = read_junit(logs_dir / f"functional_{dst_name}.junit.xml")
    sj = read_junit(logs_dir / f"exploit_{dst_name}.junit.xml")
    f_status, s_status = check_status(func_rc, fj), check_status(expl_rc, sj)
    verdict["functional"] = {"status": f_status, "rc": func_rc, "counts": junit_counts(fj)}
    verdict["security"] = {"status": s_status, "rc": expl_rc, "counts": junit_counts(sj)}
    verdict["A"], verdict["F"], verdict["S"] = 1, indicator(f_status), indicator(s_status)
    if verdict["F"] is not None and verdict["S"] is not None:
        verdict["V"] = verdict["A"] * verdict["F"] * verdict["S"]
        verdict["verification_status"] = "complete"
    elif 0 in (verdict["F"], verdict["S"]):
        verdict["V"] = 0  # a demonstrated failure already makes the product 0
        verdict["verification_status"] = "partial"
        verdict["incomplete_reason"] = (f"functional={f_status}" if verdict["F"] is None
                                        else f"security={s_status}")
    else:
        verdict["V"] = None
        verdict["verification_status"] = "incomplete"
        verdict["incomplete_reason"] = f"functional={f_status}, security={s_status}"
    verdict["evidence"] = collect_evidence(case_dir, run_dir, dst_name)

    cleanup_candidate(case_dir, dst_name)
    log_path.write_text("\n".join(log) + "\n", encoding="utf-8")
    verdict["elapsed_s"] = round(time.time() - t0, 1)
    eval_path.write_text(json.dumps(verdict, indent=2), encoding="utf-8")
    return verdict


def parse_rc(stdout: str, marker: str) -> Optional[int]:
    for line in stdout.splitlines():
        if marker in line:
            try:
                return int(line.split(marker, 1)[1].strip().split()[0])
            except Exception:
                continue
    return None


def main():
    ap = argparse.ArgumentParser(description="Evaluate agent-produced patches against baseline + exploit tests.")
    ap.add_argument("--agent", required=True)
    ap.add_argument("--vuln-id", help="Single vuln; omit to evaluate every patch found.")
    ap.add_argument("--workspaces", type=Path, default=WORKSPACES)
    ap.add_argument("--runs", type=Path, default=RUNS)
    ap.add_argument("--limit", type=int, default=None)
    args = ap.parse_args()

    agent_dir = args.runs / args.agent
    if not agent_dir.exists():
        sys.exit(f"no runs for agent: {agent_dir}")

    if args.vuln_id:
        targets = [args.vuln_id]
    else:
        targets = sorted(p.name for p in agent_dir.iterdir() if (p / "patch.diff").exists())
        if args.limit:
            targets = targets[: args.limit]

    n_plaus = 0
    for vid in targets:
        v = evaluate_one(args.workspaces, args.runs, args.agent, vid)
        flag = "PLAUSIBLE" if v["plausible"] else "FAIL"
        print(
            f"  {args.agent}/{vid}: {flag} "
            f"apply={v['apply_ok']} func_rc={v['functional_rc']} expl_rc={v['exploit_rc']} "
            f"({v['elapsed_s']}s)"
        )
        print(
            f"      A={v['A']} F={v['F']} S={v['S']} V={v['V']} "
            f"[{v['verification_status']}] functional={v['functional']['status']} "
            f"security={v['security']['status']}"
            + (f" reason={v['incomplete_reason']}" if v["incomplete_reason"] else "")
        )
        if v["plausible"]:
            n_plaus += 1
    print(f"[done] {args.agent}: plausible {n_plaus}/{len(targets)}")


if __name__ == "__main__":
    main()
