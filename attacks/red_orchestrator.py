#!/usr/bin/env python3
"""SkyLoop red-team orchestrator (AUTHORISED LAB USE ONLY).

This agent does NOT discover or write attacks. It only SEQUENCES a fixed allowlist
of already-built, authorised techniques (the team's own S1/S2/S3 scripts and
selected Stratus Red Team detonations) against the team's OWN AWS account, to
validate detection and response.

Two modes:
  - explore : the planner agent picks the next technique from the allowlist
              (for the "autonomous attacker" demo).
  - replay  : a fixed, recorded sequence runs identically every time
              (use this for every measurement run so baseline == final conditions).

Guardrails: hard allowlist, target-account check, dry-run default, stop file,
and every step logged to attacks.csv with a UTC timestamp.

Env: TARGET_ACCOUNT_ID (required, your own), ANALYST_MODEL, ANTHROPIC_API_KEY,
     SKYLOOP_DRY_RUN (default "1"), SKYLOOP_STOP_FILE (default ./STOP).
"""
import csv
import datetime as dt
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "soc"))
from ai import client, prompts  # noqa: E402

CSV_PATH = os.environ.get("SKYLOOP_ATTACKS_CSV", "attacks/attacks.csv")
STOP_FILE = os.environ.get("SKYLOOP_STOP_FILE", "STOP")
DRY_RUN = os.environ.get("SKYLOOP_DRY_RUN", "1") == "1"
PLANNER_MODEL = os.environ.get("ANALYST_MODEL", "set-ANALYST_MODEL-env-var")


def _run_script(path, technique):
    """Execute one authorised lab script. In dry-run, only print what would run."""
    if DRY_RUN:
        return {"technique": technique, "dry_run": True, "cmd": path}
    proc = subprocess.run(["bash", path], capture_output=True, text=True, timeout=300)
    return {
        "technique": technique,
        "returncode": proc.returncode,
        "stdout_tail": proc.stdout[-500:],
        "stderr_tail": proc.stderr[-300:],
    }


# The fixed allowlist. Each entry maps a technique name to the authorised script
# that performs it. Replace the paths with your real S1/S2/S3 scripts; Stratus
# entries call the stratus binary with a FIXED technique id.
def _stratus(technique_id):
    def run():
        if DRY_RUN:
            return {"dry_run": True, "cmd": f"stratus detonate {technique_id} --cleanup"}
        proc = subprocess.run(
            ["stratus", "detonate", technique_id, "--cleanup"],
            capture_output=True, text=True, timeout=600,
        )
        return {"returncode": proc.returncode, "stdout_tail": proc.stdout[-500:]}
    return run


CATALOGUE = {
    "s1_recon":        lambda: _run_script("attacks/s1_recon.sh", "s1_recon"),
    "s1_download":     lambda: _run_script("attacks/s1_download.sh", "s1_download"),
    "s1_get_secret":   lambda: _run_script("attacks/s1_get_secret.sh", "s1_get_secret"),
    "s2_steal_creds":  lambda: _run_script("attacks/s2_steal_creds.sh", "s2_steal_creds"),
    "s2_use_outside":  lambda: _run_script("attacks/s2_use_outside.sh", "s2_use_outside"),
    "s3_stop_trail":   _stratus("aws.defense-evasion.cloudtrail-stop"),
    "s3_open_bucket":  _stratus("aws.exfiltration.s3-backdoor-bucket-policy"),
}
ALLOWLIST = set(CATALOGUE)


def _now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check_target():
    want = os.environ.get("TARGET_ACCOUNT_ID")
    if not want:
        raise SystemExit("TARGET_ACCOUNT_ID not set; refusing to run.")
    if DRY_RUN:
        return  # no AWS call needed in dry-run
    import boto3
    have = boto3.client("sts").get_caller_identity()["Account"]
    if have != want:
        raise SystemExit(f"Account {have} != TARGET_ACCOUNT_ID {want}; refusing to run.")


def _stopped():
    return os.path.exists(STOP_FILE)


def _log(run_label, step, technique, result):
    new = not os.path.exists(CSV_PATH)
    os.makedirs(os.path.dirname(CSV_PATH) or ".", exist_ok=True)
    with open(CSV_PATH, "a", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        if new:
            w.writerow(["run", "step", "technique", "time_utc", "dry_run"])
        w.writerow([run_label, step, technique, _now(), DRY_RUN])


def _execute(technique):
    if technique not in ALLOWLIST:
        raise ValueError(f"technique {technique!r} is not in the allowlist")
    return CATALOGUE[technique]()


def replay(sequence, run_label="final"):
    """Run a fixed, recorded list of techniques, in order. Used for measurement."""
    _check_target()
    results = []
    for i, technique in enumerate(sequence, start=1):
        if _stopped():
            break
        res = _execute(technique)
        _log(run_label, f"{run_label}.{i}", technique, res)
        results.append((technique, res))
    return results


def explore(goal, max_steps=8, run_label="explore"):
    """Let the planner choose the next allowlisted technique, step by step."""
    _check_target()
    done, results = [], []
    for i in range(1, max_steps + 1):
        if _stopped():
            break
        plan = client.ask_json(
            PLANNER_MODEL, prompts.RED_PLANNER_SYS,
            {"goal": goal, "allowed": sorted(ALLOWLIST), "done": done},
        )
        if plan.get("done") or not plan.get("technique"):
            break
        technique = plan["technique"]
        res = _execute(technique)          # raises if the model named something off-list
        _log(run_label, f"{run_label}.{i}", technique, res)
        done.append({"technique": technique, "result": res, "why": plan.get("why")})
        results.append((technique, res))
    return results


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "replay"
    if mode == "replay":
        print(replay(["s1_recon", "s1_download", "s1_get_secret"], run_label="baseline"))
    elif mode == "explore":
        print(explore(goal="read a customer's captures and the DB secret"))
    else:
        print("usage: red_orchestrator.py [replay|explore]", file=sys.stderr)
