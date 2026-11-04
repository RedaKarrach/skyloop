"""Offline test of the red orchestrator, in dry-run (no AWS calls, no attacks run).

Verifies: replay runs the fixed sequence; explore follows the planner; the
allowlist is enforced; and every step is logged to the CSV. Run:

    python3 attacks/test_red.py
"""
import os
import sys
import tempfile

# Configure the module BEFORE importing it (it reads these at import time).
os.environ["SKYLOOP_DRY_RUN"] = "1"
os.environ["TARGET_ACCOUNT_ID"] = "111122223333"
_CSV = os.path.join(tempfile.gettempdir(), "skyloop_test_attacks.csv")
if os.path.exists(_CSV):
    os.remove(_CSV)
os.environ["SKYLOOP_ATTACKS_CSV"] = _CSV

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from attacks import red_orchestrator as red  # noqa: E402
from ai import client  # noqa: E402


def test_replay_logs_each_step():
    rows = red.replay(["s1_recon", "s1_download", "s1_get_secret"], run_label="baseline")
    assert [t for t, _ in rows] == ["s1_recon", "s1_download", "s1_get_secret"]
    assert all(r.get("dry_run") for _, r in rows)
    with open(_CSV, encoding="utf-8") as fh:
        assert sum(1 for _ in fh) == 4  # header + 3 steps


def test_allowlist_enforced():
    try:
        red._execute("rm_minus_rf_everything")
    except ValueError:
        return
    raise AssertionError("off-allowlist technique was not rejected")


def test_explore_follows_planner():
    # Drive the planner: recon, then secret, then stop. Never names an off-list technique.
    script = [
        {"technique": "s1_recon", "why": "enumerate", "done": False},
        {"technique": "s1_get_secret", "why": "grab the secret", "done": False},
        {"technique": None, "why": "goal met", "done": True},
    ]
    calls = {"i": 0}

    def fake_plan(model, system, payload, **kw):
        out = script[calls["i"]]
        calls["i"] += 1
        return out

    client.ask_json = fake_plan  # monkeypatch the planner call
    rows = red.explore(goal="read the DB secret", max_steps=8, run_label="explore")
    assert [t for t, _ in rows] == ["s1_recon", "s1_get_secret"]


if __name__ == "__main__":
    test_replay_logs_each_step()
    test_allowlist_enforced()
    test_explore_follows_planner()
    print("red orchestrator OK (dry-run, allowlist enforced, CSV written)")
