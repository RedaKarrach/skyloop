"""The 3-agent blue-team ensemble.

Agent 1 (triage) and Agent 2 (correlation) analyse an alert independently.
Agent 3 (decision) reads both and issues the final, human-facing verdict.

Nothing here takes a containment action: the agents advise. The rule-based
EventBridge + Lambda responder still performs the actual blocking.
"""
import os

from . import client
from . import prompts

ANALYST_MODEL = os.environ.get("ANALYST_MODEL", "set-ANALYST_MODEL-env-var")
JUDGE_MODEL = os.environ.get("JUDGE_MODEL", "set-JUDGE_MODEL-env-var")


def triage(alert):
    """Agent 1: first-pass triage of a single alert."""
    return client.ask_json(ANALYST_MODEL, prompts.TRIAGE_SYS, alert)


def correlate(alert, recent_alerts):
    """Agent 2: is this part of a chain? Does context change its weight?"""
    return client.ask_json(
        ANALYST_MODEL, prompts.CORRELATE_SYS,
        {"alert": alert, "recent": recent_alerts},
    )


def decide(alert, triage_out, correlation_out):
    """Agent 3: resolve the two analysts and issue the final decision."""
    return client.ask_json(
        JUDGE_MODEL, prompts.DECIDE_SYS,
        {"alert": alert, "triage": triage_out, "correlation": correlation_out},
    )


def handle_alert(alert, recent_alerts=None):
    """Run the full ensemble on one alert. Returns the combined record."""
    recent_alerts = recent_alerts or []
    a1 = triage(alert)
    a2 = correlate(alert, recent_alerts)
    verdict = decide(alert, a1, a2)
    return {
        "alert_id": alert.get("id") or alert.get("alert_id"),
        "triage": a1,
        "correlation": a2,
        "decision": verdict,
    }


def single_agent(alert):
    """Baseline for comparison: just Agent 1, so you can measure 1-agent vs 3-agent."""
    return triage(alert)
