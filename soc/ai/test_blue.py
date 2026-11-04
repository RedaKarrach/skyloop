"""Offline test of the blue 3-agent ensemble.

No API key and no `anthropic` package needed: we monkeypatch the one network
function (client.ask_raw) to return canned JSON per agent. Run:

    python3 soc/ai/test_blue.py
"""
import json
import os
import sys

_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.abspath(_ROOT))

from soc.ai import client, blue_agents  # noqa: E402

# A fake "stolen instance credentials used from outside" alert.
FAKE_ALERT = {
    "id": "1699900000.123",
    "rule_id": "100110",
    "rule_level": 13,
    "event_name": "GetSecretValue",
    "source_ip": "203.0.113.55",          # not the app's Elastic IP
    "user_identity": {"type": "AssumedRole",
                      "arn": "arn:aws:sts::111122223333:assumed-role/skyloop-app-role/i-0abc"},
}


def fake_ask_raw(model, system, user_content, **kw):
    """Return canned JSON depending on which agent's system prompt was passed."""
    if "tier-1 SOC analyst" in system:                    # Agent 1
        return json.dumps({
            "summary": "App role used from an external IP to read a secret",
            "attack_technique": "T1552.005", "tactic": "Credential Access",
            "severity": "high", "reasoning": "Role normally only calls from the EIP.",
            "possible_injection": False})
    if "correlation analyst" in system:                   # Agent 2
        return json.dumps({
            "part_of_chain": True, "chain_summary": "Instance creds stolen then reused",
            "linked_alert_ids": [], "severity": "critical",
            "reasoning": "External source IP for an instance role is a strong signal.",
            "possible_injection": False})
    if "SOC lead" in system:                              # Agent 3
        return json.dumps({
            "is_incident": True, "final_severity": "critical",
            "attack_technique": "T1552.005",
            "recommended_action": "Revoke the role session and quarantine the instance.",
            "disagreement": "Agent1 said high, Agent2 said critical; external IP decides.",
            "confidence": "high",
            "case_description": "Instance role skyloop-app-role used GetSecretValue from 203.0.113.55."})
    raise AssertionError("unexpected system prompt")


def main():
    client.ask_raw = fake_ask_raw  # monkeypatch the only network call
    record = blue_agents.handle_alert(FAKE_ALERT, recent_alerts=[])

    assert record["triage"]["severity"] == "high"
    assert record["correlation"]["part_of_chain"] is True
    assert record["decision"]["final_severity"] == "critical"
    assert record["decision"]["is_incident"] is True
    assert record["decision"]["disagreement"]           # the judge resolved a conflict

    print("blue ensemble OK")
    print(json.dumps(record["decision"], indent=2))


if __name__ == "__main__":
    main()
