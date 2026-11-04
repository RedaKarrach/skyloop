#!/usr/bin/env python3
"""Wazuh custom-integration hook: run the 3-agent ensemble on each alert.

Wazuh calls an integration script with:
    argv[1] = path to a JSON file holding the alert
    argv[2] = the api_key from the <integration> config (we reuse it for recent-alert lookup; optional)
    argv[3] = the hook_url from the <integration> config (unused here)

Wire it up in ossec.conf, e.g.:

    <integration>
      <name>custom-skyloop-ai</name>
      <level>7</level>
      <alert_format>json</alert_format>
    </integration>

and place this file (or a wrapper named custom-skyloop-ai) in
/var/ossec/integrations/, executable, owned by wazuh.

Output: each verdict is appended to AI_OUTPUT_FILE as one JSON line. Point your
dashboard at that file, or extend send_to_thehive() below.

Environment needed: ANTHROPIC_API_KEY, ANALYST_MODEL, JUDGE_MODEL,
optionally AI_OUTPUT_FILE and APP_ELASTIC_IP.
"""
import json
import os
import sys

# Allow running both as a module and as a bare script from /var/ossec/integrations
try:
    from soc.ai.blue_agents import handle_alert
except ImportError:  # when dropped in as a standalone file
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from blue_agents import handle_alert  # type: ignore

AI_OUTPUT_FILE = os.environ.get("AI_OUTPUT_FILE", "/var/ossec/logs/skyloop-ai.jsonl")


def extract_alert(raw):
    """Pull the fields the agents need out of a full Wazuh alert object."""
    aws = (raw.get("data") or {}).get("aws") or {}
    rule = raw.get("rule") or {}
    return {
        "id": raw.get("id"),
        "timestamp": raw.get("timestamp"),
        "rule_id": rule.get("id"),
        "rule_level": rule.get("level"),
        "rule_description": rule.get("description"),
        "event_name": aws.get("eventName"),
        "event_source": aws.get("eventSource"),
        "source_ip": aws.get("sourceIPAddress"),
        "user_identity": aws.get("userIdentity"),
        "aws_region": aws.get("awsRegion"),
        "error_code": aws.get("errorCode"),
    }


def send_to_thehive(record):
    """Stub: implement your TheHive case creation here if you use it."""
    # Left as an exercise; the verdict already lands in AI_OUTPUT_FILE.
    return


def main():
    if len(sys.argv) < 2:
        print("usage: wazuh_integration.py <alert_file>", file=sys.stderr)
        sys.exit(1)
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        raw = json.load(fh)

    alert = extract_alert(raw)
    record = handle_alert(alert, recent_alerts=[])  # recent-alert lookup can be added

    with open(AI_OUTPUT_FILE, "a", encoding="utf-8") as out:
        out.write(json.dumps(record, ensure_ascii=False) + "\n")
    send_to_thehive(record)


if __name__ == "__main__":
    main()
