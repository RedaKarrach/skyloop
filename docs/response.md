# Automated response: key quarantine

[Back to the README](../README.md)

Detecting an attack is not enough if the attacker keeps working while the analyst reads the alert. The response cuts off a compromised IAM key on its first use, with no human in the loop.

## How it works

```mermaid
sequenceDiagram
    autonumber
    participant A as Attacker
    participant AWS as AWS API
    participant EB as EventBridge
    participant L as Lambda key-quarantine
    participant IAM as IAM
    participant W as Wazuh + AI agents
    A->>AWS: call with a watched user's key
    AWS->>EB: "AWS API Call via CloudTrail" event (real time)
    EB->>L: rule matches the watched user
    L->>IAM: list the user's access keys
    L->>IAM: set every active key to Inactive
    L->>L: log user, key, trigger event, source IP, time
    AWS-->>W: same event later, through the CloudTrail files in S3
    W-->>W: alert, triage and correlation report for the analyst
    A->>AWS: next call with the same key
    AWS-->>A: InvalidClientTokenId
```

The same flow end to end, with the two tracks side by side — the real-time rule-based response, then the slower detection and analysis:

![Sequence: a leaked key, caught in real time and analysed](sequence-flow.png)

Two AWS services do the work, both in the free plan:

- **Amazon EventBridge** is an event bus. It receives every API call recorded by CloudTrail as it happens, and runs a target when a call matches a rule.
- **AWS Lambda** runs a small Python function on demand, with no server to manage.

The EventBridge rule matches any call made by an IAM user on the watched list:

```json
{
  "detail-type": ["AWS API Call via CloudTrail"],
  "detail": {
    "userIdentity": {
      "type": ["IAMUser"],
      "userName": ["<watched users>"]
    }
  }
}
```

The rule runs in the `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS` state. With plain `ENABLED`, EventBridge only delivers write calls, and an attacker's first calls are read-only (`GetCallerIdentity`, `List*`, `Describe*`). Without this setting the response would miss the whole recon phase.

## The Lambda

The whole function is short:

```python
def handler(event, context):
    detail = event.get("detail", {})
    identity = detail.get("userIdentity", {})
    user = identity.get("userName")

    record = {
        "response": "key_quarantine",
        "user": user,
        "key_used": identity.get("accessKeyId"),
        "trigger_event": f'{detail.get("eventSource")}:{detail.get("eventName")}',
        "source_ip": detail.get("sourceIPAddress"),
        "event_time": detail.get("eventTime"),
        "response_time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

    if identity.get("type") != "IAMUser" or user not in WATCHED_USERS:
        record["action"] = "ignored"
        print(json.dumps(record))
        return record

    disabled = []
    for key in iam.list_access_keys(UserName=user)["AccessKeyMetadata"]:
        if key["Status"] == "Active":
            iam.update_access_key(UserName=user, AccessKeyId=key["AccessKeyId"], Status="Inactive")
            disabled.append(key["AccessKeyId"])

    record["action"] = "keys_disabled" if disabled else "already_inactive"
    record["disabled_keys"] = disabled
    print(json.dumps(record))
    return record
```

Design choices:

| Choice | Why |
|---|---|
| **Rule-based, not AI** | The condition is simple and checkable (a watched identity just called the API) and the action is always the same. It is fast and predictable, and a model mistake can never trigger it. |
| **Every key of the user, not only the one used** | An attacker who got in may already have created a second key to stay in (T1098.001). That one goes too. |
| **Disable, never delete** | The response is reversible: after the investigation a key can be switched back on. |
| **Least privilege** | The function can only `iam:ListAccessKeys` and `iam:UpdateAccessKey` on the watched users, and write its own logs. It cannot touch any other identity. |
| **One JSON line per run** | The CloudWatch log is the proof of the response and the attribution: who, which key, which call, from which IP, when. |
| **Double-check inside the function** | Even if the EventBridge rule were too wide, the function ignores any user not on its list. |

## Modes

A Terraform variable switches the response on and off, so we could watch the attacker for longer during attack rounds and turn the response on for the response round:

| `auto_response_mode` | EventBridge rule | Watched users |
|---|---|---|
| `off` (default) | disabled | none |
| `test` | enabled | `response-test` only |
| `on` | enabled | `ci-deployer` and `response-test` |

When the assumed-breach user exists (`leaked_key_enabled = true`), it is added to the watched list.

```bash
terraform apply -var auto_response_mode=test
```

A plain `terraform apply` puts the mode back to `off` and switches the `ci-deployer` key back to Active, which is how the lab is reset after a round.

## Proof

From the attacker's side, the key simply stops working:

![The attacker's next call is refused: InvalidClientTokenId](screenshots/response-attacker-view.png)

From the defense side, on the `response-test` user: a first call succeeds, the key is now Inactive, the Lambda log has the full record (user, key, trigger event `sts:GetCallerIdentity`, source IP, action `keys_disabled`), and the next call with the same key is refused.

![Key inactive, Lambda log line, next call refused](screenshots/response-proof.png)

## Playbook

1. **Trigger:** a watched identity calls the AWS API; EventBridge gets the event.
2. **Contain:** the Lambda disables every active key of that user.
3. **Attribute:** the Lambda logs the user, the key, the triggering call, the source IP and the time.
4. **Inform:** in parallel, Wazuh raises the alert and the AI agents prepare a triage report.
5. **Close:** the analyst checks the incident, has the legitimate key rotated if needed, and closes the report.

## What it does not cover

Only IAM user access keys. Stolen **role** credentials (like the ones taken from the instance in scenario A) are temporary and cannot be disabled this way; revoking a role's active sessions or isolating the instance is not automated yet.
