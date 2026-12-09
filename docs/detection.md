# Detection with Wazuh

[Back to the README](../README.md)

## Why Wazuh

On AWS the obvious threat-detection service is Amazon GuardDuty, but it is not part of the free plan. I needed a free SIEM (a tool that collects logs from everywhere and turns them into alerts) that can read AWS logs. Wazuh fits:

- open source, runs in Docker on a laptop;
- reads CloudTrail files straight from S3 with its AWS module;
- has an agent to collect a server's logs;
- rules are plain XML that I can write myself;
- has a built-in MITRE ATT&CK view.

## Two log flows

| Flow | What it carries | What it reveals |
|---|---|---|
| **CloudTrail → S3 → Wazuh** | Every AWS API call: who (identity, access key), what (service, action), from where (source IP), and the error if it failed | What someone does with cloud credentials |
| **Agent on EC2 → Wazuh** | nginx access and error logs, and the app's own log lines from the Docker container logs | What someone does against the web app |

Some attacks only show in one flow. A command injection leaves almost nothing in CloudTrail but is obvious in the app logs; using stolen credentials from a laptop never touches the server's logs but is obvious in CloudTrail.

![CloudTrail events arriving in Wazuh: integration aws, region, event source, source IP](screenshots/wazuh-cloudtrail-events.jpg)

## Custom rules

Wazuh's default rules are generic. They don't know that this app's instance role should never list IAM users, or that importing a capture from `169.254.169.254` is an attack. So I wrote a ruleset for this environment. Every rule:

- is mapped to a MITRE ATT&CK technique, so alerts speak the common language of the field and show up in Wazuh's ATT&CK view;
- puts the **identity, access key and source IP** in its description, so the analyst sees who did it at a glance (attribution).

| Behaviour detected | ATT&CK | Source | Level |
|---|---|---|---|
| CloudTrail stopped, deleted or changed (`StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`) | T1562.008 | CloudTrail | 14 |
| New IAM access key created | T1098.001 | CloudTrail | 12 |
| DB secret read by anyone except the app server's role | T1555.006 | CloudTrail | 12 |
| Instance role credentials used for something the app never does (`GetCallerIdentity`, `ListBuckets`, `ListUsers`, `Describe*`...) | T1552.005, T1078.004 | CloudTrail | 13 |
| Any use of the CI key `ci-deployer` (no pipeline uses it in the lab) | T1078.004 | CloudTrail | 10 |
| Discovery burst from the CI key: 8+ List/Describe/Get calls in 5 minutes | T1580, T1087.004 | CloudTrail | 12 |
| Use of the leaked developer key, and the calls that follow | T1078.004 | CloudTrail | 10 and 12 |
| IAM privilege escalation attempt | T1548 | CloudTrail | critical |
| Brute force on `/login/`: 8+ failed logins in 2 minutes from one IP | T1110.001 | nginx access log | 10 |
| Capture ID enumeration (IDOR): 15+ `/captures/<id>/` requests in 1 minute from one IP | T1190 | nginx access log | 10 |
| Capture import to an internal address: metadata service, loopback, private ranges (SSRF) | T1190, T1552.005 | App log | 13 |
| Command injection in the capture export (RCE) | T1190, T1059 | nginx access log **and** app log | 12 and 13 |

The first rules use IDs 100110 to 100162; the leaked-key, privilege-escalation and RCE rules were added during the attack rounds, after seeing what the attacker actually did.

### One rule in full

The instance role has a short, known list of things it does: read and write its bucket, read the DB secret at boot. If its credentials call anything else, they were almost certainly stolen:

```xml
<rule id="100113" level="13">
  <if_sid>80200, 80202, 80203, 80250</if_sid>
  <field name="aws.source">cloudtrail</field>
  <field name="aws.userIdentity.arn">assumed-role/APP-INSTANCE-ROLE/</field>
  <field name="aws.eventName" type="pcre2">^(GetCallerIdentity|ListBuckets|ListSecrets|ListUsers|ListRoles|ListAttachedRolePolicies|ListRolePolicies|GetAccountAuthorizationDetails|GetBucketPolicy|GetBucketAcl|CreateAccessKey|CreateUser|RunInstances|Describe\w+)$</field>
  <description>Instance role credentials used for $(aws.eventName) from $(aws.sourceIPAddress): the application never does this, credentials likely stolen (IMDS)</description>
  <mitre>
    <id>T1552.005</id>
    <id>T1078.004</id>
  </mitre>
  <group>credential_access,</group>
</rule>
```

`GetCallerIdentity` is in the list on purpose: it is the first call almost every attacker makes with new credentials ("who am I?"), and the app never makes it.

### A trap in the default CloudTrail rules

Wazuh's default rule 80202 only fires for event names listed in its `aws-eventnames` list. `GetSecretValue`, `GetCallerIdentity`, `DeleteTrail`, `UpdateTrail`, `ListBuckets` and `ListSecrets` are not in it, so with the default ruleset those events stop at rule 80200, level 0: no alert at all. That is why every cloud rule above hangs off all the nodes an event can stop at (`80200, 80202, 80203, 80250`) instead of only 80202.

### Two levels for the same attack

The command injection is caught twice: once in the nginx access log (the request, with the attacker's real IP) and once in the app log (the command the app actually built). The first tells the analyst where it came from, the second proves the app ran it.

![RCE detected in the app log (level 13) and in the access log (level 12), mapped to T1190 and T1059](screenshots/detect-rce-two-sources.png)

## How the rules were tested

Before going live, each rule was checked against sample events with Wazuh's own test tool, `wazuh-logtest`, run inside the manager container:

- a file of labelled test cases (T01 to T17), each with the rule it should fire: CloudTrail tampering by `ci-deployer` and by an admin, a new access key, the secret read by `ci-deployer` (alert) and by the server role (no alert), role credentials used from outside, a discovery burst, eight failed logins, a successful login (no alert), fifteen `/captures/<id>/` requests, SSRF to the metadata service and to localhost, a normal import (no alert);
- a small script that pushes the same kind of events into the manager's analysis queue, as if a log collector had read them, to produce real alerts in the dashboard.

The "no alert" cases matter as much as the others: a rule that fires on the server's normal behaviour would bury the analyst.

Then came the real test: the pentest. After each round, what the attacker did was compared with what Wazuh showed, and the rules were fixed where a step was missed. That loop is the purple-team part of the project.

## ATT&CK view

Wazuh groups the alerts by tactic and technique. During the test period it showed the techniques of both scenarios, including exploitation of the public app (T1190), command execution (T1059), valid cloud accounts (T1078.004), cloud instance metadata (T1552.005) and additional cloud credentials (T1098.001). The view mixes Wazuh's default rules and the custom ones.

![MITRE ATT&CK view in Wazuh](screenshots/wazuh-mitre-coverage.jpg)
