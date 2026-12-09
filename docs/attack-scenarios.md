# Attack scenarios, end to end

[Back to the README](../README.md)

The attacks were run by my teammate from a Kali Linux machine, against our own AWS account only, from a closed list of techniques agreed in advance. He did not know the detection rules. After each round we compared what he did with what the SOC saw, and fixed the rules where a step was missed.

This page describes the chains at the level needed to understand the detection and response; it is not a how-to and does not give working exploit payloads.

The main scenario in one picture — code execution on the web app leads to stealing the instance role's credentials, which are then used against the AWS API and caught by rule 100113 (diagram labels in French):

![Cloud pivot through RCE and IMDSv2: attack path and detection](attack-path.png)

```mermaid
flowchart LR
    subgraph A["Scenario A: web chain"]
        direction TB
        a1["IDOR<br/>T1190"] --> a2["SSRF<br/>T1190"] --> a3["Command injection, RCE<br/>T1059"] --> a4["IMDSv2 credentials<br/>T1552.005"] --> a5["Role used from outside<br/>T1078.004"]
    end
    subgraph B["Scenario B: assumed breach"]
        direction TB
        b1["Leaked key used<br/>T1078.004"] --> b2["Recon: S3, IAM, EC2<br/>T1580, T1087.004"] --> b3["Privilege escalation attempt<br/>T1548"]
    end
    subgraph D["Detection (Wazuh)"]
        direction TB
        d1["Access log rules<br/>IDOR, RCE + attacker IP"]
        d2["App log rules<br/>SSRF, RCE"]
        d3["CloudTrail rules<br/>role misuse, watched key,<br/>discovery burst, privesc"]
    end
    subgraph R["Response"]
        direction TB
        r1["AI triage + correlation<br/>report for the analyst"]
        r2["EventBridge + Lambda<br/>keys disabled"]
    end
    a1 --> d1
    a2 --> d2
    a3 --> d1
    a3 --> d2
    a4 --> d1
    a5 --> d3
    b1 --> d3
    b2 --> d3
    b3 --> d3
    b1 --> r2
    D --> r1
```

## Techniques and ATT&CK

| Step | Technique | ATT&CK name |
|---|---|---|
| IDOR, SSRF, command injection | T1190 | Exploit Public-Facing Application |
| Commands run on the server | T1059 | Command and Scripting Interpreter |
| Instance role credentials stolen through IMDS | T1552.005 | Unsecured Credentials: Cloud Instance Metadata API |
| Valid cloud credentials used | T1078.004 | Valid Accounts: Cloud Accounts |
| Account recon | T1087.004, T1580 | Account Discovery: Cloud Account; Cloud Infrastructure Discovery |
| Extra access key created | T1098.001 | Account Manipulation: Additional Cloud Credentials |
| Privilege escalation attempt | T1548 | Abuse Elevation Control Mechanism |

## Scenario A: from an IDOR to the server's AWS credentials

The attacker starts as a normal user of one company in PacketNest. The vulnerable code is shown in [target-app.md](target-app.md).

### 1. Recon

A port scan, HTTP headers, a directory brute force and a web vulnerability scan (nmap, gobuster, nikto) map the app's pages: login, captures, import, export, API.

### 2. IDOR: other companies' data

The capture export takes a numeric ID and never checks the organisation, so incrementing the ID in the URL returns captures that belong to other organisations. Done by hand first, then with Burp Intruder.

**Detection:** the access-log rule for capture ID enumeration fires when one IP requests 15 or more capture IDs in a minute.

### 3. SSRF: the server fetches internal addresses

"Import from URL" downloads whatever URL it is given, so pointing it at `http://127.0.0.1/` makes the server send requests to internal addresses; a request to an attacker-controlled server confirmed it. On its own the SSRF cannot reach the credentials: IMDSv2 needs a PUT request for a token first, and the import only sends GET.

**Detection:** the app logs every import with its `source_url`. The SSRF rule (level 13) fires when the URL points at the metadata service, loopback or a private range.

### 4. Command injection: code runs on the server

The export's `format` parameter goes into a shell command, so a value such as `txt;id` runs `id` on the server. That is remote code execution.

**Detection, twice:** the access-log rule (level 12) sees the request with the attacker's IP, and the app-log rule (level 13) sees the command the app built.

![RCE detected in both the app log and the access log](screenshots/detect-rce-two-sources.png)

### 5. RCE + IMDSv2: the instance role's credentials

The GET-only SSRF could not complete the IMDSv2 token exchange, but the RCE can: from inside the server the attacker runs the normal two-step IMDSv2 flow (request a token, then read the role's credentials) and gets the instance role's temporary AWS keys. The hop limit of 2 (see [architecture.md](architecture.md#hardening)) is what lets code inside the container reach the metadata service.

![Temporary role credentials returned through the RCE (values blurred)](screenshots/attack-imds-credentials.png)

**Detection:** the injected request contains `169.254.169.254` in its URL, so the command-injection rule catches it as it goes out.

![The injection reaching the metadata service, and the SSRF to localhost, in Wazuh](screenshots/detect-imds-injection-and-ssrf.png)

### 6. Using the stolen role credentials

Used from the attacker's own machine, the stolen role credentials make AWS calls that come from an IP that is not the server's. The app never behaves like this, so a dedicated rule raises a critical alert: the credentials were almost certainly stolen (T1552.005, T1078.004).

## Scenario B: assumed breach from a leaked key

Here we assume an IAM access key already leaked, for example committed to a git repo, and watch what the defense sees. The attacker starts with the key and nothing else.

### 1. Identify the key

`aws sts get-caller-identity` confirms which identity the key belongs to.

### 2. Recon

The attacker lists S3 buckets (`aws s3 ls`), then IAM users and roles, then EC2 instances. Listing buckets is an early move because it shows both where the data is and where the logs are kept. This maps to T1580 and T1087.004.

### 3. Privilege escalation attempt

The attacker tries to widen the key's access (T1548).

![The leaked key's calls arriving in Wazuh through CloudTrail, with the attacker IP](screenshots/detect-leaked-key-cloudtrail.png)

**Detection:** every call made with the watched key fires the "watched key used" rule, the quick run of List/Describe/Get calls fires the discovery-burst rule, and the escalation attempt is rated critical. The AI correlation agent links these alerts by the same key and the same IP ([ai-agents.md](ai-agents.md)).

**Response:** during the response round the key is watched, so EventBridge fires on its use and the Lambda disables every key of that user. The attacker's next call gets `InvalidClientTokenId`.

![Attacker's view: the key no longer works](screenshots/response-attacker-view.png)

## The whole logic

Each **technique** leaves a **trace** in a log (CloudTrail, access log or app log). A custom **rule** turns the trace into an attributed alert. The **AI agents** link the alerts into a readable chain. When a cloud identity is compromised, the **automated response** contains it without waiting. The fast path (rule-based response) and the slow path (detection and analysis) work side by side: one acts quickly on a precise case, the other gives the whole picture.
