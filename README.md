<p align="center"><img src="docs/assets/logo-wordmark.png" width="860" alt="SkyLoop: purple team on AWS"></p>

# SkyLoop

![project: PFA](https://img.shields.io/badge/project-PFA%20cybersecurity-0f766e)
![AWS](https://img.shields.io/badge/AWS-free%20plan-232f3e)
![Wazuh 4.14](https://img.shields.io/badge/Wazuh-4.14-3595f7)
![Terraform](https://img.shields.io/badge/Terraform-AWS%20provider%205-7b42bc)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-c0392b)

SkyLoop is my PFA (end-of-year university project) in cybersecurity: a purple-team lab on AWS. We built a realistic web app, deployed it on AWS with Terraform, attacked it, and built the defense that sees the attack, says who did it, and cuts the attacker off.

Everything runs at zero cost: AWS free plan, open-source tools, and the SOC on a laptop.

```
  build the target ──► attack it ──► detect it ──► attribute it ──► respond automatically
  PacketNest on AWS    web + cloud    Wazuh rules    identity, key,    EventBridge + Lambda
  (Terraform)          attack chains  (ATT&CK)       source IP         disables the key
```

## The idea in short

Small companies put their apps on AWS without a security team. In the cloud, the perimeter is not only the network any more, it is identity: one leaked access key or one over-privileged role is enough to take over an account.

Purple teaming means the attack side and the defense side work on the same target and share what they find. My teammate attacked; I built and defended. Each attack that got through made the detection better.

The question behind the project: **can a small team detect realistic cloud attacks and respond to them automatically, without paying for GuardDuty or a commercial SIEM?**

## What was built

| Layer | What | Tools |
|---|---|---|
| Target | PacketNest, a multi-tenant SaaS for PCAP analysis | Django, PostgreSQL, nginx, Docker Compose ([separate repo](https://github.com/RedaKarrach/packetnest)) |
| Cloud | EC2 instance with an IAM instance role, private S3 bucket, Secrets Manager, CloudTrail | AWS free plan, Terraform |
| Detection | SIEM reading CloudTrail from S3 plus an agent on the server, with custom rules mapped to MITRE ATT&CK | Wazuh 4.14 (Docker, single node) |
| Response | Disables every access key of a watched IAM user on its first API call, and logs who, which key and from which IP | Amazon EventBridge, AWS Lambda (Python) |
| AI analysis | Triage and correlation agents that write a report for each serious alert, for the analyst to validate | Claude API, Python |
| Attack | A real pentest of the web app and an "assumed breach" scenario with a leaked IAM key | Kali Linux, curl, Burp Suite, AWS CLI |

## Architecture

```mermaid
flowchart LR
    attacker(["Attacker<br/>Kali Linux"])

    subgraph aws["AWS account (free plan, us-east-1)"]
        direction TB
        sg["Security group<br/>HTTP 80, team IPs only"]
        subgraph ec2["EC2 t3.small, IMDSv2 required"]
            app["PacketNest<br/>nginx + Django + PostgreSQL"]
            agent["Wazuh agent"]
        end
        role["IAM instance role"]
        s3cap[("S3 captures bucket")]
        secret[("Secrets Manager<br/>DB password")]
        trail["CloudTrail"]
        s3logs[("S3 CloudTrail bucket")]
        eb["EventBridge rule"]
        lambda["Lambda<br/>key quarantine"]
        iam["IAM users<br/>watched keys"]
    end

    subgraph soc["SOC laptop (Docker)"]
        wazuh["Wazuh manager,<br/>indexer, dashboard"]
        ai["AI agents<br/>triage + correlation"]
        analyst(["Analyst"])
    end

    attacker -- "web attacks" --> sg --> app
    attacker -- "AWS API with stolen or leaked key" --> trail
    app -. "temporary credentials" .- role
    role --> s3cap
    role --> secret
    trail --> s3logs
    trail --> eb --> lambda -- "set keys Inactive" --> iam
    s3logs -- "read-only user" --> wazuh
    agent -- "nginx + app logs<br/>over Tailscale" --> wazuh
    wazuh --> ai --> analyst
    wazuh --> analyst
```

- **Two Terraform stacks.** The *foundation* (bucket, secret, IAM users and roles, the response Lambda) is free and stays up. The *app* stack (the EC2 instance) is the only thing that costs money, so it is destroyed after each session and rebuilt with one `terraform apply`. The instance installs Docker, the Wazuh agent and the app by itself at boot.
- **Hardening.** IMDSv2 is required, there is no SSH (admin goes through SSM), port 80 only accepts the team's IPs, and the DB password comes from Secrets Manager at boot.
- **Two PCs.** One runs the SOC (Wazuh needs the RAM), the other administers AWS. The machine that watches is not the one that administers.

More in [docs/architecture.md](docs/architecture.md).

## The two attacks, and what caught them

The main scenario at a glance: a web flaw turns into a cloud compromise, and the blue side sees and contains it (diagram labels in French).

![Cloud pivot through RCE and IMDSv2: attack path and detection](docs/attack-path.png)

**Scenario A, the web chain.** An authenticated user of one company goes all the way to the server's AWS credentials.

| Step | ATT&CK | Caught by | Source |
|---|---|---|---|
| IDOR: read other companies' captures by changing the ID in the URL | T1190 | Capture ID enumeration rule | nginx access log |
| SSRF: make the server fetch `127.0.0.1` and other internal addresses through "Import from URL" | T1190 | SSRF rule (import to an internal address) | App log |
| Command injection in the export's `format` parameter (RCE) | T1190, T1059 | Two rules, one per log, with the attacker's IP | nginx access log + app log |
| From the RCE, full IMDSv2 sequence to read the instance role's credentials | T1552.005 | Command injection rule (the URL holds `169.254.169.254`) | nginx access log |
| Use of those credentials from outside the server | T1552.005, T1078.004 | "Instance role used for something the app never does" rule (checked with test events) | CloudTrail |

**Scenario B, assumed breach.** We assume an IAM access key leaked (for example in a git repo) and watch what the defense sees.

| Step | ATT&CK | Caught by | Source |
|---|---|---|---|
| `sts get-caller-identity`, then list S3 buckets, IAM users and roles, instances | T1078.004, T1580, T1087.004 | Watched key used + discovery burst rules | CloudTrail |
| Privilege escalation attempt | T1548 | Critical rule | CloudTrail |
| Response round: the same key is used again | | EventBridge fires on the call, the Lambda disables every key of that user, the next call gets `InvalidClientTokenId` | EventBridge |

During attack rounds the automatic response was switched off, so we could watch the attacker for longer; it was switched on for the response round.

The two paths run side by side: the **rule-based response** is fast and does not wait for the SIEM, and the **detection + AI analysis** path gives the analyst the whole story. Details, payloads and screenshots in [docs/attack-scenarios.md](docs/attack-scenarios.md).

## Screenshots

All AWS account IDs, home IP addresses and access key IDs are masked.

| The target: PacketNest on AWS | CloudTrail events inside Wazuh |
|---|---|
| ![PacketNest captures list](docs/screenshots/packetnest-captures.png) | ![CloudTrail events in Wazuh](docs/screenshots/wazuh-cloudtrail-events.jpg) |

| Stolen role credentials through RCE + IMDSv2 (values blurred) | RCE detected twice: access log and app log |
|---|---|
| ![IMDS credentials](docs/screenshots/attack-imds-credentials.png) | ![RCE detection](docs/screenshots/detect-rce-two-sources.png) |

| Automatic response: the attacker's key stops working | Proof: key inactive, Lambda log, next call refused |
|---|---|
| ![Attacker view](docs/screenshots/response-attacker-view.png) | ![Response proof](docs/screenshots/response-proof.png) |

![MITRE ATT&CK view in Wazuh during the tests](docs/screenshots/wazuh-mitre-coverage.jpg)

## Documentation

| Page | What is in it |
|---|---|
| [Architecture](docs/architecture.md) | AWS account, Terraform stacks, IAM identities, hardening, the SOC laptop and how the logs travel |
| [The target app](docs/target-app.md) | PacketNest, and the vulnerable code that was exploited |
| [Detection](docs/detection.md) | Wazuh setup, the two log flows, custom rules and their ATT&CK mapping, how rules were tested |
| [Automated response](docs/response.md) | EventBridge + Lambda key quarantine, its modes, its permissions, the proof |
| [AI agents](docs/ai-agents.md) | Triage and correlation agents, prompt-injection guardrails, what the AI is not allowed to do |
| [Attack scenarios](docs/attack-scenarios.md) | Both attack chains step by step, with the matching detection and response |

## What is in this repo

```
soc/ai/              first version of the AI layer (Claude API): triage, correlation, decision prototype, Wazuh integration hook
attacks/             red-side orchestrator prototype: a fixed allowlist of lab techniques, dry-run by default
docs/                the documentation above, screenshots, logo
requirements-ai.txt
```

The rest of the project lives elsewhere:

- **PacketNest**, the target app: [RedaKarrach/packetnest](https://github.com/RedaKarrach/packetnest).
- **Terraform, Wazuh rules, the response Lambda and the final AI agents** are kept out of this public repo for now because they hold account-specific values (account ID, bucket names, team IPs). The docs quote the relevant parts.
- The attacks themselves were run by hand by my teammate; the scripts in `attacks/` are placeholders and never ran against AWS.

### Run the AI prototype tests (no API key, no AWS)

```bash
pip install -r requirements-ai.txt
```

```bash
python3 soc/ai/test_blue.py
```

```bash
python3 attacks/test_red.py
```

## Limits

The project does what it set out to do, but some parts could be better:

- **The AI decision agent does not work.** A third agent meant to give a verdict and a priority was prototyped, but its model calls fail on a `tool_choice` parameter error. It is not counted as working: the analyst makes every decision. Only triage and correlation are used.
- **Free plan only.** GuardDuty and other paid services could not be used, so they could not be compared with this approach either.
- **CloudTrail is not instant.** Log files reach S3 with a delay, so Wazuh sees cloud events late. That is why the critical response goes through EventBridge, which gets the event right away.
- **The response only covers IAM user keys.** Isolating the instance or revoking a stolen role's sessions is not automated yet.
- **Coverage is limited to the scenarios we ran,** on one app. The rules are written for this environment.
- **The AI guardrails reduce prompt-injection risk, they do not remove it,** and the AI layer depends on an external API.

### Next steps

- Fix the decision agent, then compare its proposals with the analyst's decisions before trusting it.
- Extend the response to instance isolation and to revoking role sessions.
- Cover more cloud techniques, such as data exfiltration from S3 or persistence through new identities.
- Replay the attack scenarios automatically after every rule change.
- Set the IMDS hop limit to 1 and fix the vulnerable code (see [the target app](docs/target-app.md)).

## Context

PFA at EMSI Casablanca, in a team of two: I handled the defense (app, AWS infrastructure, SOC, detection, response, AI agents) and my teammate handled the attack (recon, exploitation, cloud scenarios, pentest report).

All attacks targeted our own AWS account only, from a closed list of techniques agreed in advance. Lab use only.
