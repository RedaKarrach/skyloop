# Architecture

[Back to the README](../README.md)

The lab has three zones:

- the **AWS account**, which hosts the app and everything around it;
- the **SOC laptop**, which runs Wazuh and the AI agents locally in Docker;
- the **attacker**, who stays outside both and only uses what a real attacker would have: the public web app and the AWS API.

![Architecture: from the attack surface to the defense plan](architecture-aws.png)

The detailed view below adds the network and boot details (ports, SSM, Tailscale) the overview leaves out:

```mermaid
flowchart TB
    subgraph found["Terraform stack 1: foundation (free, always up)"]
        direction LR
        b1[("S3 captures bucket<br/>public access blocked")]
        s1[("Secrets Manager<br/>DB secret")]
        r1["IAM role + instance profile<br/>for the app server"]
        u1["IAM users<br/>ci-deployer, auditor, wazuh-reader,<br/>response-test, leaked-dev"]
        l1["Lambda key quarantine<br/>+ EventBridge rule"]
    end
    subgraph appstack["Terraform stack 2: app (destroyed after each session)"]
        direction LR
        sg["Security group<br/>port 80, team IPs only"]
        ec2["EC2 t3.small, Amazon Linux 2023<br/>IMDSv2 required, no SSH"]
    end
    ec2 -- "wears" --> r1
    r1 -- "read/write" --> b1
    r1 -- "read" --> s1
    sg --- ec2
```

## AWS account

Region `us-east-1`, free plan. Almost everything is written in Terraform; the CloudTrail trail, my admin user and the Tailscale key parameter were created by hand.

### Stack 1: foundation

Free resources that stay up between sessions.

| Resource | Why it exists |
|---|---|
| S3 captures bucket | Where PacketNest stores uploaded PCAP files. All public access is blocked. |
| Secrets Manager secret | The PostgreSQL password. The server reads it at boot, it is never in the code. |
| IAM role + instance profile for the app server | The server's "badge". It allows exactly three things: its own bucket, reading the DB secret, and reading one SSM parameter (the Tailscale key). The AWS-managed `AmazonSSMManagedInstanceCore` policy is attached so the instance can be reached through SSM instead of SSH. |
| Lambda `key-quarantine` + EventBridge rule | The automated response. See [response.md](response.md). |
| IAM users | The cast of the attack and defense scenarios, below. |

### IAM identities

| User | Role in the lab |
|---|---|
| `ci-deployer` | A CI/CD robot user with **too many permissions on purpose** (`ec2:*`, `s3:*`, read secrets, stop CloudTrail, create its own access key). Many real CI users look like this. No pipeline uses it in the lab, so any activity from it is suspicious. |
| `auditor` | Read-only investigator (`SecurityAudit` policy). |
| `wazuh-reader` | Can only read the CloudTrail bucket. Wazuh uses its key to pull the logs. |
| `response-test` | No permissions at all. Used to prove the automated response without touching any other user: `aws sts get-caller-identity` still works and is enough to trigger it. |
| `leaked-dev` | Created only when `leaked_key_enabled = true`. A throwaway developer user whose key is handed to the attacker for the assumed-breach scenario. It can only run recon calls and read a decoy bucket holding a fake `customers-export.csv`. |
| admin | My own admin user, for Terraform. |

### Stack 2: app

The EC2 instance is the only resource that costs money, so this stack is destroyed after each session and rebuilt with `terraform apply`. The instance builds itself from its user data at boot:

1. installs Docker, Compose and Buildx;
2. joins the team's private Tailscale network, with an auth key read from SSM Parameter Store;
3. installs the Wazuh agent (4.14) and tells it to read the nginx access and error logs and the Docker container logs;
4. downloads the PacketNest code from the S3 bucket;
5. gets an IMDSv2 token, reads its own public IP and DNS name, reads the DB password from Secrets Manager, and writes the app's `.env` (mode 600);
6. runs `docker compose up -d --build`, applies the migrations and loads the demo data.

nginx writes its logs to a folder on the host so the Wazuh agent can read them.

### Hardening

| Measure | How |
|---|---|
| Metadata service | IMDSv2 required (`http_tokens = "required"`): a plain GET cannot read the credentials, a token from a PUT request comes first. |
| Admin access | No SSH key, no port 22. Administration goes through AWS Systems Manager. |
| Network | The security group only opens port 80, and only to the team's public IPs. |
| Secrets | DB password in Secrets Manager, Tailscale key in SSM Parameter Store, both read at boot through the instance role. |
| Least privilege | The instance role only reaches its own bucket and secret. The Wazuh user can only read logs. The Lambda can only touch the watched users' keys. |

One setting matters for the attack later: the IMDS **hop limit is 2** (`http_put_response_hop_limit = 2`). That lets a process inside a Docker container on the instance still get an IMDSv2 token. It is the usual setting for containers on EC2, but it also means that code execution inside the web container can reach the credentials. See [attack-scenarios.md](attack-scenarios.md).

## How the logs travel

```mermaid
flowchart LR
    api["Any AWS API call"] --> ct["CloudTrail"]
    ct --> bucket[("S3 CloudTrail bucket")]
    bucket -- "aws-s3 module,<br/>wazuh-reader key" --> mgr["Wazuh manager"]
    ct --> eb["EventBridge<br/>(real time)"] --> lam["Lambda response"]
    nginx["nginx access/error logs"] --> ag["Wazuh agent<br/>on EC2"]
    dj["Django app logs<br/>(Docker json logs)"] --> ag
    ag -- "Tailscale" --> mgr
    mgr --> idx["Wazuh indexer"] --> dash["Wazuh dashboard"]
    idx --> ai["AI agents"]
```

- **Cloud side.** Every AWS API call lands in CloudTrail. CloudTrail writes its files to an S3 bucket, and Wazuh's AWS module reads that bucket with the read-only `wazuh-reader` key. This shows what someone does with cloud credentials.
- **Server side.** The Wazuh agent on the instance sends the nginx logs and the app's own log lines (`packetnest.auth`, `packetnest.web`, `packetnest.captures`) to the manager, over Tailscale. This shows what someone does against the app.
- **Real-time path.** EventBridge receives the same CloudTrail events right away, without waiting for the files in S3. The automated response hangs off this path.

## The SOC laptop

Wazuh runs in single-node mode with the official Docker setup: manager (applies the rules), indexer (stores the alerts) and dashboard. It is enough for a lab this size and costs nothing. The AI agents run on the same laptop and read alerts from the indexer.

A second PC administers AWS (Terraform, AWS CLI). Splitting them was first a RAM question, and it also follows good practice: the machine that watches is not the one that administers.

## Cost

The account ran on the free plan. The instance was destroyed after each session and the SOC ran on a local machine, so nothing was billed.
