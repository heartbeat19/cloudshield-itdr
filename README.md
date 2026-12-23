# CloudShield ITDR — Serverless AWS Identity Threat Detection & Response

An event-driven, serverless **Identity Threat Detection and Response (ITDR)** engine built on AWS (`ap-south-1`). CloudShield monitors multi-region AWS CloudTrail logs in real time, maps malicious IAM & logging activity to **MITRE ATT&CK**, automatically quarantines compromised test identities without destroying forensic metadata, archives **SHA-256 hashed evidence snapshots**, logs incidents to DynamoDB, and dispatches real-time SOC alerts via SNS.

## Architecture

```mermaid
flowchart LR
    A[AWS Multi-Region CloudTrail] -->|Gzipped Audit Logs| B[S3 CloudTrail Bucket]
    B -->|S3 ObjectCreated Trigger| C[AWS Lambda ITDR Engine<br/>Python 3.13]
    C -->|Deactivate Keys &<br/>Attach Explicit Deny-All| D[AWS IAM<br/>Auto-Containment]
    C -->|SHA-256 Hashed JSON| E[S3 Forensic Vault]
    C -->|Structured Incident Record| F[DynamoDB Incident Ledger]
    C -->|Real-Time Alert| G[Amazon SNS -> SOC Email]
```

## Detection Rules & MITRE ATT&CK Mapping

| CloudTrail Event | Severity | MITRE Technique | Tactic | Description |
| :--- | :--- | :--- | :--- | :--- |
| `StopLogging` | CRITICAL | `T1562.008` | Defense Evasion | CloudTrail logging disabled to blind monitoring |
| `DeleteTrail` | CRITICAL | `T1562.008` | Defense Evasion | Attempt to delete audit trail |
| `UpdateTrail` | HIGH | `T1562.008` | Defense Evasion | Audit trail configuration modified |
| `AttachUserPolicy` | CRITICAL | `T1098.003` | Privilege Escalation | Managed IAM policy attached to user |
| `PutUserPolicy` | CRITICAL | `T1098.003` | Privilege Escalation | Inline IAM policy added to user |
| `CreateAccessKey` | HIGH | `T1098.001` | Persistence | Programmatic access key generated |
| `CreateLoginProfile` | HIGH | `T1098` | Persistence | Console login profile created |
| `CreateUser` | MEDIUM | `T1136.003` | Persistence | New IAM user account created |

## Security Engineering Highlights
* **Non-Destructive Containment:** Deactivates active access keys (`UpdateAccessKey`) and attaches an explicit `Deny *` inline quarantine policy (`CloudShield-ITDR-Quarantine-DenyAll`) instead of deleting the user—freezing the attacker while preserving forensic metadata.
* **Blast-Radius Guardrail:** Enforces `AUTO_CONTAIN_PREFIX = "lab-"` so automated containment never accidentally locks out administrative or break-glass identities while still alerting and archiving forensics.
* **Alert-Loop Prevention:** Explicitly filters out actions executed by `cloudshield-itdr-lambda-role` and its own quarantine policy writes.
* **Chain of Custody:** Computes a SHA-256 digest of each raw CloudTrail incident package before writing it to the dedicated S3 Forensic Vault and recording the hash in DynamoDB.
* **Least-Privilege IAM:** Scoped Customer Managed Policy restricted strictly to target S3 buckets, DynamoDB table, SNS topic, and required IAM containment actions (zero `*` admin policies).

## Repository Structure
* `lambda/lambda_function.py` — Serverless Python 3.13 detection, hashing, and auto-containment engine
* `iam/least_privilege_policy.json` — Sanitized least-privilege IAM execution policy
* `screenshots/` — Live attack simulation verification screenshots

## Proof of Execution (Live Attack Simulation)

### Event-Driven Lambda Trigger (S3 CloudTrail)
![Lambda S3 Trigger](screenshots/00-lambda-trigger.png)

### 1. Real-Time SOC Alert (Amazon SNS)
![SNS Alert](screenshots/01-sns-alert.png)

### 2. Automated IAM Quarantine & Key Deactivation
![IAM Quarantine](screenshots/02-iam-quarantine.png)

### 3. S3 Forensic Evidence Vault
![S3 Vault](screenshots/03-s3-vault.png)

### 4. DynamoDB Incident Ledger
![DynamoDB Ledger](screenshots/04-dynamodb-ledger.png)