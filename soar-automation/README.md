# SOAR & Response Automation Engine (Project 4 - DEPI 2026)

Automated Security Orchestration, Automation, and Response (SOAR) engine built on AWS using **EventBridge**, **AWS Lambda (Python 3.12 / boto3)**, **SSM Automation**, and **AWS SAM (`template.yaml`)**.

## Automation Flow Diagram

```mermaid
flowchart LR
    A[GuardDuty High-Severity / Security Hub Custom Action] --> B{EventBridge Rules}
    B -->|EC2 Compromise| C[Lambda: ec2_isolation]
    B -->|IAM Credential Leak| D[Lambda: iam_key_rotation]

    C --> C1{DryRun / Scope / Already Isolated?}
    C1 -->|Yes| C2[Skip & Log JSON]
    C1 -->|No| C3[Lock Tag + EBS Snapshots]
    C3 --> C4[SSM Runbook: Isolate All ENIs & Tag IsolatedAt]

    D --> D1{Protected / Root / DryRun?}
    D1 -->|Yes| D2[Skip & Notify Analyst]
    D1 -->|No| D3[Attach AWSDenyAll & Deactivate Key / Revoke STS]
    D3 --> D4[Optional Rotate to Secrets Manager]

    C4 --> E[SNS Alert + Security Hub NOTIFIED + CloudWatch Logs]
    D4 --> E
```

## Repository Structure

- `template.yaml` — AWS SAM template deploying least-privilege IAM roles, explicit `break-glass` Deny guardrails, SNS topic, SQS DLQ, 4 EventBridge rules, and CloudWatch Alarms (`DryRun=true` by default).
- `lambdas/ec2_isolation/lambda_function.py` — Isolates all network interfaces of a compromised EC2 instance via SSM Automation, creates forensic EBS snapshots, and updates Security Hub workflow.
- `lambdas/iam_key_rotation/lambda_function.py` — Contains compromised IAM users (`AWSDenyAll` + key deactivation) or `AssumedRole` STS sessions (`aws:TokenIssueTime`), with optional Secrets Manager rotation.
- `ssm_documents/isolate_ec2_ssm.yaml` — SSM Automation runbook using `aws:executeScript` to isolate all ENIs and stamp `IsolatedAt`.
- `eventbridge_rules/` — GuardDuty severity-filtered rules and Security Hub Custom Action patterns.
- `tests/mock_events/` & `tests/test_soar_lambdas.py` — 34 offline unit tests covering containment, rollback, race conditions, and fail-safe paths.
- `docs/lessons_learned.md` — Key security and engineering lessons learned.

## Deployment Steps (AWS SAM)

1. **Create SSM Document (once):**
   ```bash
   aws ssm create-document --name SOAR-Isolate-EC2-Instance --document-type Automation --document-format YAML --content file://soar-automation/ssm_documents/isolate_ec2_ssm.yaml
   ```
2. **Build & Deploy with SAM (`DryRun=true` by default):**
   ```bash
   cd soar-automation
   sam build
   sam deploy --guided --capabilities CAPABILITY_NAMED_IAM
   ```
3. **Verify & Switch to Active Mode:** Test with mock events first, confirm SNS email subscription, then deploy with `--parameter-overrides DryRun=false`.

## Running Local Tests

```bash
pip install boto3
python -m unittest discover -s soar-automation/tests -v
```