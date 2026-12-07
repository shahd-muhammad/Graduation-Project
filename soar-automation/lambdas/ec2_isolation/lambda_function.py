"""SOAR scenario 1: contain a compromised EC2 instance.

Flow: EventBridge -> this Lambda -> SSM Automation runbook (network isolation)
      + best-effort EBS forensic snapshots.

Design rules: containment first, evidence second; every automatic action is
idempotent, scoped, observable (SNS + structured logs) and can be dry-run.

Runtime: Python 3.10+ (PEP 604 type hints) - use the python3.12 Lambda runtime.
Markers like [C7] map to the numbered change list in the change report.
"""
import json
import logging
import os
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

ec2_client = boto3.client("ec2")
ssm_client = boto3.client("ssm")
sns_client = boto3.client("sns")  # [C9]
securityhub_client = boto3.client("securityhub")  # [C10]


def _env_bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() == "true"


SSM_DOCUMENT_NAME = os.environ.get("SSM_DOCUMENT_NAME", "SOAR-Isolate-EC2-Instance")
AUTOMATION_ASSUME_ROLE_ARN = os.environ.get("AUTOMATION_ASSUME_ROLE_ARN", "")  # [C12]
QUARANTINE_SG_NAME = os.environ.get("QUARANTINE_SG_NAME", "Quarantine-Isolation-SG")
REQUIRED_TAG_KEY = os.environ.get("REQUIRED_TAG_KEY", "")
REQUIRED_TAG_VALUE = os.environ.get("REQUIRED_TAG_VALUE", "")
DRY_RUN = _env_bool("DRY_RUN", False)  # [C3]
MIN_SEVERITY = float(os.environ.get("MIN_SEVERITY", "7"))  # [C4]
TAKE_SNAPSHOTS = _env_bool("TAKE_SNAPSHOTS", True)  # [C6]
ALLOW_CREATE_QUARANTINE_SG = _env_bool("ALLOW_CREATE_QUARANTINE_SG", False)  # [C7]
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")  # [C9]

CUSTOM_ACTION_DETAIL_TYPE = "Security Hub Findings - Custom Action"
BUSY_STATUSES = ("Isolated", "Isolating")  # [C5]


class QuarantineSGUnavailable(RuntimeError):  # [C7]
    """Quarantine SG missing and automatic creation is disabled."""


def log_structured(level: str, message: str, **fields) -> None:
    payload = {"message": message, "timestamp": datetime.now(timezone.utc).isoformat(), **fields}
    getattr(logger, level.lower())(json.dumps(payload, default=str))


def notify(subject: str, payload: dict) -> None:  # [C9]
    """Best-effort alert. A notification failure must never block containment."""
    if not SNS_TOPIC_ARN:
        return
    try:
        sns_client.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=subject.replace("\n", " ")[:100],
            Message=json.dumps(payload, default=str, indent=2),
        )
    except Exception as exc:  # noqa: BLE001 - intentionally broad, best effort
        log_structured("error", "SNS notification failed", error=str(exc))


def update_securityhub_workflow(finding_ref: dict | None, note: str) -> None:  # [C10]
    """Mark the Security Hub finding NOTIFIED so analysts see it was handled."""
    if not finding_ref:
        return
    try:
        response = securityhub_client.batch_update_findings(
            FindingIdentifiers=[finding_ref],
            Workflow={"Status": "NOTIFIED"},
            Note={"Text": note[:512], "UpdatedBy": "SOAR-Automation"},
        )
        unprocessed = response.get("UnprocessedFindings") if isinstance(response, dict) else None
        if unprocessed:
            log_structured("warning", "Security Hub did not process finding", unprocessed=unprocessed)
    except Exception as exc:  # noqa: BLE001 - best effort
        log_structured("error", "Security Hub workflow update failed", error=str(exc))


def _to_float(value) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def extract_context(event: dict) -> dict:  # [C4][C10]
    """Normalise GuardDuty, Security Hub (ASFF) and manual test events."""
    detail = event.get("detail", {})
    base = {
        "instance_id": None,
        "incident_id": "unknown",
        "finding_type": "",
        "severity": None,  # GuardDuty 0-10 scale
        "trigger": "guardduty",
        "finding_ref": None,
    }

    findings = detail.get("findings", [])
    if findings:
        finding = findings[0]
        for resource in finding.get("Resources", []):
            if resource.get("Type") == "AwsEc2Instance":
                normalized = _to_float(finding.get("Severity", {}).get("Normalized"))
                finding_ref = None
                if finding.get("Id") and finding.get("ProductArn"):
                    finding_ref = {"Id": finding["Id"], "ProductArn": finding["ProductArn"]}
                return {
                    **base,
                    "instance_id": resource.get("Id", "").split("/")[-1],
                    "incident_id": finding.get("Id", "unknown-sechub-id"),
                    "finding_type": ",".join(finding.get("Types", [])),
                    "severity": normalized / 10 if normalized is not None else None,
                    "trigger": (
                        "custom_action"
                        if event.get("detail-type") == CUSTOM_ACTION_DETAIL_TYPE
                        else "securityhub"
                    ),
                    "finding_ref": finding_ref,
                }

    instance_id = detail.get("resource", {}).get("instanceDetails", {}).get("instanceId")
    if instance_id:
        return {
            **base,
            "instance_id": instance_id,
            "incident_id": detail.get("id", "unknown-gd-id"),
            "finding_type": detail.get("type", ""),
            "severity": _to_float(detail.get("severity")),
        }

    if event.get("instance_id"):
        return {
            **base,
            "instance_id": event["instance_id"],
            "incident_id": event.get("incident_id", "manual-test"),
            "trigger": "manual",
        }
    return base


def should_skip(ctx: dict) -> str | None:  # [C4]
    """Severity gate for AUTOMATIC triggers. Analyst-initiated runs bypass it."""
    if ctx["trigger"] in ("custom_action", "manual"):
        return None
    if ctx["severity"] is not None and ctx["severity"] < MIN_SEVERITY:
        return f"severity {ctx['severity']} is below MIN_SEVERITY {MIN_SEVERITY}"
    return None


def find_quarantine_sg(vpc_id: str) -> str | None:  # [C7]
    response = ec2_client.describe_security_groups(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {"Name": "group-name", "Values": [QUARANTINE_SG_NAME]},
        ]
    )
    groups = response.get("SecurityGroups", [])
    return groups[0]["GroupId"] if groups else None


def create_quarantine_sg(vpc_id: str) -> str:  # [C7]
    """Create the SG on demand (only when ALLOW_CREATE_QUARANTINE_SG=true)."""
    if not ALLOW_CREATE_QUARANTINE_SG:
        raise QuarantineSGUnavailable(
            f"Security group '{QUARANTINE_SG_NAME}' not found in {vpc_id} and creation is disabled"
        )
    try:
        created = ec2_client.create_security_group(
            GroupName=QUARANTINE_SG_NAME,
            Description="SOAR Quarantine SG - blocks all inbound and outbound traffic",
            VpcId=vpc_id,
            TagSpecifications=[
                {
                    "ResourceType": "security-group",
                    "Tags": [
                        {"Key": "Name", "Value": QUARANTINE_SG_NAME},
                        {"Key": "ManagedBy", "Value": "SOAR-Automation"},
                    ],
                }
            ],
        )
    except ClientError as exc:
        # Two findings at the same time -> the second create loses the race.
        if exc.response["Error"]["Code"] == "InvalidGroup.Duplicate":
            existing = find_quarantine_sg(vpc_id)
            if existing:
                return existing
        raise

    sg_id = created["GroupId"]
    # New SGs get an allow-all egress rule - remove it so the SG is truly closed.
    described = ec2_client.describe_security_groups(GroupIds=[sg_id])
    egress_rules = described["SecurityGroups"][0].get("IpPermissionsEgress", [])
    if egress_rules:
        ec2_client.revoke_security_group_egress(GroupId=sg_id, IpPermissions=egress_rules)
    return sg_id


def describe_original_security_groups(instance: dict) -> str:  # [C5]
    """'eni-1=sg-a+sg-b eni-2=sg-c' - kept in a tag for rollback (max 256 chars)."""
    parts = []
    for eni in instance.get("NetworkInterfaces", []):
        groups = "+".join(g["GroupId"] for g in eni.get("Groups", []))
        parts.append(f"{eni['NetworkInterfaceId']}={groups}")
    if not parts:
        groups = "+".join(g["GroupId"] for g in instance.get("SecurityGroups", []))
        parts.append(f"instance={groups}")
    return " ".join(parts)[:256]


def mark_isolating(instance_id: str, incident_id: str, original_sgs: str) -> None:  # [C5]
    ec2_client.create_tags(
        Resources=[instance_id],
        Tags=[
            {"Key": "IncidentStatus", "Value": "Isolating"},
            {"Key": "IncidentId", "Value": incident_id[:256]},
            {"Key": "OriginalSecurityGroups", "Value": original_sgs},
        ],
    )


def rollback_isolating_tag(instance_id: str) -> None:  # [C5]
    try:
        ec2_client.delete_tags(
            Resources=[instance_id],
            Tags=[{"Key": "IncidentStatus", "Value": "Isolating"}],
        )
    except ClientError as exc:
        log_structured("error", "Could not roll back Isolating tag", instance_id=instance_id, error=str(exc))


def start_isolation(instance_id: str, sg_id: str, incident_id: str) -> str:
    parameters = {
        "InstanceId": [instance_id],
        "QuarantineSecurityGroupId": [sg_id],
        "IncidentId": [incident_id[:256]],
    }
    if AUTOMATION_ASSUME_ROLE_ARN:  # [C12]
        parameters["AutomationAssumeRole"] = [AUTOMATION_ASSUME_ROLE_ARN]
    response = ssm_client.start_automation_execution(
        DocumentName=SSM_DOCUMENT_NAME, Parameters=parameters
    )
    return response["AutomationExecutionId"]


def snapshot_volumes(instance: dict, instance_id: str, incident_id: str) -> list[str]:  # [C6]
    """Forensic EBS snapshots. Best effort: a failure here never blocks isolation."""
    snapshot_ids = []
    for mapping in instance.get("BlockDeviceMappings", []):
        volume_id = mapping.get("Ebs", {}).get("VolumeId")
        if not volume_id:
            continue
        try:
            snapshot = ec2_client.create_snapshot(
                VolumeId=volume_id,
                Description=f"SOAR forensic snapshot of {instance_id} ({incident_id})"[:255],
                TagSpecifications=[
                    {
                        "ResourceType": "snapshot",
                        "Tags": [
                            {"Key": "ManagedBy", "Value": "SOAR-Automation"},
                            {"Key": "SourceInstanceId", "Value": instance_id},
                            {"Key": "IncidentId", "Value": incident_id[:256]},
                        ],
                    }
                ],
            )
            snapshot_ids.append(snapshot["SnapshotId"])
        except ClientError as exc:
            log_structured("error", "Forensic snapshot failed", volume_id=volume_id, error=str(exc))
    return snapshot_ids


def lambda_handler(event, context):
    ctx = extract_context(event)
    instance_id = ctx["instance_id"]
    incident_id = ctx["incident_id"]

    if not instance_id:
        # [C11] log only the routing fields, never the whole event.
        log_structured(
            "warning",
            "No EC2 InstanceId found in event",
            source=event.get("source"),
            detail_type=event.get("detail-type"),
        )
        return {"statusCode": 400, "body": "No EC2 InstanceId found in event"}

    reason = should_skip(ctx)  # [C4]
    if reason:
        log_structured(
            "info", "Finding skipped by policy", instance_id=instance_id,
            incident_id=incident_id, finding_type=ctx["finding_type"], reason=reason,
        )
        return {"statusCode": 200, "status": "skipped_by_policy", "reason": reason, "instance_id": instance_id}

    try:
        try:  # [C8]
            reservations = ec2_client.describe_instances(InstanceIds=[instance_id])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("InvalidInstanceID.NotFound", "InvalidInstanceID.Malformed"):
                log_structured("warning", "Instance not found", instance_id=instance_id)
                return {"statusCode": 404, "body": f"Instance {instance_id} not found"}
            raise
        if not reservations or not reservations[0].get("Instances"):
            return {"statusCode": 404, "body": f"Instance {instance_id} not found"}
        instance = reservations[0]["Instances"][0]

        if instance.get("State", {}).get("Name") in ("terminated", "shutting-down"):  # [C8]
            return {"statusCode": 200, "status": "skipped_instance_terminated", "instance_id": instance_id}

        tags = {t["Key"]: t["Value"] for t in instance.get("Tags", [])}

        if tags.get("IncidentStatus") in BUSY_STATUSES:  # [C5] idempotency
            log_structured("info", "Instance already handled", instance_id=instance_id, status=tags["IncidentStatus"])
            return {"statusCode": 200, "status": "skipped_already_isolated", "instance_id": instance_id}

        if REQUIRED_TAG_KEY and tags.get(REQUIRED_TAG_KEY) != REQUIRED_TAG_VALUE:  # scope guardrail
            log_structured("warning", "Instance out of scope", instance_id=instance_id)
            return {"statusCode": 200, "status": "skipped_out_of_scope", "instance_id": instance_id}

        vpc_id = instance.get("VpcId")
        if not vpc_id:  # [C8]
            return {"statusCode": 200, "status": "skipped_no_vpc", "instance_id": instance_id}

        quarantine_sg_id = find_quarantine_sg(vpc_id)

        if DRY_RUN:  # [C3] nothing below this block runs in dry-run
            result = {
                "statusCode": 200,
                "status": "dry_run",
                "instance_id": instance_id,
                "incident_id": incident_id,
                "quarantine_sg_id": quarantine_sg_id,
                "interfaces": [e["NetworkInterfaceId"] for e in instance.get("NetworkInterfaces", [])],
                "volumes": [
                    m["Ebs"]["VolumeId"] for m in instance.get("BlockDeviceMappings", []) if m.get("Ebs")
                ],
            }
            log_structured("info", "DRY RUN - no changes made", **result)
            notify(f"[SOAR] DRY RUN EC2 isolation: {instance_id}", result)
            return result

        if not quarantine_sg_id:
            quarantine_sg_id = create_quarantine_sg(vpc_id)

        mark_isolating(instance_id, incident_id, describe_original_security_groups(instance))  # [C5]
        try:
            execution_id = start_isolation(instance_id, quarantine_sg_id, incident_id)
        except ClientError:
            rollback_isolating_tag(instance_id)  # [C5] allow a clean retry
            raise

        # [C6] Containment is already running - now preserve evidence.
        snapshot_ids = snapshot_volumes(instance, instance_id, incident_id) if TAKE_SNAPSHOTS else []

        result = {
            "statusCode": 200,
            "status": "isolation_initiated",
            "instance_id": instance_id,
            "incident_id": incident_id,
            "quarantine_sg_id": quarantine_sg_id,
            "automation_execution_id": execution_id,
            "snapshot_ids": snapshot_ids,
            "trigger": ctx["trigger"],
        }
        log_structured("info", "Isolation initiated", **result, finding_type=ctx["finding_type"])
        notify(f"[SOAR] EC2 isolation started: {instance_id}", result)
        update_securityhub_workflow(  # [C10]
            ctx["finding_ref"],
            f"SOAR isolated {instance_id}. SSM execution {execution_id}. Snapshots: {len(snapshot_ids)}.",
        )
        return result

    except (ClientError, QuarantineSGUnavailable) as exc:
        log_structured("error", "EC2 isolation failed", instance_id=instance_id, incident_id=incident_id, error=str(exc))
        notify(f"[SOAR] FAILED EC2 isolation: {instance_id}", {"instance_id": instance_id, "error": str(exc)})
        raise
