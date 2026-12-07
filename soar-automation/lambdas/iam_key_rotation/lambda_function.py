"""SOAR scenario 2: respond to leaked / abused IAM credentials.

RESPONSE_MODE (env):
  contain (default) - compromised principal: attach AWSDenyAll to the user and
                      deactivate the key, or revoke all older sessions of a role.
                      No new credentials are created automatically.
  rotate            - key leaked but no sign of abuse: deactivate the leaked key,
                      create a replacement and store it in Secrets Manager
                      (the secret is never logged or returned).

Runtime: Python 3.10+ - use the python3.12 Lambda runtime.
Markers like [C13] map to the numbered change list in the change report.
"""
import json
import logging
import os
import re
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

iam_client = boto3.client("iam")
secrets_client = boto3.client("secretsmanager")  # [C13]
sns_client = boto3.client("sns")  # [C18]
securityhub_client = boto3.client("securityhub")  # [C18]


def _env_set(name: str, default: str) -> set[str]:
    return {item.strip() for item in os.environ.get(name, default).split(",") if item.strip()}


def _env_bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() == "true"


PROTECTED_USERS = _env_set("PROTECTED_USERS", "break-glass-admin,root")
PROTECTED_ROLES = _env_set("PROTECTED_ROLES", "")  # [C16]
RESPONSE_MODE = os.environ.get("RESPONSE_MODE", "contain").strip().lower()  # [C13]
if RESPONSE_MODE not in ("contain", "rotate"):
    raise ValueError("RESPONSE_MODE must be 'contain' or 'rotate'")
DRY_RUN = _env_bool("DRY_RUN", False)  # [C18]
MIN_SEVERITY = float(os.environ.get("MIN_SEVERITY", "5"))  # [C18]
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")  # [C18]
SECRET_PREFIX = os.environ.get("SECRET_PREFIX", "soar/rotated-keys")  # [C13]
DENY_ALL_POLICY_ARN = os.environ.get("DENY_ALL_POLICY_ARN", "arn:aws:iam::aws:policy/AWSDenyAll")  # [C14]

CUSTOM_ACTION_DETAIL_TYPE = "Security Hub Findings - Custom Action"
HANDLED_STATUSES = ("Contained", "KeyRotated", "SessionsRevoked")  # [C17]
PRINCIPAL_TYPES = {"IAMUser": "user", "AssumedRole": "role", "Root": "root"}


def log_structured(level: str, message: str, **fields) -> None:
    payload = {"message": message, "timestamp": datetime.now(timezone.utc).isoformat(), **fields}
    getattr(logger, level.lower())(json.dumps(payload, default=str))


def notify(subject: str, payload: dict) -> None:  # [C18]
    if not SNS_TOPIC_ARN:
        return
    try:
        sns_client.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=subject.replace("\n", " ")[:100],
            Message=json.dumps(payload, default=str, indent=2),
        )
    except Exception as exc:  # noqa: BLE001 - best effort
        log_structured("error", "SNS notification failed", error=str(exc))


def update_securityhub_workflow(finding_ref: dict | None, note: str) -> None:  # [C18]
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


def _principal_type(raw: str | None) -> str:
    if raw is None:
        return "user"  # older events without userType
    return PRINCIPAL_TYPES.get(raw, "unsupported")


def _result(**fields) -> dict:
    base = {
        "principal_type": None,
        "name": None,
        "access_key_id": None,
        "incident_id": "unknown",
        "finding_type": "",
        "severity": None,
        "trigger": "guardduty",
        "finding_ref": None,
    }
    base.update(fields)
    return base


def extract_principal(event: dict) -> dict:  # [C15][C18]
    """Normalise GuardDuty, Security Hub (ASFF) and manual events."""
    detail = event.get("detail", {})

    findings = detail.get("findings", [])
    if findings:
        finding = findings[0]
        normalized = _to_float(finding.get("Severity", {}).get("Normalized"))
        finding_ref = None
        if finding.get("Id") and finding.get("ProductArn"):
            finding_ref = {"Id": finding["Id"], "ProductArn": finding["ProductArn"]}
        common = {
            "incident_id": finding.get("Id", "unknown-sechub-id"),
            "finding_type": ",".join(finding.get("Types", [])),
            "severity": normalized / 10 if normalized is not None else None,
            "trigger": (
                "custom_action" if event.get("detail-type") == CUSTOM_ACTION_DETAIL_TYPE else "securityhub"
            ),
            "finding_ref": finding_ref,
        }
        for resource in finding.get("Resources", []):
            rtype = resource.get("Type")
            if rtype == "AwsIamAccessKey":
                key = resource.get("Details", {}).get("AwsIamAccessKey", {})
                return _result(
                    principal_type=_principal_type(key.get("PrincipalType")),
                    name=key.get("PrincipalName"),
                    access_key_id=key.get("AccessKeyId"),
                    **common,
                )
            if rtype == "AwsIamUser":
                return _result(principal_type="user", name=resource.get("Id", "").split("/")[-1], **common)
            if rtype == "AwsIamRole":
                return _result(principal_type="role", name=resource.get("Id", "").split("/")[-1], **common)

    key_details = detail.get("resource", {}).get("accessKeyDetails", {})
    if key_details:
        return _result(
            principal_type=_principal_type(key_details.get("userType")),
            name=key_details.get("userName"),
            access_key_id=key_details.get("accessKeyId"),
            incident_id=detail.get("id", "unknown-gd-id"),
            finding_type=detail.get("type", ""),
            severity=_to_float(detail.get("severity")),
        )

    if event.get("role_name"):
        return _result(
            principal_type="role", name=event["role_name"],
            incident_id=event.get("incident_id", "manual-test"), trigger="manual",
        )
    if event.get("user_name"):
        return _result(
            principal_type="user", name=event["user_name"], access_key_id=event.get("access_key_id"),
            incident_id=event.get("incident_id", "manual-test"), trigger="manual",
        )
    return _result()


def should_skip(ctx: dict) -> str | None:  # [C18]
    if ctx["trigger"] in ("custom_action", "manual"):
        return None
    if ctx["severity"] is not None and ctx["severity"] < MIN_SEVERITY:
        return f"severity {ctx['severity']} is below MIN_SEVERITY {MIN_SEVERITY}"
    return None


def _tags_to_dict(tag_list) -> dict:
    return {t["Key"]: t["Value"] for t in tag_list}


def already_handled(tags: dict, incident_id: str) -> bool:  # [C17]
    if incident_id.startswith("unknown"):
        return False
    return tags.get("LastIncidentId") == incident_id[:128] and tags.get("IncidentStatus") in HANDLED_STATUSES


def incident_tags(status: str, incident_id: str) -> list[dict]:
    return [
        {"Key": "IncidentStatus", "Value": status},
        {"Key": "LastIncidentId", "Value": incident_id[:128]},
        {"Key": "IncidentHandledAt", "Value": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
    ]


def store_replacement_secret(user_name: str, new_key: dict) -> str:  # [C13]
    safe_user = re.sub(r"[^A-Za-z0-9/_+=.@-]", "_", user_name)
    secret_name = f"{SECRET_PREFIX.rstrip('/')}/{safe_user}"
    secret_string = json.dumps(
        {
            "UserName": user_name,
            "AccessKeyId": new_key["AccessKeyId"],
            "SecretAccessKey": new_key["SecretAccessKey"],
        }
    )
    try:
        secrets_client.create_secret(
            Name=secret_name,
            Description=f"Replacement access key for {user_name} created by SOAR",
            SecretString=secret_string,
            Tags=[{"Key": "ManagedBy", "Value": "SOAR-Automation"}],
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceExistsException":
            raise
        secrets_client.put_secret_value(SecretId=secret_name, SecretString=secret_string)
    return secret_name


def create_and_store_replacement_key(user_name: str) -> tuple[str, str]:  # [C13]
    new_key = iam_client.create_access_key(UserName=user_name)["AccessKey"]
    try:
        secret_name = store_replacement_secret(user_name, new_key)
    except Exception:
        # Never leave an orphan, unreachable but ACTIVE key behind.
        iam_client.update_access_key(UserName=user_name, AccessKeyId=new_key["AccessKeyId"], Status="Inactive")
        log_structured("error", "Could not store replacement key; new key deactivated", user_name=user_name)
        raise
    return new_key["AccessKeyId"], secret_name


def contain_user(ctx: dict) -> dict:  # [C13][C14][C17]
    user_name = ctx["name"]
    incident_id = ctx["incident_id"]
    compromised_key_id = ctx["access_key_id"]

    tags = _tags_to_dict(iam_client.list_user_tags(UserName=user_name).get("Tags", []))
    if already_handled(tags, incident_id):
        return {"statusCode": 200, "status": "skipped_duplicate_incident", "user_name": user_name}

    existing_keys = iam_client.list_access_keys(UserName=user_name)["AccessKeyMetadata"]
    targets = [
        k["AccessKeyId"]
        for k in existing_keys
        if k["Status"] == "Active" and (compromised_key_id is None or k["AccessKeyId"] == compromised_key_id)
    ]

    if RESPONSE_MODE == "rotate" and not targets:
        return {"statusCode": 200, "status": "skipped_already_inactive", "user_name": user_name}

    if DRY_RUN:  # [C18]
        return {
            "statusCode": 200, "status": "dry_run", "user_name": user_name, "mode": RESPONSE_MODE,
            "would_deactivate_keys": targets,
            "would_attach_deny_all": RESPONSE_MODE == "contain",
        }

    # [C14] strongest control first. AttachUserPolicy is idempotent.
    # AWSDenyAll also blocks console access and any STS session issued by the user.
    if RESPONSE_MODE == "contain":
        iam_client.attach_user_policy(UserName=user_name, PolicyArn=DENY_ALL_POLICY_ARN)

    for key_id in targets:
        iam_client.update_access_key(UserName=user_name, AccessKeyId=key_id, Status="Inactive")

    new_key_id = None
    secret_name = None
    replacement_skipped = None
    if RESPONSE_MODE == "rotate":
        if len(existing_keys) >= 2:  # IAM allows max 2 keys per user
            replacement_skipped = "key_limit_reached"
        else:
            new_key_id, secret_name = create_and_store_replacement_key(user_name)

    status = "user_contained" if RESPONSE_MODE == "contain" else "key_rotated"
    iam_client.tag_user(
        UserName=user_name,
        Tags=incident_tags("Contained" if RESPONSE_MODE == "contain" else "KeyRotated", incident_id),
    )
    return {
        "statusCode": 200,
        "status": status,
        "user_name": user_name,
        "deactivated_keys": targets,
        "deny_all_attached": RESPONSE_MODE == "contain",
        "new_key_id": new_key_id,
        "secret_name": secret_name,
        "replacement_skipped": replacement_skipped,
    }


def contain_role(ctx: dict) -> dict:  # [C15]
    """Same effect as the console's 'Revoke active sessions' button."""
    role_name = ctx["name"]
    incident_id = ctx["incident_id"]

    tags = _tags_to_dict(iam_client.list_role_tags(RoleName=role_name).get("Tags", []))
    if already_handled(tags, incident_id):
        return {"statusCode": 200, "status": "skipped_duplicate_incident", "role_name": role_name}

    if DRY_RUN:
        return {"statusCode": 200, "status": "dry_run", "role_name": role_name, "would_revoke_sessions": True}

    revoked_before = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": ["*"],
                "Resource": ["*"],
                "Condition": {"DateLessThan": {"aws:TokenIssueTime": revoked_before}},
            }
        ],
    }
    iam_client.put_role_policy(
        RoleName=role_name, PolicyName="SOAR-RevokeOlderSessions", PolicyDocument=json.dumps(policy)
    )
    iam_client.tag_role(RoleName=role_name, Tags=incident_tags("SessionsRevoked", incident_id))
    return {
        "statusCode": 200,
        "status": "role_sessions_revoked",
        "role_name": role_name,
        "revoked_sessions_issued_before": revoked_before,
    }


def lambda_handler(event, context):
    ctx = extract_principal(event)
    name = ctx["name"]
    ptype = ctx["principal_type"]

    if not name:
        log_structured(  # [C11]
            "warning", "No IAM principal found in event",
            source=event.get("source"), detail_type=event.get("detail-type"),
        )
        return {"statusCode": 400, "body": "No IAM principal found in event"}

    reason = should_skip(ctx)
    if reason:
        log_structured("info", "Finding skipped by policy", principal=name, reason=reason)
        return {"statusCode": 200, "status": "skipped_by_policy", "reason": reason, "principal": name}

    # [C16] Root / unsupported principal types / protected principals need a human.
    manual_reason = None
    if ptype == "root":
        manual_reason = "skipped_root_account"
    elif ptype == "unsupported":
        manual_reason = "skipped_unsupported_principal"
    elif (ptype == "user" and name in PROTECTED_USERS) or (ptype == "role" and name in PROTECTED_ROLES):
        manual_reason = "skipped_protected_principal"
    if manual_reason:
        result = {"statusCode": 200, "status": manual_reason, "principal": name, "incident_id": ctx["incident_id"]}
        log_structured("warning", "Finding needs MANUAL handling", **result, finding_type=ctx["finding_type"])
        notify(f"[SOAR] MANUAL ACTION NEEDED: {name}", {**result, "finding_type": ctx["finding_type"]})
        return result

    try:
        result = contain_role(ctx) if ptype == "role" else contain_user(ctx)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in ("NoSuchEntity", "UnmodifiableEntity"):  # [C18]
            result = {"statusCode": 200, "status": "needs_manual_review", "reason": code, "principal": name}
            log_structured("warning", "Principal cannot be handled automatically", **result)
            notify(f"[SOAR] MANUAL REVIEW: {name}", result)
            return result
        log_structured("error", "IAM containment failed", principal=name, error=str(exc))
        notify(f"[SOAR] FAILED IAM containment: {name}", {"principal": name, "error": str(exc)})
        raise

    log_structured("info", "IAM response finished", **result, incident_id=ctx["incident_id"],
                   finding_type=ctx["finding_type"], trigger=ctx["trigger"])
    if result["status"] == "dry_run":
        notify(f"[SOAR] DRY RUN IAM response: {name}", result)
    elif not result["status"].startswith("skipped"):
        notify(f"[SOAR] IAM {result['status']}: {name}", result)
        update_securityhub_workflow(ctx["finding_ref"], f"SOAR action '{result['status']}' on {name}.")
    return result
