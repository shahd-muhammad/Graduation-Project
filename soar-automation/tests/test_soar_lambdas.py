"""Unit tests for both SOAR Lambdas (no AWS access needed - all clients are mocked).

Run from the project root:   python -m unittest discover -s tests -v
"""
import importlib.util
import json
import os
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from botocore.exceptions import ClientError

os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

ROOT = Path(__file__).resolve().parent.parent
EVENTS = Path(__file__).resolve().parent / "mock_events"


def load_lambda(relative_path: str):
    """Import a lambda_function.py as a fresh module (each test gets clean globals)."""
    spec = importlib.util.spec_from_file_location("lambda_mod", ROOT / relative_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_event(name: str) -> dict:
    return json.loads((EVENTS / name).read_text(encoding="utf-8"))


def client_error(code: str, operation: str = "Op") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "test"}}, operation)


class BaseLambdaTest(unittest.TestCase):
    MODULE_PATH = ""
    CLIENTS = ()

    def setUp(self):
        self.mod = load_lambda(self.MODULE_PATH)
        for attr in self.CLIENTS:
            mock = MagicMock()
            setattr(self, attr, mock)
            self._patch(f"{attr}_client", mock)

    def _patch(self, name, value):
        patcher = patch.object(self.mod, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def consts(self, **values):
        for name, value in values.items():
            self._patch(name, value)

    def run_handler(self, event):
        return self.mod.lambda_handler(event, None)


# --------------------------------------------------------------------------- EC2
def make_instance(**overrides):
    instance = {
        "VpcId": "vpc-123",
        "Tags": [],
        "State": {"Name": "running"},
        "SecurityGroups": [{"GroupId": "sg-orig"}],
        "NetworkInterfaces": [{"NetworkInterfaceId": "eni-1", "Groups": [{"GroupId": "sg-orig"}]}],
        "BlockDeviceMappings": [{"Ebs": {"VolumeId": "vol-1"}}, {"Ebs": {"VolumeId": "vol-2"}}],
    }
    instance.update(overrides)
    return instance


class Ec2IsolationTests(BaseLambdaTest):
    MODULE_PATH = "lambdas/ec2_isolation/lambda_function.py"
    CLIENTS = ("ec2", "ssm", "sns", "securityhub")

    def setUp(self):
        super().setUp()
        self.ec2.describe_instances.return_value = {"Reservations": [{"Instances": [make_instance()]}]}
        self.ec2.describe_security_groups.return_value = {"SecurityGroups": [{"GroupId": "sg-quarantine-999"}]}
        self.ec2.create_snapshot.side_effect = lambda **kw: {"SnapshotId": f"snap-{kw['VolumeId']}"}
        self.ssm.start_automation_execution.return_value = {"AutomationExecutionId": "exec-abc-123"}
        self.consts(AUTOMATION_ASSUME_ROLE_ARN="arn:aws:iam::111122223333:role/soar-ssm-automation-role")

    # ---- happy path
    def test_isolation_triggers_ssm_snapshots_and_tags(self):
        result = self.run_handler(load_event("guardduty_ec2_finding.json"))
        self.assertEqual(result["status"], "isolation_initiated")
        kwargs = self.ssm.start_automation_execution.call_args.kwargs
        self.assertEqual(kwargs["DocumentName"], "SOAR-Isolate-EC2-Instance")
        self.assertEqual(kwargs["Parameters"]["InstanceId"], ["i-0abc123def4567890"])
        self.assertEqual(kwargs["Parameters"]["QuarantineSecurityGroupId"], ["sg-quarantine-999"])
        self.assertEqual(
            kwargs["Parameters"]["AutomationAssumeRole"],
            ["arn:aws:iam::111122223333:role/soar-ssm-automation-role"],
        )
        self.assertEqual(result["snapshot_ids"], ["snap-vol-1", "snap-vol-2"])
        tags = {t["Key"]: t["Value"] for t in self.ec2.create_tags.call_args.kwargs["Tags"]}
        self.assertEqual(tags["IncidentStatus"], "Isolating")
        self.assertEqual(tags["OriginalSecurityGroups"], "eni-1=sg-orig")
        self.ec2.revoke_security_group_egress.assert_not_called()

    # ---- quarantine SG handling
    def test_creates_quarantine_sg_and_revokes_default_egress(self):
        self.consts(ALLOW_CREATE_QUARANTINE_SG=True)
        egress = [{"IpProtocol": "-1"}]
        self.ec2.describe_security_groups.side_effect = [
            {"SecurityGroups": []},
            {"SecurityGroups": [{"GroupId": "sg-new-1", "IpPermissionsEgress": egress}]},
        ]
        self.ec2.create_security_group.return_value = {"GroupId": "sg-new-1"}
        result = self.run_handler(load_event("guardduty_ec2_finding.json"))
        self.assertEqual(result["quarantine_sg_id"], "sg-new-1")
        self.ec2.revoke_security_group_egress.assert_called_once_with(GroupId="sg-new-1", IpPermissions=egress)

    def test_duplicate_sg_race_reuses_existing_group(self):
        self.consts(ALLOW_CREATE_QUARANTINE_SG=True)
        self.ec2.describe_security_groups.side_effect = [
            {"SecurityGroups": []},
            {"SecurityGroups": [{"GroupId": "sg-race-1"}]},
        ]
        self.ec2.create_security_group.side_effect = client_error("InvalidGroup.Duplicate")
        result = self.run_handler(load_event("guardduty_ec2_finding.json"))
        self.assertEqual(result["quarantine_sg_id"], "sg-race-1")
        self.ec2.revoke_security_group_egress.assert_not_called()

    def test_missing_sg_with_creation_disabled_fails_loudly_without_changes(self):
        self.ec2.describe_security_groups.return_value = {"SecurityGroups": []}
        with self.assertRaises(self.mod.QuarantineSGUnavailable):
            self.run_handler(load_event("guardduty_ec2_finding.json"))
        self.ssm.start_automation_execution.assert_not_called()
        self.ec2.create_tags.assert_not_called()

    # ---- policy gates
    def test_low_severity_finding_is_skipped(self):
        result = self.run_handler(load_event("guardduty_ec2_bruteforce_finding.json"))
        self.assertEqual(result["status"], "skipped_by_policy")
        self.ec2.describe_instances.assert_not_called()

    def test_custom_action_bypasses_severity_gate_and_updates_security_hub(self):
        result = self.run_handler(load_event("securityhub_ec2_custom_action.json"))
        self.assertEqual(result["status"], "isolation_initiated")
        self.assertEqual(result["trigger"], "custom_action")
        ident = self.securityhub.batch_update_findings.call_args.kwargs["FindingIdentifiers"][0]
        self.assertTrue(ident["Id"].endswith("finding/ec2-0003"))

    def test_manual_event_is_supported(self):
        result = self.run_handler({"instance_id": "i-0manual000000001"})
        self.assertEqual(result["status"], "isolation_initiated")

    def test_already_isolated_or_isolating_is_skipped(self):
        for status in ("Isolated", "Isolating"):
            instance = make_instance(Tags=[{"Key": "IncidentStatus", "Value": status}])
            self.ec2.describe_instances.return_value = {"Reservations": [{"Instances": [instance]}]}
            result = self.run_handler(load_event("guardduty_ec2_finding.json"))
            self.assertEqual(result["status"], "skipped_already_isolated")
        self.ssm.start_automation_execution.assert_not_called()

    def test_out_of_scope_instance_is_skipped(self):
        self.consts(REQUIRED_TAG_KEY="SOAR", REQUIRED_TAG_VALUE="enabled")
        result = self.run_handler(load_event("guardduty_ec2_finding.json"))
        self.assertEqual(result["status"], "skipped_out_of_scope")
        self.ssm.start_automation_execution.assert_not_called()

    def test_terminated_instance_is_skipped(self):
        instance = make_instance(State={"Name": "terminated"})
        self.ec2.describe_instances.return_value = {"Reservations": [{"Instances": [instance]}]}
        result = self.run_handler(load_event("guardduty_ec2_finding.json"))
        self.assertEqual(result["status"], "skipped_instance_terminated")

    def test_event_without_instance_returns_400(self):
        self.assertEqual(self.run_handler({"detail": {}})["statusCode"], 400)

    def test_unknown_instance_returns_404(self):
        self.ec2.describe_instances.side_effect = client_error("InvalidInstanceID.NotFound")
        self.assertEqual(self.run_handler(load_event("guardduty_ec2_finding.json"))["statusCode"], 404)

    # ---- dry run
    def test_dry_run_makes_no_changes(self):
        self.consts(DRY_RUN=True)
        result = self.run_handler(load_event("guardduty_ec2_finding.json"))
        self.assertEqual(result["status"], "dry_run")
        self.assertEqual(result["volumes"], ["vol-1", "vol-2"])
        self.ssm.start_automation_execution.assert_not_called()
        self.ec2.create_tags.assert_not_called()
        self.ec2.create_snapshot.assert_not_called()
        self.ec2.create_security_group.assert_not_called()

    # ---- failure handling
    def test_ssm_failure_rolls_back_tag_and_raises(self):
        self.ssm.start_automation_execution.side_effect = client_error("AccessDeniedException")
        with self.assertRaises(ClientError):
            self.run_handler(load_event("guardduty_ec2_finding.json"))
        self.ec2.delete_tags.assert_called_once_with(
            Resources=["i-0abc123def4567890"],
            Tags=[{"Key": "IncidentStatus", "Value": "Isolating"}],
        )
        self.ec2.create_snapshot.assert_not_called()

    def test_snapshot_failure_does_not_block_isolation(self):
        self.ec2.create_snapshot.side_effect = client_error("SnapshotLimitExceeded")
        result = self.run_handler(load_event("guardduty_ec2_finding.json"))
        self.assertEqual(result["status"], "isolation_initiated")
        self.assertEqual(result["snapshot_ids"], [])

    # ---- notifications
    def test_sns_notification_sent_and_failure_is_tolerated(self):
        self.consts(SNS_TOPIC_ARN="arn:aws:sns:us-east-1:111122223333:soar-alerts")
        self.sns.publish.side_effect = client_error("AuthorizationError")
        result = self.run_handler(load_event("guardduty_ec2_finding.json"))
        self.assertEqual(result["status"], "isolation_initiated")
        self.assertEqual(self.sns.publish.call_count, 1)
        self.assertEqual(
            self.sns.publish.call_args.kwargs["TopicArn"], "arn:aws:sns:us-east-1:111122223333:soar-alerts"
        )


# --------------------------------------------------------------------------- IAM
class IamContainmentTests(BaseLambdaTest):
    MODULE_PATH = "lambdas/iam_key_rotation/lambda_function.py"
    CLIENTS = ("iam", "secrets", "sns", "securityhub")
    DENY_ALL = "arn:aws:iam::aws:policy/AWSDenyAll"

    def setUp(self):
        super().setUp()
        self.iam.list_user_tags.return_value = {"Tags": []}
        self.iam.list_role_tags.return_value = {"Tags": []}
        self.iam.list_access_keys.return_value = {
            "AccessKeyMetadata": [{"AccessKeyId": "AKIAIOSFODNN7EXAMPLE", "Status": "Active"}]
        }
        self.iam.create_access_key.return_value = {
            "AccessKey": {"AccessKeyId": "AKIANEWKEY1234567890", "SecretAccessKey": "super-secret-value"}
        }

    # ---- contain mode (default)
    def test_contain_mode_denies_all_and_deactivates_key_without_new_key(self):
        result = self.run_handler(load_event("guardduty_iam_finding.json"))
        self.assertEqual(result["status"], "user_contained")
        self.iam.attach_user_policy.assert_called_once_with(UserName="test-leaked-user", PolicyArn=self.DENY_ALL)
        self.iam.update_access_key.assert_called_once_with(
            UserName="test-leaked-user", AccessKeyId="AKIAIOSFODNN7EXAMPLE", Status="Inactive"
        )
        self.iam.create_access_key.assert_not_called()
        tags = {t["Key"]: t["Value"] for t in self.iam.tag_user.call_args.kwargs["Tags"]}
        self.assertEqual(tags["IncidentStatus"], "Contained")
        self.assertEqual(tags["LastIncidentId"], "gd-finding-iam-0001")

    def test_contain_mode_still_blocks_user_when_no_active_keys(self):
        self.iam.list_access_keys.return_value = {
            "AccessKeyMetadata": [{"AccessKeyId": "AKIAIOSFODNN7EXAMPLE", "Status": "Inactive"}]
        }
        result = self.run_handler(load_event("guardduty_iam_finding.json"))
        self.assertEqual(result["status"], "user_contained")
        self.iam.attach_user_policy.assert_called_once()
        self.iam.update_access_key.assert_not_called()

    # ---- rotate mode
    def test_rotate_mode_stores_new_key_in_secrets_manager_and_never_leaks_it(self):
        self.consts(RESPONSE_MODE="rotate")
        with self.assertLogs(level="INFO") as logs:
            result = self.run_handler(load_event("guardduty_iam_finding.json"))
        self.assertEqual(result["status"], "key_rotated")
        self.assertEqual(result["new_key_id"], "AKIANEWKEY1234567890")
        self.assertEqual(result["secret_name"], "soar/rotated-keys/test-leaked-user")
        self.assertNotIn("super-secret-value", json.dumps(result))
        self.assertNotIn("super-secret-value", "\n".join(logs.output))
        stored = json.loads(self.secrets.create_secret.call_args.kwargs["SecretString"])
        self.assertEqual(stored["SecretAccessKey"], "super-secret-value")
        self.iam.attach_user_policy.assert_not_called()

    def test_rotate_mode_respects_two_key_limit(self):
        self.consts(RESPONSE_MODE="rotate")
        self.iam.list_access_keys.return_value = {
            "AccessKeyMetadata": [
                {"AccessKeyId": "AKIAIOSFODNN7EXAMPLE", "Status": "Active"},
                {"AccessKeyId": "AKIAOTHERKEY0000001", "Status": "Active"},
            ]
        }
        result = self.run_handler(load_event("guardduty_iam_finding.json"))
        self.assertEqual(result["replacement_skipped"], "key_limit_reached")
        self.iam.create_access_key.assert_not_called()
        self.assertEqual(self.iam.update_access_key.call_count, 1)  # only the leaked key

    def test_rotate_mode_overwrites_existing_secret(self):
        self.consts(RESPONSE_MODE="rotate")
        self.secrets.create_secret.side_effect = client_error("ResourceExistsException")
        self.run_handler(load_event("guardduty_iam_finding.json"))
        self.secrets.put_secret_value.assert_called_once()

    def test_rotate_mode_deactivates_new_key_if_secret_cannot_be_stored(self):
        self.consts(RESPONSE_MODE="rotate")
        self.secrets.create_secret.side_effect = client_error("AccessDeniedException")
        with self.assertRaises(ClientError):
            self.run_handler(load_event("guardduty_iam_finding.json"))
        statuses = {
            c.kwargs["AccessKeyId"]: c.kwargs["Status"] for c in self.iam.update_access_key.call_args_list
        }
        self.assertEqual(statuses["AKIANEWKEY1234567890"], "Inactive")

    def test_rotate_mode_skips_when_key_already_inactive(self):
        self.consts(RESPONSE_MODE="rotate")
        self.iam.list_access_keys.return_value = {
            "AccessKeyMetadata": [{"AccessKeyId": "AKIAIOSFODNN7EXAMPLE", "Status": "Inactive"}]
        }
        result = self.run_handler(load_event("guardduty_iam_finding.json"))
        self.assertEqual(result["status"], "skipped_already_inactive")

    # ---- roles (e.g. instance credential exfiltration)
    def test_assumed_role_gets_sessions_revoked(self):
        result = self.run_handler(load_event("guardduty_iam_role_finding.json"))
        self.assertEqual(result["status"], "role_sessions_revoked")
        kwargs = self.iam.put_role_policy.call_args.kwargs
        self.assertEqual(kwargs["RoleName"], "app-role")
        policy = json.loads(kwargs["PolicyDocument"])
        self.assertIn("aws:TokenIssueTime", policy["Statement"][0]["Condition"]["DateLessThan"])
        self.iam.tag_role.assert_called_once()
        self.iam.list_access_keys.assert_not_called()
        self.iam.update_access_key.assert_not_called()

    def test_protected_role_is_not_touched_but_analyst_is_notified(self):
        self.consts(PROTECTED_ROLES={"app-role"}, SNS_TOPIC_ARN="arn:aws:sns:us-east-1:111122223333:t")
        result = self.run_handler(load_event("guardduty_iam_role_finding.json"))
        self.assertEqual(result["status"], "skipped_protected_principal")
        self.iam.put_role_policy.assert_not_called()
        self.sns.publish.assert_called_once()

    # ---- guardrails
    def test_protected_user_is_skipped(self):
        result = self.run_handler({"user_name": "break-glass-admin", "incident_id": "t-1"})
        self.assertEqual(result["status"], "skipped_protected_principal")
        self.iam.attach_user_policy.assert_not_called()
        self.iam.update_access_key.assert_not_called()

    def test_root_account_requires_manual_action(self):
        event = {
            "detail": {
                "id": "gd-root-1", "type": "Policy:IAMUser/RootCredentialUsage", "severity": 8,
                "resource": {"accessKeyDetails": {"userType": "Root", "userName": "Root"}},
            }
        }
        self.assertEqual(self.run_handler(event)["status"], "skipped_root_account")

    def test_low_severity_finding_is_skipped(self):
        event = load_event("guardduty_iam_finding.json")
        event["detail"]["severity"] = 2
        self.assertEqual(self.run_handler(event)["status"], "skipped_by_policy")
        self.iam.list_access_keys.assert_not_called()

    def test_duplicate_incident_is_skipped(self):
        self.iam.list_user_tags.return_value = {
            "Tags": [
                {"Key": "IncidentStatus", "Value": "Contained"},
                {"Key": "LastIncidentId", "Value": "gd-finding-iam-0001"},
            ]
        }
        result = self.run_handler(load_event("guardduty_iam_finding.json"))
        self.assertEqual(result["status"], "skipped_duplicate_incident")
        self.iam.attach_user_policy.assert_not_called()

    def test_custom_action_from_security_hub_bypasses_severity_gate(self):
        result = self.run_handler(load_event("securityhub_iam_custom_action.json"))
        self.assertEqual(result["status"], "user_contained")
        self.assertEqual(result["user_name"], "test-leaked-user")
        self.securityhub.batch_update_findings.assert_called_once()

    def test_dry_run_makes_no_changes(self):
        self.consts(DRY_RUN=True)
        result = self.run_handler(load_event("guardduty_iam_finding.json"))
        self.assertEqual(result["status"], "dry_run")
        self.assertEqual(result["would_deactivate_keys"], ["AKIAIOSFODNN7EXAMPLE"])
        self.iam.attach_user_policy.assert_not_called()
        self.iam.update_access_key.assert_not_called()
        self.iam.tag_user.assert_not_called()
        self.iam.create_access_key.assert_not_called()

    # ---- error handling
    def test_missing_principal_returns_needs_manual_review_instead_of_crashing(self):
        self.iam.list_user_tags.side_effect = client_error("NoSuchEntity")
        result = self.run_handler(load_event("guardduty_iam_finding.json"))
        self.assertEqual(result["status"], "needs_manual_review")
        self.assertEqual(result["reason"], "NoSuchEntity")

    def test_unexpected_iam_error_is_raised_so_alarm_and_retry_happen(self):
        self.iam.update_access_key.side_effect = client_error("AccessDenied")
        with self.assertRaises(ClientError):
            self.run_handler(load_event("guardduty_iam_finding.json"))

    def test_event_without_principal_returns_400(self):
        self.assertEqual(self.run_handler({"detail": {}})["statusCode"], 400)


if __name__ == "__main__":
    unittest.main()
