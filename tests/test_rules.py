import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from iac_scanner.parser import ResourceBlock
from iac_scanner.rules.s3_rules import check_public_acl, check_versioning_disabled, check_missing_encryption
from iac_scanner.rules.security_group_rules import check_admin_ports_open_to_world, check_all_traffic_open
from iac_scanner.rules.general_rules import (
    check_hardcoded_secrets, check_unencrypted_ebs_volume, check_iam_policy_wildcard_in_visible_text,
)
from iac_scanner.models import Severity


class TestS3Rules:
    def test_public_read_acl_flagged(self):
        r = ResourceBlock("aws_s3_bucket", "b", {"acl": "public-read"})
        findings = check_public_acl([r])
        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL

    def test_private_acl_not_flagged(self):
        r = ResourceBlock("aws_s3_bucket", "b", {"acl": "private"})
        assert check_public_acl([r]) == []

    def test_non_s3_resource_ignored(self):
        r = ResourceBlock("aws_instance", "i", {"acl": "public-read"})
        assert check_public_acl([r]) == []

    def test_versioning_missing_flagged(self):
        r = ResourceBlock("aws_s3_bucket", "b", {})
        findings = check_versioning_disabled([r])
        assert len(findings) == 1

    def test_versioning_enabled_not_flagged(self):
        r = ResourceBlock("aws_s3_bucket", "b", {"versioning": {"enabled": True}})
        assert check_versioning_disabled([r]) == []

    def test_versioning_present_but_false_still_flagged(self):
        r = ResourceBlock("aws_s3_bucket", "b", {"versioning": {"enabled": False}})
        assert len(check_versioning_disabled([r])) == 1

    def test_missing_encryption_flagged(self):
        r = ResourceBlock("aws_s3_bucket", "b", {})
        assert len(check_missing_encryption([r])) == 1

    def test_present_encryption_not_flagged(self):
        r = ResourceBlock("aws_s3_bucket", "b", {"server_side_encryption_configuration": {}})
        assert check_missing_encryption([r]) == []


class TestSecurityGroupRules:
    def test_ssh_open_flagged(self):
        r = ResourceBlock("aws_security_group", "sg", {
            "ingress": {"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}
        })
        findings = check_admin_ports_open_to_world([r])
        assert len(findings) == 1
        assert "SSH" in findings[0].title

    def test_ssh_restricted_cidr_not_flagged(self):
        r = ResourceBlock("aws_security_group", "sg", {
            "ingress": {"from_port": 22, "to_port": 22, "cidr_blocks": ["10.0.0.0/24"]}
        })
        assert check_admin_ports_open_to_world([r]) == []

    def test_multiple_ingress_blocks_as_list_handled(self):
        r = ResourceBlock("aws_security_group", "sg", {
            "ingress": [
                {"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]},
                {"from_port": 443, "to_port": 443, "cidr_blocks": ["10.0.0.0/16"]},
            ]
        })
        findings = check_admin_ports_open_to_world([r])
        assert len(findings) == 1  # only the SSH one should be flagged

    def test_no_ingress_does_not_crash(self):
        r = ResourceBlock("aws_security_group", "sg", {})
        assert check_admin_ports_open_to_world([r]) == []

    def test_all_traffic_protocol_negative_one_flagged(self):
        r = ResourceBlock("aws_security_group", "sg", {
            "ingress": {"protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}
        })
        findings = check_all_traffic_open([r])
        assert len(findings) == 1

    def test_specific_port_not_flagged_as_all_traffic(self):
        r = ResourceBlock("aws_security_group", "sg", {
            "ingress": {"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": ["0.0.0.0/0"]}
        })
        assert check_all_traffic_open([r]) == []


class TestGeneralRules:
    def test_hardcoded_password_flagged(self):
        r = ResourceBlock("aws_db_instance", "db", {"master_password": "hardcoded-secret-value-123"})
        findings = check_hardcoded_secrets([r])
        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL

    def test_variable_reference_not_flagged(self):
        r = ResourceBlock("aws_db_instance", "db", {"master_password": "var.db_password"})
        assert check_hardcoded_secrets([r]) == []

    def test_short_value_not_flagged_as_secret(self):
        """Values under the length threshold shouldn't false-positive —
        e.g. a short config word, not an actual secret value."""
        r = ResourceBlock("aws_db_instance", "db", {"password_policy": "strict"})  # 6 chars, under threshold
        assert check_hardcoded_secrets([r]) == []

    def test_ebs_unencrypted_flagged(self):
        r = ResourceBlock("aws_ebs_volume", "v", {"size": 100})
        assert len(check_unencrypted_ebs_volume([r])) == 1

    def test_ebs_encrypted_not_flagged(self):
        r = ResourceBlock("aws_ebs_volume", "v", {"encrypted": True})
        assert check_unencrypted_ebs_volume([r]) == []

    def test_instance_root_block_device_encryption_checked(self):
        r = ResourceBlock("aws_instance", "i", {"root_block_device": {"encrypted": True}})
        assert check_unencrypted_ebs_volume([r]) == []

    def test_instance_root_block_device_unencrypted_flagged(self):
        r = ResourceBlock("aws_instance", "i", {"root_block_device": {"encrypted": False}})
        assert len(check_unencrypted_ebs_volume([r])) == 1

    def test_iam_wildcard_policy_flagged(self):
        r = ResourceBlock("aws_iam_policy", "p", {
            "policy": 'jsonencode({ Statement = [{ Effect = "Allow" Action = "*" Resource = "*" }] })'
        })
        findings = check_iam_policy_wildcard_in_visible_text([r])
        assert len(findings) == 1

    def test_iam_scoped_policy_not_flagged(self):
        r = ResourceBlock("aws_iam_policy", "p", {
            "policy": 'jsonencode({ Statement = [{ Effect = "Allow" Action = ["s3:GetObject"] Resource = ["arn:aws:s3:::b/*"] }] })'
        })
        assert check_iam_policy_wildcard_in_visible_text([r]) == []
