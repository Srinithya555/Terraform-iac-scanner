"""
Rules for aws_s3_bucket resources parsed from Terraform. Operates on
ResourceBlock objects from iac_scanner.parser — same normalized-data
philosophy as the other projects in this series: rules never touch the
raw HCL text, only the parsed attribute dict.
"""
from iac_scanner.models import Finding, Severity


def check_public_acl(resources: list) -> list:
    findings = []
    for r in resources:
        if r.resource_type != "aws_s3_bucket":
            continue
        acl = r.attributes.get("acl")
        if acl in ("public-read", "public-read-write"):
            findings.append(Finding(
                resource_type="aws_s3_bucket", resource_id=r.resource_name, rule_id="TF-S3-001",
                severity=Severity.CRITICAL,
                title=f"S3 bucket ACL set to '{acl}'",
                description=f"Bucket '{r.resource_name}' has acl = \"{acl}\" — this makes the "
                             "bucket world-readable (or writable) the moment it's deployed, "
                             "before any application logic runs.",
                remediation='Set acl = "private" and use bucket policies scoped to specific '
                             "principals if selective access is needed.",
                file_hint=f'resource "aws_s3_bucket" "{r.resource_name}"',
            ))
    return findings


def check_versioning_disabled(resources: list) -> list:
    findings = []
    for r in resources:
        if r.resource_type != "aws_s3_bucket":
            continue
        versioning = r.attributes.get("versioning")
        enabled = isinstance(versioning, dict) and versioning.get("enabled") is True
        if not enabled:
            findings.append(Finding(
                resource_type="aws_s3_bucket", resource_id=r.resource_name, rule_id="TF-S3-002",
                severity=Severity.LOW,
                title="S3 bucket versioning not enabled",
                description=f"Bucket '{r.resource_name}' has no versioning block (or "
                             "versioning.enabled is not explicitly true). Accidental deletes "
                             "or overwrites can't be recovered from.",
                remediation='Add a versioning { enabled = true } block.',
                file_hint=f'resource "aws_s3_bucket" "{r.resource_name}"',
            ))
    return findings


def check_missing_encryption(resources: list) -> list:
    findings = []
    for r in resources:
        if r.resource_type != "aws_s3_bucket":
            continue
        if "server_side_encryption_configuration" not in r.attributes:
            findings.append(Finding(
                resource_type="aws_s3_bucket", resource_id=r.resource_name, rule_id="TF-S3-003",
                severity=Severity.MEDIUM,
                title="No default encryption configuration",
                description=f"Bucket '{r.resource_name}' has no "
                             "server_side_encryption_configuration block — objects uploaded "
                             "without an explicit encryption header are stored unencrypted.",
                remediation="Add a server_side_encryption_configuration block with SSE-S3 or SSE-KMS.",
                file_hint=f'resource "aws_s3_bucket" "{r.resource_name}"',
            ))
    return findings


ALL_S3_RULES = [check_public_acl, check_versioning_disabled, check_missing_encryption]


def run_s3_rules(resources: list) -> list:
    findings = []
    for rule in ALL_S3_RULES:
        findings.extend(rule(resources))
    return findings
