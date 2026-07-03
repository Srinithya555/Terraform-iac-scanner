"""
Rules that apply across resource types: hardcoded secrets, overly
permissive IAM policies (best-effort — see the opaque-jsonencode
limitation noted in parser.py; this rule catches the common case where
the policy is a raw HCL heredoc/string containing visible "*" wildcards,
not a case fully hidden behind unparsed jsonencode() calls), and
unencrypted EBS volumes.
"""
import re
from iac_scanner.models import Finding, Severity

_SECRET_KEY_PATTERN = re.compile(r"(password|secret|api_key|access_key|private_key)", re.IGNORECASE)
_LOOKS_LIKE_SECRET_VALUE = re.compile(r"^(?!\$\{|var\.).{8,}$")  # not a variable reference, reasonably long


def check_hardcoded_secrets(resources: list) -> list:
    findings = []
    for r in resources:
        for key, value in r.attributes.items():
            if not isinstance(value, str):
                continue
            if _SECRET_KEY_PATTERN.search(key) and _LOOKS_LIKE_SECRET_VALUE.match(value):
                findings.append(Finding(
                    resource_type=r.resource_type, resource_id=r.resource_name, rule_id="TF-GEN-001",
                    severity=Severity.CRITICAL,
                    title=f"Possible hardcoded secret in attribute '{key}'",
                    description=f"Resource '{r.resource_name}' has {key} set to a literal "
                                 "string value rather than a variable reference — this value "
                                 "is permanently in version control history once committed.",
                    remediation=f'Use a variable instead: {key} = var.{key} and supply the '
                                 "actual value via a .tfvars file excluded from git, or a "
                                 "secrets manager data source.",
                    file_hint=f'resource "{r.resource_type}" "{r.resource_name}"',
                ))
    return findings


def check_unencrypted_ebs_volume(resources: list) -> list:
    findings = []
    for r in resources:
        if r.resource_type not in ("aws_ebs_volume", "aws_instance"):
            continue
        encrypted = r.attributes.get("encrypted")
        # aws_instance may declare encryption inside a root_block_device block
        if r.resource_type == "aws_instance":
            root_bd = r.attributes.get("root_block_device")
            if isinstance(root_bd, dict):
                encrypted = root_bd.get("encrypted")
        if encrypted is not True:
            findings.append(Finding(
                resource_type=r.resource_type, resource_id=r.resource_name, rule_id="TF-GEN-002",
                severity=Severity.MEDIUM,
                title="EBS volume without encryption explicitly enabled",
                description=f"Resource '{r.resource_name}' does not set encrypted = true. "
                             "Data at rest on this volume is not encrypted by default unless "
                             "the account has EBS encryption-by-default enabled account-wide.",
                remediation="Set encrypted = true explicitly, or enable EBS encryption by "
                             "default at the account level (and don't rely on the latter alone "
                             "being obvious to future readers of this file).",
                file_hint=f'resource "{r.resource_type}" "{r.resource_name}"',
            ))
    return findings


def check_iam_policy_wildcard_in_visible_text(resources: list) -> list:
    """
    Best-effort: only catches wildcard permissions visible as literal text
    in the parsed attributes (including the opaque jsonencode() string
    captured by the parser — see parser.py's documented limitation). A
    policy built entirely through variable interpolation with no visible
    "*" substring at parse time would not be caught by this rule.
    """
    findings = []
    for r in resources:
        if r.resource_type not in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy"):
            continue
        policy_text = r.attributes.get("policy", "")
        if not isinstance(policy_text, str):
            continue
        if '"Action":"*"' in policy_text.replace(" ", "") or 'Action="*"' in policy_text.replace(" ", ""):
            if '"Resource":"*"' in policy_text.replace(" ", "") or 'Resource="*"' in policy_text.replace(" ", ""):
                findings.append(Finding(
                    resource_type=r.resource_type, resource_id=r.resource_name, rule_id="TF-GEN-003",
                    severity=Severity.CRITICAL,
                    title="IAM policy grants Action:* Resource:* (full admin)",
                    description=f"Policy '{r.resource_name}' contains a statement with "
                                 "wildcard Action and Resource — full administrative access.",
                    remediation="Scope the policy to specific actions and resource ARNs.",
                    file_hint=f'resource "{r.resource_type}" "{r.resource_name}"',
                ))
    return findings


ALL_GENERAL_RULES = [
    check_hardcoded_secrets,
    check_unencrypted_ebs_volume,
    check_iam_policy_wildcard_in_visible_text,
]


def run_general_rules(resources: list) -> list:
    findings = []
    for rule in ALL_GENERAL_RULES:
        findings.extend(rule(resources))
    return findings
