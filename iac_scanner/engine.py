from iac_scanner.parser import parse_resources
from iac_scanner.rules.s3_rules import run_s3_rules
from iac_scanner.rules.security_group_rules import run_sg_rules
from iac_scanner.rules.general_rules import run_general_rules


def scan_hcl_text(hcl_text: str) -> list:
    resources = parse_resources(hcl_text)
    findings = []
    findings.extend(run_s3_rules(resources))
    findings.extend(run_sg_rules(resources))
    findings.extend(run_general_rules(resources))
    return findings


def scan_file(path: str) -> list:
    with open(path) as f:
        return scan_hcl_text(f.read())


def compute_risk_score(findings: list, cap: int = 100) -> int:
    return min(sum(f.severity.value for f in findings), cap)
