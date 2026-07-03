"""
Rules for aws_security_group resources. Handles the fact that a security
group can have ZERO, ONE, or MANY ingress/egress blocks — the parser
returns a dict for one block, a list for multiple, so these rules
normalize that into a list uniformly before checking.
"""
from iac_scanner.models import Finding, Severity

SENSITIVE_PORTS = {22: "SSH", 3389: "RDP"}
OPEN_WORLD_CIDRS = {"0.0.0.0/0", "::/0"}


def _normalize_to_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def check_admin_ports_open_to_world(resources: list) -> list:
    findings = []
    for r in resources:
        if r.resource_type != "aws_security_group":
            continue
        for ingress in _normalize_to_list(r.attributes.get("ingress")):
            if not isinstance(ingress, dict):
                continue
            cidrs = set(ingress.get("cidr_blocks", []) or [])
            if not (cidrs & OPEN_WORLD_CIDRS):
                continue
            from_port = ingress.get("from_port")
            to_port = ingress.get("to_port")
            for port, name in SENSITIVE_PORTS.items():
                if isinstance(from_port, int) and isinstance(to_port, int) and from_port <= port <= to_port:
                    findings.append(Finding(
                        resource_type="aws_security_group", resource_id=r.resource_name,
                        rule_id="TF-SG-001", severity=Severity.CRITICAL,
                        title=f"{name} (port {port}) open to the internet in Terraform",
                        description=f"Security group '{r.resource_name}' has an ingress rule "
                                     f"allowing {name} from {cidrs & OPEN_WORLD_CIDRS} — this "
                                     "will be internet-exposed the moment this is applied.",
                        remediation=f"Restrict the cidr_blocks for {name} to specific known ranges.",
                        file_hint=f'resource "aws_security_group" "{r.resource_name}"',
                    ))
    return findings


def check_all_traffic_open(resources: list) -> list:
    findings = []
    for r in resources:
        if r.resource_type != "aws_security_group":
            continue
        for ingress in _normalize_to_list(r.attributes.get("ingress")):
            if not isinstance(ingress, dict):
                continue
            cidrs = set(ingress.get("cidr_blocks", []) or [])
            protocol = str(ingress.get("protocol", ""))
            from_port, to_port = ingress.get("from_port"), ingress.get("to_port")
            is_all = protocol == "-1" or (from_port == 0 and to_port == 65535)
            if is_all and (cidrs & OPEN_WORLD_CIDRS):
                findings.append(Finding(
                    resource_type="aws_security_group", resource_id=r.resource_name,
                    rule_id="TF-SG-002", severity=Severity.CRITICAL,
                    title="All ports/protocols open to the internet in Terraform",
                    description=f"Security group '{r.resource_name}' allows ALL traffic from "
                                 f"{cidrs & OPEN_WORLD_CIDRS}.",
                    remediation="Replace with specific ingress rules for only the required ports.",
                    file_hint=f'resource "aws_security_group" "{r.resource_name}"',
                ))
    return findings


ALL_SG_RULES = [check_admin_ports_open_to_world, check_all_traffic_open]


def run_sg_rules(resources: list) -> list:
    findings = []
    for rule in ALL_SG_RULES:
        findings.extend(rule(resources))
    return findings
