#!/usr/bin/env python3
"""
Usage:
    python scripts/scan_cli.py path/to/main.tf
    python scripts/scan_cli.py path/to/main.tf --json
    python scripts/scan_cli.py path/to/main.tf --fail-on HIGH

Exit codes (CI-gating friendly, same convention as the other scanners in
this portfolio): 0 = no findings at/above threshold, 1 = findings at/above
threshold, 2 = file couldn't be read/parsed.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from iac_scanner.engine import scan_file
from iac_scanner.report import print_text_report, to_json_report
from iac_scanner.models import Severity

SEVERITY_RANK = {s.name: s.value for s in Severity}


def main():
    parser = argparse.ArgumentParser(description="Scan a Terraform file for security misconfigurations.")
    parser.add_argument("tf_file", help="Path to a .tf file")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], default="HIGH")
    args = parser.parse_args()

    try:
        findings = scan_file(args.tf_file)
    except FileNotFoundError:
        print(f"ERROR: file not found: {args.tf_file}", file=sys.stderr)
        sys.exit(2)

    if args.json:
        print(to_json_report(findings))
    else:
        print_text_report(findings)

    threshold = Severity[args.fail_on].value
    should_fail = any(f.severity.value >= threshold for f in findings)
    sys.exit(1 if should_fail else 0)


if __name__ == "__main__":
    main()
