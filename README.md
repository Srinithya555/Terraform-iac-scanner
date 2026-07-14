# Terraform / IaC Security Scanner

Static analysis for Terraform `.tf` files — catches security
misconfigurations (public S3 ACLs, wide-open security groups, hardcoded
secrets, unencrypted volumes, overly permissive IAM policies) **before
`terraform apply` ever runs.** This is the "shift-left" counterpart to my
`aws-cspm-scanner` project: that one catches misconfigurations already
deployed; this one catches the same class of issues in code review,
before they're deployed at all.

## The interesting engineering decision: a from-scratch HCL parser

There's no HCL parsing library available in a dependency-free Python
environment (`python-hcl2` exists but is a real external dependency), so
`iac_scanner/parser.py` implements a minimal parser for the subset of HCL
needed to extract `resource` blocks: brace-depth tracking (not naive
regex, which breaks on nested blocks), recursive nested-block parsing,
and repeated-block-name-becomes-a-list handling (matching how Terraform
itself treats multiple `ingress { }` blocks in one security group).

**This is explicitly NOT a full HCL grammar implementation** — see
"Known limitations" below and the extensive comments in `parser.py`. The
honest scope: it handles literal values and nested blocks correctly (the
common case for security-relevant attributes), and safely — rather than
silently incorrectly — handles function-call expressions like
`jsonencode(...)` by capturing them as opaque text instead of corrupting
the parent block's data.

## Setup

```bash
git clone <your-fork-url>
cd terraform-iac-scanner
pip install -r requirements.txt   # only pytest — the scanner itself has zero dependencies
```

## Usage

```bash
python scripts/scan_cli.py path/to/main.tf
python scripts/scan_cli.py path/to/main.tf --json
python scripts/scan_cli.py path/to/main.tf --fail-on CRITICAL   # CI gating
```

## Running the tests

```bash
pytest tests/ -v
```

## Screenshots

### Vulnerable Terraform file — 10 findings
<details>
<summary>Click to expand full scan output (risk score 100/100, 10 findings)</summary>

```
========================================================================
TERRAFORM SECURITY SCAN REPORT
========================================================================

Risk score: 100/100  (10 findings)

[91m--- CRITICAL (7) ---[0m
  [TF-S3-001] resource "aws_s3_bucket" "public_assets"
      S3 bucket ACL set to 'public-read'
      Bucket 'public_assets' has acl = "public-read" ù this makes the bucket world-readable (or writable) the moment it's deployed, before any application logic runs.
      Fix: Set acl = "private" and use bucket policies scoped to specific principals if selective access is needed.

  [TF-SG-001] resource "aws_security_group" "legacy_bastion"
      SSH (port 22) open to the internet in Terraform
      Security group 'legacy_bastion' has an ingress rule allowing SSH from {'0.0.0.0/0'} ù this will be internet-exposed the moment this is applied.
      Fix: Restrict the cidr_blocks for SSH to specific known ranges.

  [TF-SG-001] resource "aws_security_group" "wide_open"
      SSH (port 22) open to the internet in Terraform
      Security group 'wide_open' has an ingress rule allowing SSH from {'0.0.0.0/0'} ù this will be internet-exposed the moment this is applied.
      Fix: Restrict the cidr_blocks for SSH to specific known ranges.

  [TF-SG-001] resource "aws_security_group" "wide_open"
      RDP (port 3389) open to the internet in Terraform
      Security group 'wide_open' has an ingress rule allowing RDP from {'0.0.0.0/0'} ù this will be internet-exposed the moment this is applied.
      Fix: Restrict the cidr_blocks for RDP to specific known ranges.

  [TF-SG-002] resource "aws_security_group" "wide_open"
      All ports/protocols open to the internet in Terraform
      Security group 'wide_open' allows ALL traffic from {'0.0.0.0/0'}.
      Fix: Replace with specific ingress rules for only the required ports.

  [TF-GEN-001] resource "aws_db_instance" "primary"
      Possible hardcoded secret in attribute 'master_password'
      Resource 'primary' has master_password set to a literal string value rather than a variable reference ù this value is permanently in version control history once committed.
      Fix: Use a variable instead: master_password = var.master_password and supply the actual value via a .tfvars file excluded from git, or a secrets manager data source.

  [TF-GEN-003] resource "aws_iam_policy" "legacy_admin"
      IAM policy grants Action:* Resource:* (full admin)
      Policy 'legacy_admin' contains a statement with wildcard Action and Resource ù full administrative access.
      Fix: Scope the policy to specific actions and resource ARNs.

[93m--- MEDIUM (2) ---[0m
  [TF-S3-003] resource "aws_s3_bucket" "public_assets"
      No default encryption configuration
      Bucket 'public_assets' has no server_side_encryption_configuration block ù objects uploaded without an explicit encryption header are stored unencrypted.
      Fix: Add a server_side_encryption_configuration block with SSE-S3 or SSE-KMS.

  [TF-GEN-002] resource "aws_ebs_volume" "data_volume"
      EBS volume without encryption explicitly enabled
      Resource 'data_volume' does not set encrypted = true. Data at rest on this volume is not encrypted by default unless the account has EBS encryption-by-default enabled account-wide.
      Fix: Set encrypted = true explicitly, or enable EBS encryption by default at the account level (and don't rely on the latter alone being obvious to future readers of this file).

[94m--- LOW (1) ---[0m
  [TF-S3-002] resource "aws_s3_bucket" "public_assets"
      S3 bucket versioning not enabled
      Bucket 'public_assets' has no versioning block (or versioning.enabled is not explicitly true). Accidental deletes or overwrites can't be recovered from.
      Fix: Add a versioning { enabled = true } block.

```
![Vulnerable scan (top)](screenshots/vulnerable-scan-output.png)
</details>

Real captured output of `python scripts/scan_cli.py fixtures/vulnerable.tf`
— risk score 100/100 across 10 findings.

### Secure Terraform file — 0 findings
![Secure scan](screenshots/secure-scan.png)
`python scripts/scan_cli.py fixtures/secure.tf` — same resource types as
the vulnerable file, correctly configured, produces zero findings. This
confirms the scanner isn't just "always fire" — it genuinely
distinguishes good configuration from bad.

### Tested against a hand-written file, not just the bundled fixtures
![Custom Terraform scan](screenshots/custom-tf-scan.png)
Wrote a small standalone `.tf` file from scratch (an S3 bucket with a
public ACL, no encryption, no versioning) and scanned it directly —
correctly flagged all three issues with a risk score of 55/100. This
proves the parser genuinely parses Terraform syntax rather than being
hardcoded to recognize only the fixtures shipped with this repo.

### Test suite
![pytest passing](screenshots/pytest-passing.png)
`pytest tests/ -v` — all 36 tests passing across the parser and all
three rule modules.

36 tests: 13 on the parser itself (including the specific edge cases that
broke during development), 23 on the security rules, covering both the
vulnerable and secure fixture patterns plus boundary cases (a security
group with zero ingress blocks, multiple ingress blocks in a list vs. a
single dict, a policy value under the hardcoded-secret length threshold
that should NOT be flagged).

## What each rule set checks

**S3** (`iac_scanner/rules/s3_rules.py`) — public ACL, versioning
disabled, missing default encryption.

**Security Groups** (`security_group_rules.py`) — SSH/RDP open to
0.0.0.0/0 or ::/0, all-ports/all-protocols open to the world. Handles the
parser's dict-vs-list distinction for single vs. multiple `ingress`
blocks transparently.

**General** (`general_rules.py`) — hardcoded secrets (any attribute whose
key looks like `password`/`secret`/`api_key`/etc. with a literal string
value rather than a variable reference), unencrypted EBS volumes (checked
both as a standalone `aws_ebs_volume` resource and inside an
`aws_instance`'s `root_block_device` block), and IAM policies with
visible `Action:* Resource:*` wildcards.

## Testing status

- ✅ Ran the scanner against the bundled vulnerable and secure fixtures —
  10 findings on vulnerable.tf, 0 on secure.tf, exactly as expected.
- ✅ Also wrote a standalone `.tf` file from scratch and scanned it
  directly — confirms the parser handles genuinely new Terraform syntax,
  not just the shipped fixtures.
- ✅ All 36 tests pass.
- ✅ **A real bug caught during development**: while building the
  parser, I deliberately stress-tested it against a realistic
  `jsonencode({...})` IAM policy block (very common in real Terraform)
  and found it genuinely broke — the inner keys of the jsonencode call
  were leaking into the parent resource's top-level attributes as
  spurious, wrong data. Fixed by detecting unbalanced brace/paren/bracket
  depth and capturing such expressions as opaque text instead, then
  re-tested to confirm both the fix and that it didn't break legitimate
  multi-line lists.

## Limitations (real ones, not hedging)

- **Not a full HCL parser.** Values built through Terraform's expression
  language — ternaries, function calls (other than the specific
  `jsonencode` opaque-capture case), `for` expressions, variable
  interpolation like `"${var.x}-suffix"` — are captured as raw
  unparsed text, not evaluated. A conditional like
  `acl = var.env == "prod" ? "private" : "public-read"` will not be
  recognized as potentially-public by `check_public_acl`, because the
  parser sees the whole ternary expression as one opaque string, not the
  literal value `"public-read"`.
- **IAM wildcard detection is text-matching, not JSON-structural**, for
  the reason above — it will miss a wildcard policy built entirely from
  variables with no literal `"*"` substring visible in the source.
- **Single-file scanning** — no cross-file variable resolution (e.g. a
  `.tfvars` file setting a variable referenced in `main.tf`).
- The natural production-grade next step is swapping this parser for
  `python-hcl2` or shelling out to `terraform show -json` on a planned
  configuration (which gives fully-resolved values, including variables).

## License

MIT — see [LICENSE](./LICENSE).
