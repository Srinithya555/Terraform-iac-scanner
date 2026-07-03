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

## Try it immediately

```bash
python scripts/scan_cli.py fixtures/vulnerable.tf
# 10 findings: public S3 ACL, SSH/RDP open to the world, an "all ports
# open" security group, a hardcoded DB password, an unencrypted EBS
# volume, a full-admin IAM policy (caught even inside a jsonencode() call
# via visible-text matching), missing S3 encryption, missing versioning.

python scripts/scan_cli.py fixtures/secure.tf
# 0 findings — same resource types, correctly configured.
```

## Running the tests

```bash
pytest tests/ -v
```

36 tests: 13 on the parser itself (including the specific edge cases that
broke during development — see "What I actually verified" below), 23 on
the security rules, covering both the vulnerable and secure fixture
patterns plus boundary cases (a security group with zero ingress blocks,
multiple ingress blocks in a list vs. a single dict, a policy value under
the hardcoded-secret length threshold that should NOT be flagged).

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

## What I actually verified — including a real bug I caught mid-build

Full transparency, consistent with every project in this series:

- ✅ **Verified through active bug-hunting, not just happy-path testing**:
  while building the parser, I deliberately stress-tested it against a
  realistic `jsonencode({...})` IAM policy block (very common in real
  Terraform) and found it genuinely broke — the inner keys of the
  jsonencode call were leaking into the parent resource's top-level
  attributes as spurious, wrong data. I fixed this by detecting
  unbalanced brace/paren/bracket depth and capturing such expressions as
  opaque text instead, then re-tested to confirm both the fix (no more
  leaked keys) and that it didn't break legitimate multi-line lists
  (which use the same "opens > closes" detection path but needed to stay
  parsed as real lists, not opaque text). This bug and fix are documented
  in the parser code itself, not just this README.
- ✅ **Verified**: all 36 tests pass. Ran the CLI directly against both
  fixtures and confirmed correct findings counts, correct risk scores,
  and correct exit codes (1 for the vulnerable fixture at `--fail-on
  CRITICAL`, 0 for the secure fixture).
- ✅ **Verified the IAM wildcard detection works even through the opaque
  jsonencode capture** — because the wildcard `Action = "*"` text is
  still present as a literal substring inside the captured opaque string,
  the rule correctly catches it via text matching even though the parser
  never structurally parsed the policy's JSON.

## Known limitations (real ones, not hedging)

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
  configuration (which gives fully-resolved values, including variables)
  — worth mentioning as the obvious evolution path in an interview rather
  than presenting the custom parser as the "right" long-term architecture.

## License

MIT — see [LICENSE](./LICENSE).
