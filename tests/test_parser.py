import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from iac_scanner.parser import parse_resources


class TestBasicParsing:
    def test_parses_single_resource_simple_attrs(self):
        hcl = '''
        resource "aws_s3_bucket" "b" {
          bucket = "my-bucket"
          acl    = "private"
        }
        '''
        resources = parse_resources(hcl)
        assert len(resources) == 1
        assert resources[0].resource_type == "aws_s3_bucket"
        assert resources[0].resource_name == "b"
        assert resources[0].attributes["bucket"] == "my-bucket"
        assert resources[0].attributes["acl"] == "private"

    def test_parses_multiple_resources(self):
        hcl = '''
        resource "aws_s3_bucket" "a" { bucket = "a" }
        resource "aws_s3_bucket" "b" { bucket = "b" }
        '''
        resources = parse_resources(hcl)
        assert len(resources) == 2

    def test_parses_boolean_values(self):
        hcl = 'resource "x" "y" { enabled = true \n disabled = false }'
        r = parse_resources(hcl)[0]
        assert r.attributes["enabled"] is True
        assert r.attributes["disabled"] is False

    def test_parses_integer_values(self):
        hcl = 'resource "x" "y" { port = 22 }'
        r = parse_resources(hcl)[0]
        assert r.attributes["port"] == 22

    def test_parses_single_line_list(self):
        hcl = 'resource "x" "y" { cidr_blocks = ["0.0.0.0/0"] }'
        r = parse_resources(hcl)[0]
        assert r.attributes["cidr_blocks"] == ["0.0.0.0/0"]

    def test_ignores_line_comments(self):
        hcl = '''
        resource "x" "y" {
          # a full-line comment
          bucket = "b" // trailing comment
        }
        '''
        r = parse_resources(hcl)[0]
        assert r.attributes["bucket"] == "b"

    def test_no_resources_returns_empty_list(self):
        assert parse_resources("# just a comment, no resources") == []


class TestNestedBlocks:
    def test_single_nested_block(self):
        hcl = '''
        resource "aws_s3_bucket" "b" {
          bucket = "b"
          versioning {
            enabled = true
          }
        }
        '''
        r = parse_resources(hcl)[0]
        assert r.attributes["versioning"] == {"enabled": True}

    def test_deeply_nested_blocks_three_levels(self):
        hcl = '''
        resource "aws_s3_bucket" "b" {
          server_side_encryption_configuration {
            rule {
              apply_server_side_encryption_by_default {
                sse_algorithm = "AES256"
              }
            }
          }
        }
        '''
        r = parse_resources(hcl)[0]
        assert r.attributes["server_side_encryption_configuration"]["rule"]["apply_server_side_encryption_by_default"]["sse_algorithm"] == "AES256"

    def test_repeated_nested_blocks_become_a_list(self):
        hcl = '''
        resource "aws_security_group" "sg" {
          ingress {
            from_port = 22
          }
          ingress {
            from_port = 443
          }
        }
        '''
        r = parse_resources(hcl)[0]
        assert isinstance(r.attributes["ingress"], list)
        assert len(r.attributes["ingress"]) == 2
        assert r.attributes["ingress"][0]["from_port"] == 22
        assert r.attributes["ingress"][1]["from_port"] == 443

    def test_multiline_list_inside_nested_block(self):
        hcl = '''
        resource "aws_security_group" "sg" {
          ingress {
            cidr_blocks = [
              "10.0.0.0/8",
              "192.168.0.0/16"
            ]
          }
        }
        '''
        r = parse_resources(hcl)[0]
        assert r.attributes["ingress"]["cidr_blocks"] == ["10.0.0.0/8", "192.168.0.0/16"]


class TestFunctionCallHandling:
    def test_jsonencode_captured_as_opaque_string_not_corrupting_parent(self):
        """
        Known limitation (documented in parser.py and README): jsonencode()
        expressions are captured as opaque text, not parsed into structured
        data. This test's real purpose is to confirm the SAFE failure mode:
        the inner keys of the jsonencode() call (e.g. 'Statement') must NOT
        leak into the parent resource's top-level attributes, which would
        be silently wrong data — worse than an honestly-opaque string.
        """
        hcl = '''
        resource "aws_iam_policy" "admin" {
          name = "admin-policy"
          policy = jsonencode({
            Statement = [{Effect="Allow", Action="*", Resource="*"}]
          })
        }
        '''
        r = parse_resources(hcl)[0]
        assert r.attributes["name"] == "admin-policy"
        assert isinstance(r.attributes["policy"], str)
        assert "jsonencode" in r.attributes["policy"]
        assert "Statement" not in r.attributes  # must not leak to top level


class TestRealisticFullExample:
    def test_full_s3_and_security_group_example(self):
        hcl = '''
        resource "aws_s3_bucket" "data" {
          bucket = "my-data-bucket"
          acl    = "public-read"
          versioning {
            enabled = true
          }
        }

        resource "aws_security_group" "web" {
          name = "web-sg"
          ingress {
            from_port   = 22
            to_port     = 22
            protocol    = "tcp"
            cidr_blocks = ["0.0.0.0/0"]
          }
        }
        '''
        resources = parse_resources(hcl)
        assert len(resources) == 2
        bucket = next(r for r in resources if r.resource_type == "aws_s3_bucket")
        sg = next(r for r in resources if r.resource_type == "aws_security_group")
        assert bucket.attributes["acl"] == "public-read"
        assert sg.attributes["ingress"]["cidr_blocks"] == ["0.0.0.0/0"]
