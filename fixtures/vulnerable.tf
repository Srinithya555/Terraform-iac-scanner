resource "aws_s3_bucket" "public_assets" {
  bucket = "my-company-public-assets"
  acl    = "public-read"
}

resource "aws_s3_bucket" "internal_reports" {
  bucket = "internal-reports-bucket"
  acl    = "private"

  versioning {
    enabled = true
  }

  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
}

resource "aws_security_group" "legacy_bastion" {
  name = "legacy-bastion-sg"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "wide_open" {
  name = "misconfigured-catchall"

  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "app_tier" {
  name = "app-tier-correct"

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}

resource "aws_db_instance" "primary" {
  identifier     = "primary-db"
  engine         = "postgres"
  master_password = "hardcoded-super-secret-password-123"
}

resource "aws_ebs_volume" "data_volume" {
  availability_zone = "us-east-1a"
  size              = 100
}

resource "aws_iam_policy" "legacy_admin" {
  name = "legacy-full-admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}
