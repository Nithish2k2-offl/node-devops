resource "aws_security_group" "risk_test" {
  name = "risk-test-sg"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 3306
    to_port     = 3306
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_ebs_volume" "risk_test" {
  availability_zone = "us-east-1a"
  size              = 10
  encrypted         = false
}

resource "aws_s3_bucket" "risk_test" {
  bucket = "risk-poc-vulnerable-test"
}

resource "aws_s3_bucket_versioning" "risk_test" {
  bucket = aws_s3_bucket.risk_test.id

  versioning_configuration {
    status = "Suspended"
  }
}

resource "aws_iam_policy" "excessive_permissions" {
  name = "risk-test-admin"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}