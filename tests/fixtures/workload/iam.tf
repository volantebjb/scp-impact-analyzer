resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = data.aws_iam_policy_document.assume_ec2.json
}

resource "aws_iam_role_policy" "app_data" {
  name = "app-data"
  role = aws_iam_role.app.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadWriteData"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = ["${aws_s3_bucket.data.arn}/*"]
      },
      {
        Sid      = "DescribeOnlyInHomeRegion"
        Effect   = "Allow"
        Action   = "ec2:Describe*"
        Resource = "*"
        Condition = {
          StringEquals = { "aws:RequestedRegion" = "us-east-1" }
        }
      }
    ]
  })
}

resource "aws_iam_role" "pipeline" {
  name = "deploy-pipeline"
  path = "/ci/"
  assume_role_policy = data.aws_iam_policy_document.assume_ec2.json
  managed_policy_arns = ["arn:aws:iam::aws:policy/ReadOnlyAccess"]
}

resource "aws_iam_policy" "deploy" {
  name   = "deploy"
  policy = data.aws_iam_policy_document.deploy.json
}

resource "aws_iam_role_policy_attachment" "pipeline_deploy" {
  role       = aws_iam_role.pipeline.name
  policy_arn = aws_iam_policy.deploy.arn
}

# The Control Tower execution role is created by Control Tower, not by this code
resource "aws_iam_role_policy_attachment" "ct_deploy" {
  role       = "AWSControlTowerExecution"
  policy_arn = aws_iam_policy.deploy.arn
}

resource "aws_iam_policy" "unused" {
  name   = "unused-logs"
  policy = file("${path.module}/policies/logs.json")
}

resource "aws_iam_user" "ops" {
  name = "ops-user"
}

resource "aws_iam_group" "ops" {
  name = "ops"
}

resource "aws_iam_group_membership" "ops" {
  name  = "ops-members"
  group = aws_iam_group.ops.name
  users = [aws_iam_user.ops.name]
}

resource "aws_iam_group_policy" "ops_trail" {
  name  = "ops-trail"
  group = aws_iam_group.ops.name
  policy = <<POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "StopAnyTrail",
      "Effect": "Allow",
      "Action": "cloudtrail:StopLogging",
      "Resource": "*"
    }
  ]
}
POLICY
}

resource "aws_iam_role" "linked" {
  name = "AWSServiceRoleForExample"
  path = "/aws-service-role/example.amazonaws.com/"
  assume_role_policy = data.aws_iam_policy_document.assume_ec2.json
  inline_policy {
    name   = "everything"
    policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
  }
}
