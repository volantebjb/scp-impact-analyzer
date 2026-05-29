data "aws_iam_policy_document" "assume_ec2" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "deploy" {
  source_policy_documents = [data.aws_iam_policy_document.base.json]

  statement {
    sid       = "ManageControlTowerRoles"
    actions   = ["iam:PutRolePolicy", "iam:AttachRolePolicy"]
    resources = ["arn:aws:iam::*:role/aws-controltower-*"]
  }

  statement {
    sid         = "EverythingButIam"
    not_actions = ["iam:*"]
    resources   = ["*"]
  }
}

data "aws_iam_policy_document" "base" {
  statement {
    sid       = "ReadParameters"
    actions   = ["ssm:GetParameter"]
    resources = ["arn:aws:ssm:${var.region}:${var.account_id}:parameter/app/*"]
  }
}
