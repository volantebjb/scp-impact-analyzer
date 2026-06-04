# Other tools

Licenses come from each tool's LICENSE file (GitHub `spdx_id`).

## Question

Before an AWS account moves into AWS Control Tower, or gets new service control policies
(SCPs), the team wants to know: **which permissions in the Terraform code will the SCPs
take away?** The answer must come before the move, from the source code, with no access
to the target organization.

## Tools

| Tool | What it does | Offline | Reads SCPs | License |
|---|---|---|---|---|
| IAM Access Analyzer `ValidatePolicy` | Checks one policy for syntax errors and risky patterns | No (AWS API) | No | AWS service |
| Access Analyzer custom checks (`CheckNoNewAccess`, `CheckAccessNotGranted`, `CheckNoPublicAccess`) | Proves what one policy allows, with automated reasoning. Paid per check | No (AWS API) | No | AWS service |
| IAM policy simulator | Simulates requests. Can include the SCPs of the account's own organization, but [does not evaluate SCPs that have conditions](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html). The API takes no SCP as input | No (needs an account and credentials) | Partly | AWS service |
| `awslabs/terraform-iam-policy-validator` (`tf-policy-validator`) | Runs the Access Analyzer checks on `terraform show -json` output | No (boto3) | No | MIT-0 |
| `awslabs/aws-cloudformation-iam-policy-validator` | Same, for CloudFormation | No | No | MIT-0 |
| `awslabs/iam-policy-autopilot` | Writes identity policies from application code. Reads plan JSON | No (calls the AWS service reference endpoint) | No | Apache-2.0 |
| parliament (Duo Labs) | Policy linter: unknown actions, resource and condition mismatches | Yes | No | BSD-3-Clause |
| cloudsplaining (Salesforce) | Least-privilege risk report from an account export | Yes, on exported data | No | BSD-3-Clause |
| policy_sentry (Salesforce) | Writes least-privilege policies. Has an offline database of actions, resource types and condition keys | Yes | No | MIT |
| PMapper (NCC Group) | Privilege graph. Its local simulator accepts SCPs | Yes, after it collects data from a live account | Yes | AGPL-3.0 |
| iam-simulate (cloud-copilot, TypeScript library) | Simulates one request against identity, resource, SCP, RCP and boundary policies that you pass in | Yes | Yes | AGPL-3.0 |
| iam-lens (cloud-copilot) | Effective permissions across an organization, on top of iam-simulate | Yes, after `iam-collect` downloads from a live account | Yes | AGPL-3.0 |
| Headroom | The other direction: writes the SCPs and RCPs that an organization already complies with | No (scans a live organization) | Writes them | Apache-2.0 |
| policyuniverse (Netflix) | Parses statements and ARNs, expands action wildcards | Yes | No | Apache-2.0 |
| IAMSpy, iamlive, iam-floyd, Cedar | Other jobs: Z3-based analysis, recording live calls, writing policies, a different policy language | Mixed | No | Apache-2.0 / MIT |

Main finding: **no permissively licensed Python tool evaluates SCP deny statements against
the identity policies in Terraform code, offline.** The tools that do evaluate SCPs on your
own machine (PMapper, iam-simulate, iam-lens) are AGPL-3.0 (copyleft: the license would also
apply to this code). Their docs are reference only, and no code is copied.

## Control Tower SCPs

Source: AWS Control Tower control reference (mandatory controls, Region deny controls).

- **Mandatory controls** deny write actions on Control Tower resources: CloudTrail trails
  `aws-controltower-*`, AWS Config recorders and rules, EventBridge rules, Lambda functions,
  SNS topics, log groups, and IAM roles named `aws-controltower-*` or `*AWSControlTower*`.
  Most use `ArnNotLike aws:PrincipalARN` with `arn:aws:iam::*:role/AWSControlTowerExecution`
  as the exemption. IAM code is hit when a role or pipeline is allowed to change those
  resources, or uses `Resource: "*"` with those actions.
- **Region deny** (`AWS-GR_REGION_DENY` at landing zone level, `CT.MULTISERVICE.PV.1` per OU):
  `Deny` with a long `NotAction` list (global services such as `iam:*`, `sts:*`,
  `organizations:*`, `route53:*`, `cloudfront:*`), `Resource: "*"`,
  `StringNotEquals aws:RequestedRegion` = the governed Regions, and an `ArnNotLike
  aws:PrincipalARN` exemption list. This is the control that breaks most workloads, and it
  needs correct `NotAction`, Region and principal handling.
- Landing zone 4.0 adds `NotAction`-style controls on the Control Tower S3 buckets and SNS
  topics.

The tool ships these patterns as test fixtures and as examples in `examples/scps/`. They
follow the public docs. A real landing zone may differ, so export its real SCPs
(`aws organizations describe-policy`) and use those.

## RCPs and declarative policies

| Feature | What it is | Matters here? |
|---|---|---|
| Resource control policies (RCPs) | A deny ceiling on resources (S3, STS, KMS, SQS, Secrets Manager and more), for any caller | Not for identity-policy checks. A future input. |
| Declarative policies | Settings enforced by each service's control plane (for example EC2 allowed images) | No. They are not part of IAM policy evaluation. |

## Reused

| Item | Use | License |
|---|---|---|
| `python-hcl2` 7.3.1 | Runtime dependency: parse `.tf` files | MIT |
| AWS policy evaluation logic (docs) | Rules for wildcards, `NotAction`, `NotResource`, condition operators, `IfExists` | AWS documentation |
| Control Tower control text (docs) | Fixture SCPs and examples | AWS documentation |
| SARIF 2.1.0 spec | Output format for GitHub code scanning | OASIS standard |
| policy_sentry action database | **Not used now.** A later option to expand `s3:Put*` into real action names | MIT |

No code is copied from AGPL projects.

## Added here

1. **Works offline on Terraform source.** It reads `.tf` files (HCL) or `terraform show -json`
   plans. No AWS account, no credentials, no network. It can run in a git hook or any pipeline.
2. **Runs before the move.** The target SCPs come from a file. The account does not need to
   be in the organization yet.
3. **Evaluates per principal.** It links each policy to the roles, users and groups that use
   it, and builds the `aws:PrincipalArn` of each. So an exemption such as
   `ArnNotLike arn:aws:iam::*:role/AWSControlTowerExecution` is checked against the real role.
4. **Handles the hard parts of deny statements:** `*` and `?` wildcards with set logic,
   `NotAction` and `NotResource`, and conditions on `aws:PrincipalArn`,
   `aws:PrincipalAccount` and `aws:RequestedRegion` (with the Regions the workload uses).
   A condition the tool cannot decide offline makes the finding "conditional".
5. **Ranks findings** CRITICAL, HIGH, MEDIUM, LOW so the team fixes real breaks first.
6. **Reports for people and for machines:** Markdown, JSON, and SARIF (the format GitHub code
   scanning and other tools read).

## Limits

- Only identity policies in the code. AWS managed policies (`arn:aws:iam::aws:policy/...`) are
  listed as "not analyzed" because their text is not in the code.
- It does not expand action wildcards into the real action list (`s3:Put*` stays a pattern).
  Set logic on patterns gives the same answer for overlap.
- SCPs that use an allow list (no `FullAWSAccess`) are not modeled. Only Deny statements.
- In `.tf` mode, each folder is one module. Module calls are not followed. Use plan input
  for code with modules.
- SCPs do not apply to the management account or to service-linked roles. The tool does not
  know which account is the management account.
