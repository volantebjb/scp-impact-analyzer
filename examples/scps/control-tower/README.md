# Control Tower SCP examples

These files follow the public AWS Control Tower control reference (mandatory controls and
the landing zone Region deny control). They are for tests and demos.

Your landing zone may use a newer version of a control, other governed Regions or other
exempt roles. Before a real move, export the SCPs of the target OU and use those:

```sh
aws organizations list-policies-for-target --target-id <ou-id> --filter SERVICE_CONTROL_POLICY
aws organizations describe-policy --policy-id <p-id> > scps/<name>.json
```

| File | Control | What it denies |
|---|---|---|
| `region-deny.json` | `AWS-GR_REGION_DENY` | Every action outside the global-service `NotAction` list, outside `us-east-1` and `us-west-2` |
| `protect-iam-roles.json` | `AWS-GR_IAM_ROLE_CHANGE_PROHIBITED` | Changes to Control Tower roles |
| `protect-cloudtrail.json` | `AWS-GR_CLOUDTRAIL_ENABLED` | Changes to the Control Tower trail |
| `protect-config.json` | `AWS-GR_CONFIG_ENABLED`, `AWS-GR_CONFIG_RULE_TAGS_POLICY` | Turning off AWS Config, changing Control Tower tags |
| `protect-log-groups.json` | `AWS-GR_LOG_GROUP_POLICY` | Deleting Control Tower log groups |
