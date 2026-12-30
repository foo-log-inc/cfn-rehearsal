# Changelog

## 1.0.0

- Show counts of replacements, possible replacements, deletions and retained resources in both the text and JSON output of `run`.
- Accept an external IAM role ARN in `apps[].runsAs`. Recapture snapshots that lack the role details.
- Expand direct SAM SNS subscriptions and 81 policy templates. Narrow the conditions for reporting possible replacements for [eight RDS and Auto Scaling properties](docs/limits.md#rds-and-auto-scaling-updates).
- Report the scope of each rehearsal and flag unsupported storage reductions and SQS event source mapping timeouts.

The `@foo-log-inc/cfn-rehearsal` package installs the `cfn-rehearsal` command with `run`, `drift` and `snapshot` alongside the TypeScript API.

### Verdict changes

New names for secrets, ELBv2 load balancers and target groups, and EC2 security groups can change PASS to BLOCKED on a confirmed conflict or INDETERMINATE on an inconclusive lookup. Choose an available name, check the caller permissions and refresh snapshots captured before this check.

An explicit name already in use outside the plan can change PASS to BLOCKED. Choose another name or import the resource if you own it. An inconclusive read can change PASS to INDETERMINATE. Check the caller permissions and refresh older snapshots.

An explicit list missing a required IAM capability can change PASS to BLOCKED. For example, add `capabilities: [CAPABILITY_NAMED_IAM]` for a named role and pass the same acknowledgement when deploying. A missing `CAPABILITY_AUTO_EXPAND` can change PASS to INDETERMINATE because direct deployments need it for macros and change sets ignore it. When the list is omitted, only new requirements missing from prior acknowledgements trigger warnings.

A template with a definite dependency cycle can now change from PASS to BLOCKED. Break the cycle before deployment. For example, if A references B and B has an unnecessary DependsOn on A, remove that DependsOn. Uncertain cycles and self references produce warnings.

A denied operation tied to an optional setting no longer causes a warning when the setting is absent on both sides of an update. For example, changing Lambda memory without function scaling no longer requires `lambda:PutFunctionScalingConfig`. For these additional mappings, a setting present before or after an update keeps the operation possible, even if the setting changed. Denials of primary operations still affect the verdict.

On update, known equal stack and resource tags suppress declared Tag and Untag checks. Role checks tied to absent settings and DynamoDB replica creation checks on ordinary tables can also disappear. For example, changing a log group retention period with unchanged tags can now pass without TagResource.

Ordinary updates to an `AWS::DynamoDB::Table` no longer warn about denied replica item operations such as Scan and PutItem. With default encryption they also omit six KMS checks. Imports and `AWS::DynamoDB::GlobalTable` retain their previous checks.

### Compatibility and migration

For named secrets, load balancers, target groups and security groups, the rehearsal caller needs `cloudformation:ListResources` and the list handler permissions for the types in use. No new runtime dependency is required.

This release adds one dependency, `@aws-sdk/client-cloudcontrol`. The rehearsal caller needs `cloudformation:GetResource` and the read permissions for each resource type checked for a name conflict.

Repeating a non-repeatable option that takes a value is an argument error (exit code 2).

CI tests Linux with Node.js 24.24.0 and 26. Other platforms may work but are not tested.

### Known limitations

See [limitations](docs/limits.md).
