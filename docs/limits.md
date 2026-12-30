# Limits

## Known issues

Two fixes are planned for 1.0.1.

- Changing only security group rules can put resources that reference `GroupId`, such as EC2 instances, under `Possible replacements` and produce `INDETERMINATE`. The rule update leaves the group ID unchanged and does not itself require those replacements.
- For types without an update handler, such as `AWS::Lambda::LayerVersion`, the replacement reason omits the names of the properties that changed.

## Failure modes

- An explicit list missing a required IAM capability blocks the plan. If you omit the list, only newly introduced requirements missing from prior acknowledgements cause warnings. When capabilities are required but omitted and no capability warning applies, one `Unchecked` line lists the stacks assumed to receive the required acknowledgements. Pass them on every update, even when the template requirements are unchanged. Check the capabilities you send at deployment.
- A new log group named `/aws/lambda/<function-name>` can conflict with one already created by Lambda. Choose another name, or import the existing resource if you own it and the type supports import. Refresh the inventory after import.
- For services outside the reviewed endpoint table, the check assumes the stack region. `Unchecked` lists these services once per stack when an execution policy or boundary has an `aws:RequestedRegion` condition matching the action. The notice does not change the verdict.

- When the schema for `AWS::Serverless::SimpleTable` is unavailable, an `acceptedDataLoss` entry cannot clear the missing schema warning on deletion or replacement.
- The data loss check cannot block operations on types outside [the upstream list](https://github.com/foo-log-inc/cfn-rehearsal/blob/main/src/StatefulResources.json) and [additions](https://github.com/foo-log-inc/cfn-rehearsal/blob/main/src/stateful-additions.json). It checks `AWS::CloudFormation::StackSet` and `AWS::ServiceCatalog::CloudFormationProvisionedProduct` as containers without inspecting their contents.
- `npm run check:aws` counts classified, excluded and unreviewed public types. Use `npm run --silent check:aws -- --json` for all unreviewed names. The weekly summary lists only new public names since the last review. After reviewing additions, run `npm run check:aws -- --update-reviewed-types` and commit the updated `scripts/reviewed-type-hashes.txt`. Each line stores the first 12 hexadecimal digits of the SHA-256 hash of a UTF-8 type name. This baseline tracks discovery, not classification.
- `Unchecked: ... stored data not reviewed` identifies deletions and definite or possible replacements of unreviewed types without changing the verdict or warning and error counts. Retained deletions and [excluded types](https://github.com/foo-log-inc/cfn-rehearsal/blob/main/src/stateful-exclusions.json) do not appear in this line.
- The data loss check covers deletion of `AWS::EC2::Instance`. It excludes replacement because routine AMI updates can replace instances. Replacement can still erase instance store data and EBS volumes marked for deletion on termination.

- Missed replacement or deletion is the highest-impact failure. Review the proposed changes. Unknown conditions and incomplete schemas can obscure the affected resources.
- When GetTemplate loses non-ASCII text in a condition, the rehearsal uses the observed resources that directly name that condition and warns if their presence is mixed or there is no evidence to resolve it.
- Within a step, the rehearsal considers independent changes to execution-role policies and boundaries. It can warn about an order that deployment dependencies prevent. For more than 16 distinct states it warns without simulating the affected role.
- If a parent stack deletes or renames a managed policy attached to the execution role outside the template, the role may lose permission to delete resources in a nested stack before those deletions run in the same update. The rehearsal does not warn about this case.
- If a managed policy was not captured, the deployed template can supply its prior document. Out-of-band changes may make this document stale. Without either document the rehearsal cannot establish permission. It does not issue extra reads to resolve this uncertainty.
- When ownership of one attachment or inline policy moves, cleanup can remove it after the new owner writes it. Subsequent steps use the projected final template and cannot predict which write actually wins.
- Missing permissions prevent a pass when a required operation is denied. The simulator cannot reproduce every policy or request context.
- The finite grant model tests false blocks. It cannot cover all combinations of conditions and service behavior.
- Terminal drift findings omit property values. JSON reports and snapshots can contain configuration data.
- Standalone drift preserves unaffected stacks after a failed read. A failed rehearsal read can prevent a complete report.

## Coverage

- No AWS changes or change sets are made.
- A pass covers the modeled checks only.
- Uncertainty about deployment success or changes prevents a pass. Unreviewed data loss and updates affected only by lost non-ASCII text (including Japanese) with no possible replacement appear in `Unchecked` without changing the verdict.
- See [judgment rules](judgment.md) and the [CLI reference](cli-reference.md).
- The rehearsal checks `AllowedValues` but not other parameter constraints such as `AllowedPattern`.
- Cloud Control checks complete primary identifiers directly. For explicitly named Secrets Manager secrets, ELBv2 load balancers and target groups, and EC2 security groups, it can also compare names from a listing. Security group names are case-insensitive within a VPC. If a matching name exists but the VPC cannot be determined, the result is uncertain.
- For more than 200 security groups the rehearsal skips individual group reads and lists the affected resources in `Unchecked` without changing the verdict. Check these names within the target VPC before deployment.
- `Unchecked: existing names not checked for ...` lists explicit names without a supported comparison, including WAFv2 web ACLs and IP sets. For secrets absent from a listing, `pending deletion` means [secrets scheduled for deletion can be missing from the list](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_ListSecrets.html) while their names are still reserved. Recent changes can also take time to appear. This notice does not change the verdict.
- A denied or incomplete listing cannot establish absence. A match on an earlier page still identifies a conflict. Refresh snapshots captured before the lookup was recorded.

## Stacks and templates

- An empty stack awaiting change set execution is a creation. Recapture old snapshots that lack stack status or deletion protection.
- A lookup does not reserve a name. CloudFormation also checks for conflicts at deployment time. State can change after capture, and service constraints such as AllowedPattern can still prevent deployment.

- GetTemplate can replace each non-ASCII character with `?`. The first comparison, including snapshot replay, cannot distinguish changes hidden by this substitution. If the proposed text exactly matches the returned question marks, the rehearsal can miss a real change. This applies both to plain text (for example, changing `日本` to `??`) and to literal `Fn::Split` inputs, including the delimiter. When the strings differ but match after substitution, `Unchecked` lists affected resources. This also applies to decoded `Fn::Base64` text, including values produced by `Fn::Sub`. A possible replacement or a denied permission for a possible update produces a warning. Later steps retain the proposed text. Tag permission checks treat changes hidden by this substitution, including replacements of non-ASCII text with the same number of non-ASCII characters, as possible rather than required.
- Consumers of outputs and exports affected by text substitution receive a warning when they use the ambiguous value.
- Resource comparisons ignore SAM-generated `Metadata.SamResourceId` and treat empty Metadata as absent. Other metadata still counts.

- The rehearsal uses the alias update policy to identify CodeDeploy operations listed in the resource schema.
- For local SAM code updates, the rehearsal assumes packaging reuses the previous S3 bucket and may misjudge access if the bucket changes.
- The rehearsal warns about remote nested templates without fetching them.
- On the first operation for a stack, the rehearsal checks its recorded [status](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/view-stack-events.html).
- It reports an error for updates to stacks in states such as `ROLLBACK_COMPLETE` and warns about operations in progress.
- Updates from `CREATE_FAILED` or `UPDATE_FAILED` depend on [stack failure options](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stack-failure-options.html) and produce a warning.
- Later steps assume the previous operation succeeded.
- Termination protection persists across updates and blocks deletion.
- Older snapshots may lack these fields.

### SAM expansion

- Unsupported [Function events](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/sam-property-function-eventsource.html) include `AlexaSkill`, `Api`, `CloudWatchLogs`, `Cognito`, `DocumentDB`, `HttpApi`, `IoTRule`, `MQ`, `MSK`, `S3`, `ScheduleV2` and `SelfManagedKafka`.
- Unsupported [StateMachine events](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/sam-property-statemachine-statemachineeventsource.html) are `Api` and `ScheduleV2`.
- Direct Lambda [SNS subscriptions](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/sam-property-function-sns.html) support `Topic`, `Region`, `FilterPolicy`, `FilterPolicyScope` and `RedrivePolicy`. Subscriptions through `SqsSubscription` are unsupported.
- Expansion skips `Connectors`, `IgnoreGlobals`, propagation of tags to child resources, Function `AutoPublishAliasAllProperties` and StateMachine `AutoPublishAlias` and `DeploymentPreference`. Only `PropagateTags` is read from `Globals.StateMachine`.
- Warnings identify unresolved conditions on `Role`, `EventInvokeConfig` destinations selected by `Fn::If`, and alias names or deployment preferences unknown during expansion.
- Implicit roles support the 81 [policy templates](https://github.com/aws/serverless-application-model/blob/961adecb2ac2c07d767da9fd96288fe8c8011cb8/samtranslator/policy_templates_data/policy_templates.json) from SAM Translator v1.118.0. Expansion adds none to an explicit `Role`. An object with an unknown template name and no `Statement` triggers a warning.

### RDS and Auto Scaling updates

For properties below listed in `conditionalCreateOnlyProperties`, rehearsal predicts an update if the property will be present after the change, even on first addition. Updates can cause interruptions. The value can remain unknown until deployment, as with a launch template's `LatestVersionNumber` or a parameter group name. The usual rules still apply to removals, conditions that could yield `AWS::NoValue` and unlisted properties. Replacement takes precedence when a `createOnlyProperties` entry changes or the type lacks an update handler.

| Resource | Property | CloudFormation | Update API |
| --- | --- | --- | --- |
| DBInstance | `BackupRetentionPeriod` | [Some interruptions](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-rds-dbinstance.html#cfn-rds-dbinstance-backupretentionperiod) | [ModifyDBInstance](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBInstance.html#API_ModifyDBInstance_RequestParameters) |
| DBInstance | `PreferredMaintenanceWindow` | [Some interruptions](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-rds-dbinstance.html#cfn-rds-dbinstance-preferredmaintenancewindow) | [ModifyDBInstance](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBInstance.html#API_ModifyDBInstance_RequestParameters) |
| DBInstance | `AutoMinorVersionUpgrade` | [Some interruptions](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-rds-dbinstance.html#cfn-rds-dbinstance-autominorversionupgrade) | [ModifyDBInstance](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBInstance.html#API_ModifyDBInstance_RequestParameters) |
| DBInstance | `MultiAZ` | [Some interruptions](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-rds-dbinstance.html#cfn-rds-dbinstance-multiaz) | [ModifyDBInstance](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBInstance.html#API_ModifyDBInstance_RequestParameters) |
| DBInstance | `DBParameterGroupName` | [Some interruptions](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-rds-dbinstance.html#cfn-rds-dbinstance-dbparametergroupname) | [ModifyDBInstance](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBInstance.html#API_ModifyDBInstance_RequestParameters) |
| AutoScalingGroup | `LaunchTemplate` | [Some interruptions](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-autoscaling-autoscalinggroup.html#cfn-autoscaling-autoscalinggroup-launchtemplate) | [UpdateAutoScalingGroup](https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_UpdateAutoScalingGroup.html#API_UpdateAutoScalingGroup_RequestParameters) |
| AutoScalingGroup | `LaunchConfigurationName` | [Some interruptions](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-autoscaling-autoscalinggroup.html#cfn-autoscaling-autoscalinggroup-launchconfigurationname) | [UpdateAutoScalingGroup](https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_UpdateAutoScalingGroup.html#API_UpdateAutoScalingGroup_RequestParameters) |
| AutoScalingGroup | `VPCZoneIdentifier` | [Some interruptions](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-autoscaling-autoscalinggroup.html#cfn-autoscaling-autoscalinggroup-vpczoneidentifier) | [UpdateAutoScalingGroup](https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_UpdateAutoScalingGroup.html#API_UpdateAutoScalingGroup_RequestParameters) |

For the three Auto Scaling properties, the table applies only when the new [UpdatePolicy](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatepolicy.html) omits `AutoScalingReplacingUpdate.WillReplace` or resolves it to false. An unresolved flag leaves replacement possible. When true (including the string `"true"`), replacement takes precedence over a rolling update. A definite change to any of the three properties or `PlacementGroup` requires replacement. An uncertain change leaves replacement possible.

The `MultiAZ` rule covers standalone DB instances only. It does not apply to Aurora or cluster members, when the engine is unknown, or when `AvailabilityZone` changes or might change. The table does not cover changes to `Engine`, `AvailabilityZone` or the restore source.

## Permissions and policies

- The rehearsal does not infer calls inside Step Functions definitions, `iam:PassRole` for ECS `RunTask`, or permissions on KMS keys.
- EventBridge rule dead-letter queues rely on the queue policy, which the rehearsal does not check.
- The rehearsal does not read resource policies.
- An operation can fail after a `PASS` if a resource policy denies access or a [KMS key policy](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html) does not delegate access to IAM.
- An operation allowed only by a resource policy can produce a warning or an error.
- For regional actions, the rehearsal uses the stack region for `aws:RequestedRegion`, except for DynamoDB global tables, where it also checks each replica region.
- For resource types without verified action targets, roles scoped to specific ARNs may trigger warnings even when the resource ARN is known.
- Read handler permissions and the permission to run the SAM transform (`cloudformation:CreateChangeSet` on the transform ARN) are outside the rehearsal.

## Service roles and applications

- The rehearsal checks role references only in selected fields of common resource types and does not check fields such as `NodeRole` on an EKS node group.
- The rehearsal checks permissions for [supported service roles](judgment.md#service-roles), including Lambda execution roles.
- It lists some unsupported resource types under `unchecked` and skips others.
- For application code, it checks only the actions and resources you declare.
- The rehearsal lists Lambda file system access under `unchecked` once per function.
- It does not evaluate mount permissions.

## Checks

A `PASS` covers the checks applied to this plan. Deployment can still fail. Only the two service value rules below are evaluated. Other invalid settings may first be reported during deployment.

`run` puts each identifier in either `checked` or `notChecked`. A check with no applicable changes is complete. A check skipped for even one applicable resource is incomplete. A plan rejected before evaluation has no completed checks. Standalone `drift` does not add these fields.

| Identifier | Checked | Outside the check |
| --- | --- | --- |
| replacements | Changes against the available type definitions | Replacement rules absent from those definitions |
| dataLoss | Listed stateful types and covered operations | Unreviewed types and the contents of containers |
| executionPermissions | Execution role actions identified by handlers | Permissions absent from the registry |
| references | Resolved references and step ordering | Undeclared runtime dependencies |
| names | Known names, ledger conflicts and supported external lookups | Unsupported named creations and generated names |
| capabilities | Required acknowledgements compared with the plan | Acknowledgements assumed when omitted |
| storageDecrease | In-place reductions of [AWS::EC2::Volume.Size](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-volume.html), [AWS::RDS::DBInstance.AllocatedStorage](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_PIOPS.Autoscaling.html) and [AWS::FSx::FileSystem.StorageCapacity](https://docs.aws.amazon.com/fsx/latest/APIReference/API_UpdateFileSystem.html) for Windows, OpenZFS and Lustre (SSD SCRATCH_2 or SSD/HDD PERSISTENT_1 and PERSISTENT_2) | Replacements, unresolved or missing sizes, cluster members, Aurora, RDS Custom, other FSx configurations and actual capacity after autoscaling |
| sqsMappingTimeout | On [AWS::Lambda::EventSourceMapping creation or update](https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-configure.html), including replacement and expanded SAM events, compare [AWS::Lambda::Function.Timeout](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-function.html) (default 3 seconds) with [AWS::SQS::Queue.VisibilityTimeout](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sqs-queue.html) (default 30 seconds) | Changes to the queue or function alone, unresolved references and unknown timeouts |
| applicationPermissions | Declared application actions | Functions and tasks without declarations, even in a partially declared plan |
| drift | Stack drift when requested | Runs without `--drift` |
| otherServiceValueRules | None | Other service value rules |
| serviceQuotas | None | Service quotas |
| organizationPolicies | None | Organization policies (SCPs/RCPs) |
| resourcePolicies | None | Resource policies, including KMS key policies |
| customResourceLogic | None | Custom resource logic |

The terminal groups unreviewed values by stack and lists up to five names. JSON `uncheckedChanges` retains every entry with step number, stack, logical ID and change. Updates list top-level property names, including removals. Creations and replacements list the resource only. Values are omitted. The separate `unchecked` array retains each non-ASCII comparison notice.

When the type definition omits handler permissions, the permission check is indeterminate. Examples include `AWS::FSx::FileSystem`, `AWS::ElasticLoadBalancingV2::ListenerCertificate`, `AWS::Route53::RecordSetGroup`, `AWS::Budgets::Budget` and `AWS::IAM::AccessKey`. For FSx without handler permissions, even a capacity increase alone returns `INDETERMINATE`. A decrease covered by `storageDecrease` returns `BLOCKED`.
