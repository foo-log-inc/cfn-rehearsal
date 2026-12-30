# How a rehearsal works

<!--@embedoc:spec section="rules"-->
## Rehearse every step

Evaluate each step against the state left by earlier steps. Report every problem through the last step, including its originating step when applicable.

### Plan consistency

Only structural plan errors stop the run before any AWS calls. Collect invalid YAML or structure, missing required fields, empty steps, duplicate stack names within a step and missing template files in planErrors. Report missing or invalid parameters, deletion of an absent stack, out-of-order exports and template evaluation errors as findings on the affected stack. Continue through the last step.

### Stack operations

Start each stack from its current template and parameters. Infer CREATE for a new stack and UPDATE for an existing one. An explicit deletion has neither a template nor parameters. Treat REVIEW_IN_PROGRESS as an absent stack with an informational note. Skip template and resource reads for it. Check [stack status](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/view-stack-events.html) at first use. Reject updates in terminal non-updatable states and warn for operations in progress or updates from CREATE_FAILED or UPDATE_FAILED that depend on [failure options](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stack-failure-options.html). Assume earlier steps succeeded. Termination protection survives updates and prevents deletion.

### Step visibility

Evaluate every stack against the same state at the start of its step. Carry the combined changes forward only at the step boundary.

### Continuing after a problem

Report independent problems through the last step. Carry forward calculable changes from a blocked step as if it had succeeded. Do not repeat its failure on dependent steps. Identify the originating step for downstream failures such as a permission removed earlier. A dependency on a change that cannot be calculated is INDETERMINATE and identifies the originating step. Otherwise, an unknown exported value alone does not trigger a warning.

### Verdicts and conditional passes

Use the most severe verdict across findings for a stack, across stacks for a step and across steps for the run. BLOCKED (error) takes precedence over INDETERMINATE (warning), then PASS. A definite failure includes a conclusive REQUIRED denial, name collision, missing reference, invalid export change, template error or parameter error. An uncertain outcome includes a POSSIBLE denial, missing evaluation inputs, unsupported constructs or an unresolved value that affects the result. Findings with severity none do not affect the verdict. A clean step following any BLOCKED or INDETERMINATE steps is a CONDITIONAL_PASS. Record all those earlier step numbers in conditionalOnSteps and display “PASS if step 2 succeeds” for a single dependency on step 2. Conditional passes never override earlier verdicts.

### Simulated inventory

Track creations, changes and removals of physical names, ARNs, exports, imports, SSM names, roles, policies and boundaries between steps. Store the execution role left by each stack operation for the next step. Removing a stack clears its role association.

### Parameter resolution

Overlay explicit values on existing values for updates, honor defaults, and keep masked NoEcho values unresolved until supplied.

### Parameter diagnostics

Report missing required parameters and AllowedValues violations. Check SSM parameter keys against AllowedValues. Warn when a constrained value is unresolved, or when an inherited masked value has a changed AllowedValues constraint. Group undeclared explicit parameters by stack. Exclude values inherited from an earlier template from this last check.

### Stack tags

Inherit existing stack tags on omission and replace the entire map when supplied. A changed tag map updates taggable resources. Assume taggable when the schema omits tagging.taggable.

### Resource membership

Normalize singleton and list inputs consistently for intrinsics, policies and application checks. Evaluate Conditions independently on both templates, including supported SAM expansions. Create resources entering the active set and delete those leaving it. A stack creation or deletion covers its entire active set.

### Uncertain conditions

For an unresolved deployed condition, use ListStackResources when at least one resource directly names the condition. Exclude DELETE_COMPLETE and DELETE_SKIPPED rows. All present means true and all absent means false. Share the result across resource and output conditions, nested conditions and Fn::If. With mixed membership, keep only observed resources and warn. Without direct evidence, warn only for unresolved text loss. For masked or SSM inputs and other unknowns, compare the original expressions and inputs. Include an unresolved proposed resource for analysis and warn.

### Change detection

Compare evaluated Properties, tags, UpdatePolicy, Metadata, DeletionPolicy and UpdateReplacePolicy. Ignore only `Metadata.SamResourceId` on both sides and treat empty Metadata as absent. Only property or tag changes can require replacement. A different resource type at the same logical ID is a template error. Record the change as `invalid`.

### Comparison of unresolved values

Use the same comparison for changes, replacements and exported values. Compare resolved values first, representing unknown parts with a wildcard and reason. Compare leaves independently. For equal uncertain values or evaluated values that match only after replacing each proposed non-ASCII code point with a question mark in a GetTemplate or snapshot comparison, also compare source expressions, dependent parameter values and defaults, Mappings and Conditions. Allow the same substitution in source expressions, Mappings and Conditions, but compare parameter inputs without substitution. List affected resources in Unchecked and retain uncertain changes under DI-091. Later steps compare the original proposed characters. An unresolved difference alone is uncertain, while any definite difference establishes a change. Compare scalar parameter values as strings.

### Transitive parameter dependencies

Trace references through intrinsic arguments, substitution strings and variable maps, mappings and nested condition references, including conditions used by Fn::If. Report definite resource cycles as errors and potential cycles or self references as warnings. Show only the logical IDs along a closed path.

### SSM parameter refresh

For `AWS::SSM::Parameter::Value` inputs, compare the previous `DescribeStacks` ResolvedValue with the current value. Treat an equal value as unchanged and a difference as a change. If comparison is impossible, or a property contains an unversioned `{{resolve:ssm:...}}` reference, apply the uncertain change rule. A different parameter name alone does not establish a change in the resolved value. Refresh comparisons after simulated parameter writes and removals. A reader in the same step as a writer retains an unknown comparison for that name in either order.

### Replacement paths

Use createOnlyProperties of the transformed type, including nested and wildcard array paths. For changes to conditionalCreateOnlyProperties apply the uncertain change rule. Read each side under its original property names, mapping StateMachineName to Name and StateMachineType to Type for SAM state machines.

### Dependent changes

Propagate replacements through Ref and Fn::GetAtt until stable. In-place updates preserve Ref and attributes in the schema primary identifier. For updates, propagate only Fn::GetAtt references to attributes that are not known to be stable. A create-only property referencing a replacement requires replacement. A property or tag change requiring an update on a type without an update handler requires replacement. Changes confined to resource attributes do not invoke a missing update handler.

### Removal policies

Use DeletionPolicy for removal and UpdateReplacePolicy for the old instance during replacement. Retain suppresses the delete handler in both cases. RetainExceptOnCreate applies only to DeletionPolicy. Snapshot still uses delete permissions, including only the snapshot actions listed there.

### Physical name collisions

Index deployed names after template evaluation. Scope security group names by VPC and share the table namespace between DynamoDB tables and global tables. Compare explicit physical names within each namespace, including exports and SSM names. Match security group names and IAM role, user, group and managed policy names case-insensitively. Detect reuse of the old name when replacing a named resource and compare names proposed by different stacks in the same step. A complete writable, create-only primary identifier establishes a definite collision. A definite collision requires all components to be known. Warn when unresolved names could match a claim in the plan or ledger and no component rules out the match. Warn when two references use the same generated identifier from the same stack, logical resource and generation. Distinct generated identifiers do not collide. Extract deployed target group, load balancer and secret names from their ARNs without service-assigned suffixes. For an inferred name, warn only when replacing the same logical resource within the same scope. Lambda aliases are scoped to functions and ECS services to clusters. [Target group names](https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_CreateTargetGroup.html) and [load balancer names](https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_CreateLoadBalancer.html) are each unique per account and region. Check complete explicit primary identifiers on creation and renamed replacement with Cloud Control after applying ledger claims, releases and retention. Resolve complete ARNs and queue URLs from known names. Report confirmed conflicts as errors and aggregate inconclusive reads by stack. For explicit names with generated identifiers, compare listed secret, ELBv2 load balancer and target group names within the account and region and security group names within each VPC. Use returned names first and only documented identifier formats as fallback. For unchecked names use the registered name property or, only for unregistered types, Name or the type name followed by Name. Group unsupported names and pending deletion gaps in Unchecked. Report security group lists above 200 rows as too many to compare in the same notice.

### External references

Look up imported exports, roles and SSM parameters at the start of the step. Match SSM references by name or ARN, including the ARN corresponding to a recorded name. An unknown import name cannot pass. SSM input parameters must exist before the operation. Local resources can satisfy dynamic references. An export from a failed evaluation is uncertain and identifies the originating step.

### Exports in use

Block removal or a known value change while another stack imports an export. Flag uncertain differences as undecidable. Track importers across steps. Treat a ListImports response indicating no imports as an empty list.

### Export dependencies

Even for equal output expressions, treat references to created, replaced or deleted resources as changed. On update, distinguish stable attributes such as known names and ARNs from potentially changing Fn::GetAtt attributes.

### Stack outputs as parameters

A parameter value such as `{output: data/BucketName}` reads the named stack output at the start of the step. Use the deployed value initially and the simulated value after an earlier step changes the stack. A missing stack or output is a reference error. If an earlier step removed the stack or output, the report identifies that step. Pass unresolved values through without warning when the output is known to exist. Warn if the producing stack could not be evaluated or the output’s condition is undecidable. Retain deployed values for stable outputs. Use the recorded identity for unchanged and updated resources. Use an ARN-valued physical ID directly, or substitute the physical ID into the ARN template. For creation and replacement, derive the name, Ref and ARN from the new declaration. Ref returns a queue URL for SQS and an ARN for SNS topics, managed policies, Secrets Manager secrets and state machines. For an unnamed secret, use the logical ID as the prefix for the secret name in the ARN. Track the stack and logical ID internally to distinguish generated secrets. Mark generated names and service-assigned IDs as unresolved. Keep each field only when all plausible changes agree. Use these values for references, outputs, exports and the next step.

### Application declarations

Each entry in `apps` names a Lambda function (including SAM), ECS task definition or IAM role as `runsAs: stack/logicalId`. For an external role, use the full IAM role ARN, for example `runsAs: arn:aws:iam::123456789012:role/service/Orders`. The same source declarations apply. A matching function Role or task TaskRoleArn counts as declared. An unreadable, missing or cross-account role leaves the check indeterminate. ECS applications use `TaskRoleArn`. List source files under `sources` relative to the plan. The optional `names` map expands stack aliases only in `runsAs` and source declarations.

Write `@resource stack/logicalId` or `@resource arn:...` anywhere on a line, followed by `@actions service:Name, service:Name` on the next line. No particular comment prefix is required. Only whitespace and a closing delimiter (`*/`, `*/}`, `-->`, `"""` or `'''`) may follow the values. Each source must contain a declaration. The rehearsal always validates adjacent `@resource` and `@actions` lines, even if both values are malformed. Unpaired annotations without a resource or action value, such as Java's `@Resource private DataSource x;`, are ignored. Misspelled or unpaired markers, a colon after a marker, trailing text, empty entries and wildcard actions are input errors reported with the file and line number.

Append an optional path to a logical ID, for example `data/Orders/index/ByCustomer`. Without a path, S3 object actions use the bucket ARN followed by `/*`. Actions with `Object` or `Multipart` in their names qualify unless the name also contains `Bucket`. The rehearsal reads declarations without parsing code and cannot verify that the code matches them. Declare the required key actions separately for KMS-encrypted resources.


### Stack dependencies

Use either `steps` or a top-level `stacks` array. Reject unknown top-level keys. With `stacks`, group independent deployments into the earliest possible step. Derive dependencies from output parameters, `Fn::ImportValue` and application targets. Match identical AWS pseudo parameters in substituted export and import names. Ignore references to the same stack. Report each dependency and its reason in text and JSON. Reject automatic ordering for deletions or cycles and name the stacks in a cycle. Explicit steps retain their order.

## Find execution role shortfalls without writes

Identify missing CloudFormation execution role permissions before deployment using only read access. Never write to AWS or create change sets.

### AWS access

Use the AWS SDK for JavaScript v3 with the requested profile and region. The [AWS operation list](https://github.com/foo-log-inc/cfn-rehearsal/blob/main/spec/aws-operations.json) defines the data reads and policy simulation calls. A complete snapshot replaces the data reads. Use Cloud Control GetResource once per distinct candidate. Only ResourceNotFoundException establishes absence. Share a paginated ListResources scan per eligible type across steps. Preserve matches on partial failure and warn for unconfirmed absence. For security groups, collect distinct identifiers without names before fetching details. Read at most five concurrently for lists up to 200 rows. Above that limit skip detail requests.

### Environment snapshot

Record stack names confirmed absent at capture and distinguish empty stacks awaiting change set execution. On replay warn when first-use status or deletion protection for a deletion is missing. Before replay, reject the plan if an operation or output reference names a stack neither recorded nor confirmed absent. Capture account, region, partition, stack templates, status and termination protection when available, parameters, resources, tags, outputs, exports, relevant importers, SSM comparison outcomes and type schemas. Capture execution roles and the resource roles used in service and application checks, including their policies and permissions boundaries. Request `GetTemplate` with `TemplateStage: Original` to avoid including SAM-generated resources twice. Accept templates and schemas as text or objects. Require both account and region. The default partition is `aws`. Record previous capabilities and lookup outcomes by type and identifier. Keep only the missing action when known, discarding response properties and exception text. Store listing outcomes per candidate without inventory rows or continuation tokens. Preserve the skipped comparison outcome for oversized security group lists.

### Focused discovery

Fetch schemas for current and proposed types, including generated resources. Read importers only for affected exports. Fetch policies for execution roles and for resource roles used in service and application checks. For other referenced roles, check existence without reading their policies. Request referenced SSM parameters without decryption. For SSM input comparisons, persist only equality, inequality or an unknown result alongside the name. Never store either compared value in the snapshot.

### Read efficiency

Run independent reads concurrently and reuse connections. Share the distinct type iterator across at most three concurrent DescribeType readers. Use adaptive SDK retries with up to six attempts and ten sockets per endpoint for CloudFormation, IAM and SSM. Include the operation name in AWS errors. Share identical simulation requests within a run. Batch concurrent actions that share identity policies, boundary, context and resource ARNs. Follow IsTruncated and Marker through the last page. On InvalidInput, bisect only the affected batch until the incompatible actions are isolated. Send wildcard actions separately. Treat InvalidInput or ValidationError for such an action as a missing result.

### Handler actions

Select permissions from registry handlers for each change. Map known S3 API names to their IAM actions and deduplicate actions within each handler. Accept hyphens in action names. Exclude only the empty string and the S3 access log operation s3:REST.PUT.OBJECT. Warn with the name of any other unrecognized action. Count exclusions and unrecognized names across all public handlers in check:aws. Require a unique Create or Delete action matching the resource type name, ignoring case. For creation, try Put when Create is absent. Treat ordinary creation as possible for RDS restores and replicas or DynamoDB table imports. Use create and applicable delete permissions on replacement. On any update, omit only Tag and Untag actions declared by tagging.permissions when the tag path is absent or points to Tags and both effective tag maps have identical known string keys and values. Retain the handler and source for each dependency or target mapping. Permissions for read handlers and the permission to run the SAM transform are outside the rehearsal.

### Property dependencies

Use sourced mappings to record whether a relevant property is specified. Use only proposed settings on creation and only current settings on deletion, including during replacement. On creation, mapped removal actions are possible when the setting is present. On deletion, mapped actions are possible for present settings and unnecessary for absent ones. The primary resource deletion remains required. For a definite property change on update, require Delete, Disassociate, Untag, Detach and Remove only on removal (including detachment for a definite change of Device), and Create only on addition. Require other writes when the property remains or is added, and on removal only if no removal action is mapped to that property. Require mapped reads even on removal. CodeBuild webhook operations depend on Triggers.Webhook being true. Match boolean values case-insensitively and treat unrecognized values as unknown. Otherwise keep the action possible, including when presence or change is uncertain. For log groups, DataProtectionPolicy makes CreateLogDelivery, TagDeliveryStream and PutResourcePolicy possible without inspecting destinations. ResourcePolicyDocument independently requires PutResourcePolicy when added or changed. Lambda code uses GetObject for unversioned S3 objects and GetObjectVersion for a specified version. In the latter case, GetObject is also possible. EC2 volume attachment depends on Volumes. Unresolved references inside a specified property do not make its presence uncertain. Merge stack and resource tags on each side, giving resource tags precedence. On update compare tags by key and Volumes by VolumeId. Compare keys and values as strings after replacing each non-ASCII character on both sides with a question mark as in GetTemplate. If distinct keys on either side collapse to the same key, leave the actions possible. Require UntagRole or DetachVolume for removed keys, TagRole or AttachVolume for new keys or definite value changes, and PutBucketTagging for either direction. Except for actions already omitted by DI-027, unchanged nonempty collections, unresolved keys or collections and uncertain value changes leave the corresponding actions possible. Empty collections on both sides need no action. On creation use only the proposed merged tags. Require tagging for any nonempty set even with unresolved keys, and omit it for an empty set. Keep mapped IAM role operations possible when any role source is present on either relevant side. For DynamoDB Table, omit CreateTableReplica, AssociateTableReplica, Scan, Query, GetItem, PutItem, UpdateItem, DeleteItem and BatchWriteItem outside imports. Omit KMS CreateGrant, DescribeKey, ListAliases, RevokeGrant, Encrypt and Decrypt only when neither SSESpecification nor ImportSourceSpecification is present on either relevant side. Leave GlobalTable and service-linked role checks unchanged. Use Lambda version settings, alias update policies, function capacity providers and SLO exclusion windows to identify dependent actions. RUM reads remain possible unless both SLI forms omit MetricSource, KeyAttributes and CompositeSliConfig before and after the change. Restrict direct-only role tag mappings to declared resources and generated child resources. ObjectLockEnabled also requires s3:PutBucketVersioning for bucket creation.

### Action targets

Use a sourced type and action ARN pattern where available. Derive resource ARNs from the [AWS CDK ARN templates](https://github.com/cdklabs/awscdk-service-spec/blob/07f4e29654905cbb7360b7d8d1c385891fcd559c/sources/ArnTemplates/arn-templates.json) and supplement service-specific patterns. For Lambda aliases, use the deployment configuration of a matching CodeDeploy deployment group in the same template, otherwise leave that target unresolved. For updates with a local SAM CodeUri, assume packaging reuses the previous S3 bucket with an unknown object key. Use the Lambda code object for S3 reads and the hosted zone ID for Route 53 record sets. Leave unrelated service targets unresolved without a mapping. Substitute partition, region, account and properties. Use a referenced physical ARN's last name segment and a wildcard for an unknown fragment. Apply the wildcard uncertainty rule to partially resolved targets as well as `*`.

### Policy assignment targets

Target the receiving role, user or group ARN for inline policy writes and managed policy attachments. Supply iam:PolicyARN per managed policy for attachment and detachment. Use local role paths. During updates, check Attach for added policies and Detach for removed policies. Apply the same difference to recipients of a policy.

### Action applicability

For unmapped actions, except role passing, policy assignment and custom resource service tokens, test applicability to the resource ARN using a simulation with an unrestricted identity, no boundary and no context. Batch these probes by resource using the same rules as role requests. Use the execution role's ARN-specific result when the probe allows it.

### Wildcard fallback

If the applicability probe returns implicitDeny, explicitDeny or InvalidInput, use the execution role's result on * and explain the fallback. A missing probe result leaves the action undecidable.

### Denial labels

Preserve implicitDeny and explicitDeny. A conclusive explicitDeny for a required operation is an error. Treat an otherwise conclusive implicitDeny as an error only for the primary Create or Put action on the resource being created, or for actions in iam, ec2, rds, cloudwatch, states, ecs, elasticloadbalancing, route53, cloudfront, cognito-idp, scheduler, autoscaling or apigateway. For other required operations, warn because a resource policy may grant access. Label a necessary operation REQUIRED. Use POSSIBLE only when evidence does not establish whether it is needed. When a sourced mapping limits an operation to a specified property and neither the old nor the new resource specifies it, record the denial as NOT_REQUIRED with severity none. Include effective stack tags when checking tag operations.

## Reproduce resource permissions

Reproduce how AWS evaluates the IAM permissions required for resource changes in the rollout against the execution role’s identity policies and permissions boundary.

### Role selection

Prefer the stack override, then the plan role, then the execution role left by the preceding operations on this stack. Initialize that state from the existing stack. Use the single-stack role argument as an override. An undetermined role yields INDETERMINATE. Fail if the known execution trust unambiguously omits cloudformation.amazonaws.com. Do not infer absence from conditional, wildcard or unresolved trust. Accept regional CloudFormation service principals. Match generated roles only by recorded physical ID. For each execution role, evaluate every subset of independent policy calls in the step. Apply puts before deletes for a shared key so cleanup can leave it absent. Apply version choices to both attachments and boundaries. Read the prior document from the inventory, then the deployed resource template. Warn if neither supplies it. Removing either declaration of a shared attachment detaches the policy. Ignore changes unrelated to the execution role. Ignore statement IDs and ordering. Keep other inventory references intact. If more than 16 distinct states are reachable, the recipient differs only in case or the change is unresolved, warn once per consuming stack without simulation.

```yaml
relations: [previous, self, peer, parent, child]
previous: Use only the state left by earlier steps.
same: Include the consumer itself, peers, parents, children and siblings.
units:
  put: Put an inline policy per owning resource.
  remove: Delete an inline policy per owning resource.
  version: Switch a managed policy version in one call.
  attach: Attach a managed policy.
  detach: Detach a managed policy.
  boundary: Set, replace or remove the boundary in one call.
  trust: Report definite initial absence as an error and loss of trust during the step as a warning.
  role: Warn for deletion or replacement in the same step.
decisions:
  allAllowed: Preserve the grant.
  allDenied: Preserve the denial.
  mixed: Warn only for the affected action.
  unknown: Warn when evaluation is inconclusive.
ownership:
  routes: [logical, stack, parent-child, siblings]
  subjects:
    inline: gap
    attachment: gap
    attached-policy: collision
    boundary-policy: collision
    role: collision
  collision: A named managed policy or role cannot be created while its prior name is in use.
```

### Policy inputs

Simulate the executing role with its current inline and attached identity policies and permissions boundary from the step's inventory. Limit conclusions to these inputs. SCPs, session policies and unprovided resource policies are outside the simulation.

### Simulation identity

Identify a simulation by the normalized identity documents, boundary, action, resource ARN and context entries. Group by the same fields except action for transport. Match responses by EvalActionName regardless of order or page. A missing action has no result. Use the SHA-256 of the normalized JSON for recorded test keys.

### Simulation context

Supply aws:PrincipalArn, aws:PrincipalAccount, aws:RequestedRegion and iam:PermissionsBoundary when known and applicable. Use the service endpoint’s region for single-endpoint services and the request region for regional operations. The table covers the commercial AWS partition. For updates and deletions, supply known existing stack and resource tags as aws:ResourceTag values for taggable resources. Read the tag field from tagging.tagProperty when it names a direct property, defaulting to Tags if omitted. A missing schema or a nested path cannot establish that a tag is absent. Whenever the target is *, omit the original resource’s tags. Omit an unknown endpoint region.

| Service | Endpoint region | Source |
|---|---|---|
| IAM | us-east-1 | [IAM endpoints](https://docs.aws.amazon.com/general/latest/gr/iam-service.html) |
| CloudFront | us-east-1 | [CloudFront endpoints](https://docs.aws.amazon.com/general/latest/gr/cf_region.html) |
| Route 53 | us-east-1 | [Route 53 endpoints](https://docs.aws.amazon.com/general/latest/gr/r53.html) |
| Organizations | us-east-1 | [Endpoints](https://docs.aws.amazon.com/general/latest/gr/ao.html) |
| Global Accelerator | us-west-2 | [Endpoints](https://docs.aws.amazon.com/general/latest/gr/global_accelerator.html) |
| ARC recovery control configuration and readiness | us-west-2 | [Endpoints](https://docs.aws.amazon.com/general/latest/gr/arc.html) |
| Network Manager | us-west-2 | [Endpoints](https://docs.aws.amazon.com/general/latest/gr/network_manager.html) |
| Billing Conductor | us-east-1 | [Endpoints](https://docs.aws.amazon.com/general/latest/gr/billingconductor.html) |
| Cost Explorer, Budgets and Data Exports | us-east-1 | [Endpoints](https://docs.aws.amazon.com/general/latest/gr/billing.html) |

For services without a confirmed single request region, including Shield and Chatbot, omit the key and warn only if it affects a decision. AWS User Notifications uses regional endpoints and AWS User Notifications Contacts uses us-east-1 ([endpoints](https://docs.aws.amazon.com/general/latest/gr/notifications.html)). Unlisted services use the stack region. List them under Unchecked per stack only for actions matched by a RequestedRegion condition. Report reviewed and unreviewed service counts in check:aws.

### Passing roles

Use the role targeted by the resource. For a mapped role, iam:PassRole is possible on deletion and required on creation, including the create handler of a replacement. On update a mapped iam:PassRole remains REQUIRED. Supply iam:PassedToService from the sourced principal mapping only in the aws partition. Omit this key for unmapped types and other partitions. Use * for an unmapped role target. Apply wildcard uncertainty to the role target whenever any ARN fragment is unknown.

### Unresolved grants

Apply the same handling to identity and boundary documents from previous steps. Unknown Allow action or resource values cannot match. An unresolved Allow condition cannot grant access. Treat dynamic references as unresolved fragments.

### Unresolved denials

In Deny statements, keep wildcards for unknown Resource or Action fragments, make unresolved NotResource and NotAction exclusions nonmatching, and omit unresolved conditions. Avoid broadening Allow exclusions from unknown values.

### String policy documents

If an unresolved JSON policy built with Fn::Sub or Fn::Join cannot localize its unknowns, disregard its Allow statements and treat wildcard-bearing Deny values as unresolved.

### Generated name patterns

Keep an automatic stack-logicalId-* name pattern only when the pattern survives and all uncertainty comes from those generated names. Losing a pattern through selection or splitting also affects a combined string document.

### Substitution diagnostics

Identify substitutions that affected a denial and mark the result INDETERMINATE. For InvalidInput after substitution, report the substitution, reason and how to retry with a known ARN.

### Application permissions after each step

Start at the first creation, replacement or update of the `runsAs` resource, or step one if unchanged. Stop when that resource is removed. Report an error if the `runsAs` resource is absent throughout the plan. Use the resulting role, permissions boundary and target tags after each step. Report missing targets as errors and identify an earlier removal or later creation. Report an unchanged finding only once until its state changes. List functions and task definitions without declarations as `stack/id: no declared application actions` under `unchecked` without changing the verdict. Use `Unchecked:` for both run and drift.

### Service roles

Check service permissions and trust only when the resource or its role changes, including changes to policies and boundaries. List Lambda file system access under `unchecked` once per function. Check Lambda VPC access, SQS, Kinesis and DynamoDB event sources, dead-letter queues, success and failure destinations, tracing and logging. For unnamed Lambda functions, use the deployed physical name for the default log group unless creating or replacing the function. For Kinesis, check subscription on the consumer and other operations on the stream. For S3 destinations, check bucket listing and object writes. Check ECS image pulls, repository credentials, S3 environment files, logging and secrets. For Secrets Manager, check access to the secret ARN without any JSON key or version selector. Check Step Functions logging and tracing, supported EventBridge and Scheduler targets, and Scheduler dead-letter queues. Evaluate trust on the function that owns the role, after matching the principal and action. Report an error if an unconditional trust policy lacks the required service principal. Evaluate `SourceAccount` and `SourceArn` against the account and resource, using the schedule group for Scheduler and the regional ECS account scope for tasks. Accept a regional Step Functions principal. An unmatched `SourceArn`, other condition keys and unresolved trust produce warnings. Warn for a missing mandatory EventBridge target role at deployment. List unsupported target types under `unchecked` and warn if the type cannot be determined.

Apply the execution role simulation rules without the new-resource exception. Incomplete policies produce a warning even when known statements grant access. Treat policies without a `Statement` as incomplete. Denials for Lambda logging and tracing or Step Functions tracing produce warnings only. If their policies are incomplete, list the reason under `unchecked` unless a known explicit denial or a permissions boundary establishes a denial. For a SAM policy name, look under `policy/`, `policy/service-role/` and `policy/job-function/` in that order, advancing only when the policy is absent.


## Keep uncertainty visible

Do not pass when deployment success or the resulting change cannot be determined. Report an update affected only by loss of non-ASCII text (such as Japanese) in Unchecked when replacement is ruled out. FR-018 covers unreviewed data loss.

### Missing inputs

Report missing schemas, missing handler permissions, missing managed policy documents, non-object policy documents and absent identity policies. A missing update handler follows the replacement rule.

### Simulation completeness

Consider only unprovided Condition keys and policy variables in matching identity and boundary statements. Ignore unrelated MissingContextValues at both the top level and in ResourceSpecificResults. Compare names case-insensitively. Ignore literal escapes and include variables with defaults. Exclude a known absent iam:PermissionsBoundary on role operations and non-AWS resource tags known absent on update or deletion. Unresolved values and aws: prefixed tags remain uncertain.

When context is missing, recheck an allowed result without affected Allow statements and without conditions on affected Deny statements. Replace affected variable resources with * and remove variable entries from NotResource. If no exclusions remain, use Resource * instead. Warn if the grant no longer holds. For explicit or implicit denials with missing keys, regardless of whether AWS reports them, reverse the transformation, dropping affected Deny statements and relaxing affected Allow statements. Warn if access becomes possible. Drop empty documents. An empty identity or configured boundary cannot grant access. Do not repeat the simulation when no context is missing. A denial affected by substituted values or an unresolved target remains indeterminate. InvalidInput and missing results cannot establish a pass.

Warn for partial wildcard action matches in either policy set. For grants, consider Deny Action, Deny NotAction and Allow NotAction. For denials, consider Allow Action, Deny Action and Deny NotAction. Partial matches share a service, do not cover the entire action and have literal prefixes before the first * or ? where one starts with the other.

### Wildcard uncertainty

For any unresolved target, including a partially known ARN containing `*` or a fallback to `*`, an allowed result is INDETERMINATE if an applicable identity or boundary statement has an overlapping Deny Resource or Allow NotResource. For a target of * and a different literal ARN service with a fixed resource type, probe applicability using the current region and account for wildcard fields. Also probe an empty field when the service supports an empty region or account and that field is a wildcard. Substitute x, x/x, x/x/x, x:x and x/x:x for resource wildcards and policy variables, using the same replacement throughout each candidate. For elasticloadbalancing, route53-recovery-control, apigateway, kafka, wisdom, wafv2, apprunner, sso and vpc-lattice, keep the warning without probing if a resource wildcard occurs before the end of the path. Add candidates completing fixed path segments for elasticloadbalancing, route53-recovery-control, apigateway and wafv2. Exclude a pattern only if all distinct candidates return implicitDeny. Keep the warning if any pattern remains or a probe fails. Complete missing trailing ARN fields with stars. Two case-sensitive ARN patterns overlap if they match a common string. Treat policy variables as stars, a question mark as one character and a star as zero or more characters, including colons within the resource. When both ARNs have literal partition and service fields and each account field is empty, exactly twelve digits or a single star, match the first five fields individually and the rest as a single resource, assuming resource names never embed a colon-delimited account and resource type that would let a wildcard cross those boundaries. Otherwise compare the whole strings. For an automatically derived service action with target * only, use the ARN partition and action service as the comparison prefix. Keep * unchanged for simulation, template changes and declared application actions. A denial that depends on the unresolved target is also INDETERMINATE. The standard trailing :* on a log group ARN is not an unresolved name.

### Matching fallback statements

Match Action case-insensitively with `*` and `?` wildcards. For NotAction, consider actions outside its exclusions. A Deny scoped only to `*` has no resource restriction.

### Unsupported template constructs

Report transforms other than SAM and AWS::LanguageExtensions, Fn::Transform including AWS::Include, unresolved loops, remote nested templates and custom resources without a Lambda function ARN as ServiceToken. Include unsupported constructs in the current template when updating or deleting a stack.

### Unsupported SAM settings

Report Function AutoPublishAliasAllProperties, and StateMachine AutoPublishAlias and DeploymentPreference, including values from Globals. Skip expansion of the affected parent.

### Unsupported SAM children

Flag unknown event types, conditional Fn::If destinations in EventInvokeConfig and PropagateTags when children are generated. Skip only the unsupported event for an unknown event type. Flag Connectors on any resource even under a false condition.

### Undefined references

Check logical IDs and parameters in every resource attribute, DependsOn and output Ref, Fn::GetAtt and Fn::Sub expressions, even in inactive branches. Exempt names prefixed by a SAM logical ID. Skip this check when unsupported constructs prevent expansion.

### Inactive targets

Report active resources and outputs that reference resources excluded by false conditions through Ref, Fn::GetAtt, Fn::Sub or DependsOn. Ignore unselected branches and avoid asserting absence when the source, branch or target condition is unknown.

### Evaluation errors

Report invalid template evaluations, including an out-of-range Fn::Select index, without relying on that evaluation in a later step.

### Uncertain change type

When the change type is unresolved, evaluate every plausible outcome among no change, update and replacement. This includes changes to conditionalCreateOnlyProperties, unversioned SSM dynamic references and unavailable SSM comparisons. Pass this check only if all plausible outcomes pass. Otherwise report INDETERMINATE.

### Lossy comparisons

Propagate ambiguous GetTemplate text through outputs and exports. Show no confirmed change for text loss alone. Resolve create-only names from physical IDs when possible. Exclude schema tag and untag actions on such updates only if merged tags are known equal. Warn for possible replacement or a missing permission for a possible update. When equal Fn::Equals operands contain a question mark or unequal operands match after replacing non-ASCII characters with question marks, treat the comparison as unknown only in the original deployed template. Treat a deployed Fn::Split delimiter containing a question mark as unresolved during evaluation. For resource properties, compare literal Fn::Split inputs, including splits selected at a fixed index. If both selected values are known and equal, ignore text loss confined to other elements. When two resolved Fn::Base64 values differ, compare their decoded text and retain the expression dependencies, including Fn::Sub. Treat an exact match of literal ASCII inputs as unchanged. If only GetTemplate substitution explains the difference, list the resource in Unchecked and warn for possible replacement even when data loss is accepted. Preserve uncertain comparisons through Fn::Select and Fn::Equals and list affected resource properties in Unchecked. Carry that cause through Condition, Fn::Not, Fn::And and Fn::Or unless the result is decisive. Resolve membership as described in DI-011 and warn for unresolved text loss in Fn::If, resource and output conditions. Compare proposed and previously simulated values literally.

### Service value constraints

Use evaluated changes only, without additional reads. Reject a definite in-place decrease in EC2 volume size, RDS instance storage outside cluster and custom engines, and the documented FSx configurations. Compare the effective function timeout and SQS visibility timeout only on mapping creation, replacement or update. Leave unresolved comparisons unscored.

### Documented in-place updates

Treat only documented DBInstance and AutoScalingGroup conditional paths as updates. Keep independent replacement causes and apply the rule to additions and changes when the proposed property is present, even if its value is pending. For Auto Scaling, apply this exception only when the proposed WillReplace is false or absent. True overrides rolling updates and triggers replacement for changes to LaunchTemplate, LaunchConfigurationName, VPCZoneIdentifier or PlacementGroup, with a possible replacement for uncertain changes or an unresolved flag on the first three fields.

## Use existing templates directly

Accept YAML and JSON CloudFormation templates, SAM templates and synthesized CDK templates. Support a single stack in one command without a plan.

### One-stack entry point

Normalize the single-stack form to one step containing one stack. See the [CLI reference](cli-reference.md) for accepted inputs. Repeated --capability values form the stack list. An explicit stack list replaces the plan default, including an empty list. Missing IAM capabilities in an explicit list block deployment. Missing AUTO_EXPAND in an explicit list warns because change sets ignore it. With no list, warn only about newly introduced requirements absent from previous acknowledgements. If required capabilities are implicit and no capability warning applies, list the affected stacks once in Unchecked without changing verdicts, counts or exit status.

### Template input

Resolve template paths relative to the plan file. Load JSON and YAML with CloudFormation shorthand tags. Process synthesized CDK templates as ordinary CloudFormation. AWS::CDK::Metadata requires no IAM operations.

### SAM globals

Merge supported Function Globals and StateMachine PropagateTags by map key, prepend global list elements and prefer local scalar values. Replace Function Architectures as a whole. Include inherited references in existence, export order and importer checks.

### SAM expansion model

Follow aws-sam-translator v1.118.0 for supported child logical IDs, types, unevaluated properties, attributes and DependsOn. Include children in changes, permission, name, reference and inventory checks. Resolve Version, Alias, DestinationQueue and DestinationTopic symbols in Ref, Fn::GetAtt and Fn::Sub.

### SAM expansion errors

Report generated logical ID collisions and invalid transform inputs. ZIP functions require Runtime and Handler. InlineCode takes precedence over CodeUri. A state machine requires exactly one of Definition and DefinitionUri and cannot specify both Role and Policies. When unknown values prevent determining a child ID, name or existence, explain why and omit the affected expansion.

### SAM function events

Expand Schedule, CloudWatchEvent and EventBridgeRule into an Events rule and Lambda permission, including the queue and queue policy for an SQS dead-letter configuration. Expand SQS, Kinesis and DynamoDB into Lambda event source mappings.

### SAM state machine events

Expand StateMachine Schedule, CloudWatchEvent and EventBridgeRule into an Events rule and the IAM role used to invoke the state machine. A Schedule with an explicit RoleArn uses that role instead.

### SAM invocation destinations

Expand EventInvokeConfig to a Lambda event invoke configuration. Generate a queue or topic for an SQS or SNS destination without an explicit Destination.

### SAM versions and aliases

Expand AutoPublishAlias into a Lambda version and alias. Derive the version ID from parameter-resolved Code and the relevant Environment, MemorySize and SnapStart inputs or AutoPublishCodeSha256.

### SAM alias references

Target the alias in rule targets, permission and event source FunctionName, and the invocation configuration Qualifier and DependsOn.

### SAM transform inputs

Resolve transform-time inputs such as alias names, version Code and invocation settings with parameters, defaults, AWS::Region and AWS::Partition. Normalize numeric and boolean parameters to strings. Evaluate Schedule Enabled before resolving intrinsics, following the translator's truthiness behavior.

### SAM parent and role changes

Judge the parent and implicit execution role through their transformed schemas. Do not expand policy templates. Compare generated role inputs separately from other parent changes. Keep unresolved managed policy names as marked values, comparing the names without warning on resolution alone. Report undecidable role conditions and unsupported IgnoreGlobals settings.

### SAM role lifecycle

For a Function or StateMachine without Role, model an implicit role with the logical ID suffix Role. Removing Role creates it. Adding Role removes it subject to DeletionPolicy. A RolePath change replaces it subject to UpdateReplacePolicy. Update a continuing role when its generated inputs or stack tags change. These include Policies, Tracing, PermissionsBoundary, Tags and event-derived policies, plus function-specific inputs such as VpcConfig, AssumeRolePolicyDocument, DurableConfig, DeadLetterQueue and EventInvokeConfig. For generated policies, Function VpcConfig and DurableConfig depend on presence and tracing applies unless Disabled. StateMachine tracing requires Enabled to be true. A CodeUri change alone does not update the role. See [SAM resources](https://github.com/aws/serverless-application-model/blob/v1.118.0/samtranslator/model/sam_resources.py#L1008-L1076) and the [state machine generator](https://github.com/aws/serverless-application-model/blob/v1.118.0/samtranslator/model/stepfunctions/generators.py#L221-L250).

### SAM role passing

Treat passing the implicit role as required. Include RolePath in its ARN. Target the new role on creation or replacement, and the recorded role for a continuing role.

### Template expansion and nested stacks

Combine IAM requirements from expanded resources and local nested stacks at the root. Named IAM covers unnamed IAM. Direct deployments using transforms including SAM require CAPABILITY_AUTO_EXPAND. Change sets ignore it.
Apply [AWS::LanguageExtensions](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/transform-aws-languageextensions.html) before SAM to both original and proposed templates. Expand nested Fn::ForEach loops in Resources, Properties, Conditions and Outputs. Resolve identifiers in Ref and remove non-alphanumeric characters from &{identifier} in keys and values. Warn if the collection is unknown. Evaluate Fn::Length, Fn::ToJsonString, Fn::FindInMap with DefaultValue, and intrinsic functions in DeletionPolicy and UpdateReplacePolicy.

Follow the [SAM resource naming rules](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/sam-specification-generated-resources-function.html) for FunctionUrlConfig. Target the published alias when present and generate both public permissions only for NONE. Apply Globals to [DeploymentPreference](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/sam-property-function-deploymentpreference.html) and create a group per enabled function, a shared application and a service role when Role is omitted. Apply hooks to the alias and alarms to the group. Treat local CodeUri and DefinitionUri paths as unknown S3 locations. Use the local CodeUri path for the published version ID.

Resolve local TemplateURL paths of [nested stacks](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-nested-stacks.html) relative to the parent template. Read current state by physical ID and key snapshots and rows by parent/logicalId. Use the specified RoleARN, then the recorded role, then the parent role. Check stack operations against the child ARN and pass only an explicit role. Resolve parameters through parent resources and sibling outputs. Pass individual unknown values to the child and warn if the entire parameter map is unknown. Apply the same step-wide execution role comparison to nested operations. Evaluate children in the parent step, respect retention on removal and expose projected outputs to the parent. Independent stacks see changes only after the step.

Use the identities of newly created and replaced parent resources when projecting child parameters and outputs. Keep the deployed value when the expression, dependencies and evaluated value are unchanged. If a new value is unresolved, preserve the uncertainty of the change. Construct generated stack names from the parent name, logical ID and generated suffix, in that order. Resolve role references across the same stack tree. Warn if a role being changed could match the execution role. Retain preserves the names and exports of detached descendants. Treat reuse of the same logical ID as a new creation.


### SAM subscriptions and policy templates

Expand direct SNS events and substitute policy parameters using the SAM Translator v1.118.0 definitions.

## Support CI/CD gates

Provide exit codes and a machine-readable result with read-only credentials. Measure and document run time.

### Read efficiency

Run independent reads concurrently and reuse connections. Share the distinct type iterator across at most three concurrent DescribeType readers. Use adaptive SDK retries with up to six attempts and ten sockets per endpoint for CloudFormation, IAM and SSM. Include the operation name in AWS errors. Share identical simulation requests within a run. Batch concurrent actions that share identity policies, boundary, context and resource ARNs. Follow IsTruncated and Marker through the last page. On InvalidInput, bisect only the affected batch until the incompatible actions are isolated. Send wildcard actions separately. Treat InvalidInput or ValidationError for such an action as a missing result.

### Readable report

Start with region, stacks and CREATE, UPDATE or DELETE operations. Present every step and stack in plan order with changes, findings and counts. When a property is absent, group the resulting informational messages about unnecessary permissions by resource and handler within each stack and execution role. List operations on one line in first-seen order. Preserve warnings, errors, individual JSON findings, counts and verdicts.

### Machine-readable report

Write the requested JSON result with plan errors, findings, change details and counts. Identify resources, changes, handlers, applicable removal policies and reasons. Permission findings include action, target, decision and dependency information as applicable.

### Exit status and diagnostics

Use the exit codes defined in the [CLI contract](cli-reference.md). Exclude NOT_REQUIRED denials from the verdict. Send a concise input or SDK error to standard error.

### Elapsed time

Measure durationMs from the start of the rehearsal through the last evaluation, including AWS reads. Document the result in milliseconds.

### Offline test coverage

Inject the AWS connection into the simulator. Use synthetic inputs and recorded simulator responses in tests. Keep replay internal to tests. Exclude live snapshots, templates, policies and results from published fixtures.

### Rehearsal scope

Partition the check identifiers between applied and omitted checks on every run. List unreviewed changed properties without their values. Group non-ASCII notices only on the terminal. Put scope immediately before the unchanged verdict line, preserving counts and exit codes.

### Replacement and removal summary

Count each stack operation in each step. Separate possible replacements and retained removals. Show up to five names per nonempty group before Checked.

## Minimize runtime dependencies

Keep runtime dependencies to a minimum and separate development tools from packages required to run the CLI.

### Runtime packages

Use only four AWS SDK for JavaScript v3 clients (CloudFormation for stack and schema reads, Cloud Control for explicit resource identifiers, IAM for role reads and simulation, SSM for parameter lookups) and yaml for template and plan parsing as direct runtime dependencies. Use the clients’ default credential resolution and profile option. Leave signing, retries and credential resolution to the SDK. Node has no built-in CloudFormation YAML parser. Keep specification, code generation, compilation and test tooling in devDependencies.

### Argument parsing

Generate the CLI with cli-contracts using only Node.js built-ins. Forward the parsed command arguments, options, region and profile to the library. Write the resulting output and set process.exitCode without forcing the process to exit. Keep parser logic out of this project. Use no additional packages for plan checks, concurrency control or retries.

## Generate documentation from contracts and tested examples

Generate command, argument, option and exit code descriptions in the README and documentation from the CLI contract. Embed examples from tested files or test code using embedoc.

### Contract checks

Generate command descriptions, argument and option documentation and exit codes from the CLI contract. Use embedoc to include tested fixtures. Validate the specifications and contract, check regeneration, build and run tests with pinned dependencies in CI.

## Check deployed resources and application access

Compare selected live stacks against their deployed templates without a proposed update. Optionally run the same comparison alongside rehearsal.

### Compare deployed stacks concurrently

Select stack names and apps from a plan without loading proposed templates or scheduling changes. Capture deployed templates, resources and role policies. Report missing stacks as errors in drift and skip them for run --drift. Require live data.
In standalone drift, omit ListImports and request type schemas only for tagging on application targets with tags. If DescribeStacks, GetTemplate or ListStackResources fails after retries, warn on the affected stack, continue with other stacks and exit with status 1. A missing stack remains an error. A rehearsal still requires a complete read.
When a plan and repeated `--stack` options are supplied to drift, select unique parent names in plan order. Reject unknown names as plan errors before AWS calls. Include nested stacks and only the selected declarations. Load application sources only for selected runsAs stacks, including their targets even outside the selection.
Run up to five CloudFormation detections concurrently, counting nested physical IDs individually. Start the next queued detection when a slot becomes available, without waiting for other detections or result pages. Poll every three seconds while in progress and read all result pages. Report modified paths and deletions as errors. Include values only in JSON. Warn about stale results, unknown status, failed detection and empty coverage. List unreported resources as `stack/id: AWS returned no drift result for type` under `unchecked` except nested stacks with their own row. AWS does not support drift detection for every resource type, as shown in the [resource support table](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/resource-import-supported-resources.html).
For drift and run --drift, each acceptedDrift entry requires exactly four nonempty strings: stack, resource, path and reason. The root stack must appear in the plan. Match the full nested stack name, logical ID and property path literally. An accepted path passes regardless of how its value changes. Only MODIFIED properties qualify. Missing or empty difference lists remain errors, as do unaccepted differences and deletions. This does not affect other checks.
Keep each accepted difference in JSON as a separate drift finding with severity none. Show its path and reason as info and append the accepted count to the stack verdict when nonzero. Never display property values in the terminal. After completed detection, report unused declarations as informational findings for absent template resources, IN_SYNC resources or compared MODIFIED resources without the path. Exclude stale or unavailable comparisons. Keep verdicts and accepted counts unchanged.
Replay deployed IAM resources together in an empty role and policy ledger. Compare each selected AWS::IAM::Policy against its target roles, including roles outside the selection, ignoring object key order and singleton wrapping. Report missing or different documents as errors on the declaring policy, naming the role. Unresolved or unreadable targets produce policy warnings. Keep undeclared attachment warnings on the role. Report accepted drift for a missing nested stack as unused on its selected root when the parent was read. List user and group targets as unchecked. Leave other declared properties to CloudFormation.
Evaluate application access once with all resources marked changed. Keep deployed state separate from the evolving rehearsal. Aggregate drift into the summary and overall verdict only.

### External application roles

Resolve literal role ARNs through the existing resource role reads. Add no implicit stack dependency.

## IAM judgment accuracy (ISO/IEC 25010 functional suitability)

Verify the permission verdict against a finite model of possible request contexts.

### Tested scope

Generate Allow and Deny statements in role policies and permissions boundaries. Combine Action, NotAction, Resource, NotResource, policy variables, exact actions and action wildcards with StringEquals, StringNotEquals, their IfExists variants, Null, ForAllValues:StringEquals and ForAnyValue:StringEquals.
Enumerate both missing tags independently (absent, red or blue) and all representative Auto Scaling actions covered by the requested pattern. A pass requires every combination to allow access. An error requires at least one denial. Warnings count toward neither rate.
The model excludes resource policies, service control policies (SCPs) and session policies. A resource policy may grant an implicitly denied request, which can produce a warning. SCPs and session policies can deny a request even when the rehearsal passes.
The AWS data check exercises create, update and delete handlers across all published CloudFormation types and compares mapped target ARNs with the AWS Service Reference.
Compare new CDK templates in a temporary build against the current decisions and effective ARNs for changed types. Fail on changed decisions, changed ARNs, Service Reference mismatches or unavailable or invalid data. Keep the [IoT Wireless ImportTask path](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsiotwireless.html) when the CDK path differs.

## Reproducible results (ISO/IEC 25010 reliability)

Keep JSON stable across response schedules.

### Merge concurrent findings in input order

Keep detection and application checks concurrent. Collect rows in stack order, then combine detection results, role comparisons and application checks in that order. Sort unchecked entries.

## Explain permission findings (ISO/IEC 25010 usability)

Identify the policies behind explicit denials and warnings about missing context or overlapping patterns.

### Identify relevant policy statements

Report the inline name or managed ARN, the original Sid or zero-based statement number, and a boundary flag for permissions boundaries. Use MatchedStatements when identifiable. Otherwise list all action-matching Deny candidates in JSON and suppress ambiguous attribution in the terminal. Show only the first reference when identifiable. Include statements responsible for context and overlap warnings. An implicit denial alone has no matching statement.

## Bound live requests (ISO/IEC 25010 performance efficiency)

Scale standalone drift calls with the number of stacks, roles and policies.

### Count standalone drift operations

For single-page responses with immediate completion, read exports once. Describe, fetch the template, list resources, start detection, poll and read drift once per stack. Read and list attachments and inline policies once per role, fetch each inline policy once and fetch metadata and the default version once per distinct managed policy. Skip unused imports, type schemas and simulations.

## Handle AWS failures (ISO/IEC 25010 reliability)

Retry throttling and preserve results from unaffected stacks.

### Isolate failed stack reads

Use SDK retries. For DETECTION_FAILED with a structured Failures list, keep the detection slot and retry only the first 200 resources reporting Internal Failure via LogicalResourceIds after three seconds. Retry at most twice, narrowing the list to remaining internal failures. Preserve overflow and other failures. If starting or polling a retry throws, warn and retain the previous failures. Read resource drift pages once after the final attempt, comparing timestamps to the first detection. Group unresolved resources by reason in a single warning per reason and skip stale and unused notices for those resources. Keep the original failure warning for unstructured reasons.
In standalone drift, retain the failed operation on the affected row and finish other stacks. A failed read cannot yield PASS.

## Trace result inputs (ISO/IEC 25010 compatibility)

Report the package version and SHA-256 of each input file used for the plan, templates and snapshot.

### Record files used by each run

Use tool for the package version and inputs for plan, snapshot and templates. Key templates by logical stack path, with an array in step order for repeated paths. Hash bytes during the existing reads. Keep hashes in JSON and omit file contents. Standalone drift does not read proposed templates.

## Maintainability (ISO/IEC 25010)

Link every source declaration to design and keep one mapping table for action requirements. Exercise the same interface across supported Node and OS versions (compatibility). Measure whether tests detect changes to decisions and classify every surviving mutation.

### Traceability

Check source declarations against design and outer tests against passing JUnit results. Reject empty inventories. Run contracts on Linux with Node.js 24.24.0 and 26. Generate documentation on Linux only. Use propertyMap as the shared registry for runtime decisions, schema checks and exhaustive tests. Before a release, manually mutate comparisons, logical operators, if conditions and boolean literals in change detection, permission decisions, execution roles, simulation, the ledger, template evaluation, physical name and capability checks, and data loss checks. For a pull request, select only changed source lines. Record equivalent cases with reasons and distinguish test gaps from execution errors.

## Failure modes

Prioritize missed replacement and deletion above all other failures. Preserve confidentiality (ISO/IEC 25010 security) and report incomplete reads.

### Failure testing

Assemble the run result from per-stack changes, findings and isolated failures. Exercise denied operations, replacement and deletion, false blocks, terminal disclosure and read failures. Report parsing failures with the supplied file name or response source, line, column and a fixed reason without quoting the input. Escape control characters, bidirectional overrides and isolates, and leading :: and ##[ on the terminal and preserve JSON values. Set mode 0600 on owned regular Linux output files, including overwrites. On mode change failure report one line on stderr and continue writing. Document the remaining limits for each.

## Prevent unplanned data loss

Block unacknowledged deletions and replacements only for listed types and operations. Warn on possible covered replacements. Report unreviewed deletions and definite or possible replacements in Unchecked without changing the verdict.

### Stateful resource types

Classify stateful resources using the attributed cfn-lint list and documented additions. Include types that normally require confirmation before losing important user data. Generate the covered operations by service from the same lists. Check type names against public schemas. A type with an explicit operations map covers only the listed operations and uses their diagnostic text. Other listed types cover deletion and replacement. Count all public types as classified, excluded or not reviewed. List unreviewed names only in JSON. Report new names since the last inventory refresh without failing. Identify uninspected resources inside stack sets and provisioned products in the diagnostic. Evaluate nested resources rather than the stack container.

### Data loss declarations

Group deletions and definite or possible replacements of unreviewed types in one Unchecked entry per stack. Skip retained deletions and explicitly excluded types. Leave verdicts and finding counts unchanged. For listed types, consume one matching declaration per operation in step order, including possible replacements. Match stack path, logical ID and operation exactly. Use duplicate declarations in input order. When exhausted, report the last step that used a match. List unused entries in input order. Deletion with Retain or RetainExceptOnCreate needs no declaration. Snapshot deletion does. For types covered by the replacement check, require a declaration even when the old resource is kept and warn about possible replacement unless accepted. Operations outside a listed type's scope do not consume a declaration or appear as unreviewed. Report accepted reasons, totals and unused declarations. Preserve all other findings.
<!--@embedoc:end-->
