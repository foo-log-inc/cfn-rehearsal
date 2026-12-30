# Guide

Use Node.js 24.24.0 or later. CI tests Linux with Node.js 24.24.0 and 26. Other platforms may work but are not tested.

With a narrowly scoped execution role, a denied optional operation can make a rehearsal `INDETERMINATE`.<br>
“The handler may need this action” means the operation depends on how the handler applies the change.<br>
Check the affected properties before and after the change, then grant the action only if the deployment needs it.

<!--@embedoc:spec section="preview"-->
Use Node.js 24.24.0 or later. To see the commands without installing locally, run `npx @foo-log-inc/cfn-rehearsal@1.0.0 --help`.

To try the examples, start in an empty directory.

```sh
npm init -y
npm install @foo-log-inc/cfn-rehearsal@1.0.0
cp -R node_modules/@foo-log-inc/cfn-rehearsal/examples .
```

If you have the release archive, replace the install command with `npm install ./foo-log-inc-cfn-rehearsal-1.0.0.tgz`.

Configure AWS credentials and a region for the caller. Replace the sample role ARN in `examples/rollout.yaml` with your CloudFormation execution role ARN. The caller reads AWS state and simulates permissions without deploying the plan.

```sh
npx --no-install cfn-rehearsal run examples/rollout.yaml --json result.json
```

Both templates request the log group name `/sample/test`. With new stacks, an available name and sufficient permissions, step 2 reports a conflict with step 1. Expect `BLOCKED` and exit code 1. Existing stacks and permissions can change the findings.

To use the API, save the following as `rehearse.mjs` and run `node rehearse.mjs`. For TypeScript, install `@types/node` as a development dependency.

```ts
import { run } from '@foo-log-inc/cfn-rehearsal';

const plan = 'examples/rollout.yaml';
const response = await run({ plan }, { json: 'result.json' });
if ('stdout' in response) process.stdout.write(response.stdout);
if (response.stderr) console.error(response.stderr);
process.exitCode = response.exitCode;
```

The library also exports `drift`, `snapshot` and the types `Plan` and `Result`. The rollout example deliberately proposes a duplicate log group name.

<!--@embedoc:end-->

## Try one stack

<!--@embedoc:spec section="single"-->
Use a configured AWS profile and region.

```sh
npx --no-install cfn-rehearsal run --stack app --template examples/app.yaml
```

`--role ARN` Execution role for one stack. If omitted, use the existing stack role. If the role cannot be determined, the outcome is indeterminate.

`examples/app.yaml`

```yaml
Parameters:
  Stage:
    Type: String
    Default: test
Resources:
  AppLogs:
    Type: AWS::Logs::LogGroup
    Properties:
      LogGroupName: !Sub /sample/${Stage}
```
<!--@embedoc:end-->

## Rehearse a rollout

Use `steps` to set the deployment order. To deploy a stack twice, list it in two separate steps.

Keep `NoEcho` parameter values out of the plan. AWS failure messages and semantic validation errors can include parameter values. Syntax errors identify the file as supplied or the AWS response and give the line, column and reason without quoting the input. The terminal escapes control characters. JSON preserves the original values. On Linux, regular JSON reports and snapshots owned by the process user are written with mode `0600`, including on overwrite. If the mode change fails, the command reports it on stderr and still writes the file. Before sharing a file written inside a container with another user on the host, adjust its permissions for that user.

<!--@embedoc:spec section="rollout"-->
Rehearse every step and save the result for CI.

```sh
npx --no-install cfn-rehearsal run examples/rollout.yaml --json result.json
```

Template paths are relative to the rollout plan file.

`examples/rollout.yaml`

```yaml
role: arn:aws:iam::123456789012:role/CfnDeploy
steps:
  - stacks:
      - stack: storage
        template: storage.yaml
  - stacks:
      - stack: app
        template: app.yaml
        parameters: {Stage: test}
  - stacks:
      - stack: old
        delete: true
```
<!--@embedoc:end-->

<!--@embedoc:spec section="outputs"-->
A parameter value such as `{output: data/BucketName}` reads the named stack output at the start of the step. Use the deployed value initially and the simulated value after an earlier step changes the stack. A missing stack or output is a reference error. If an earlier step removed the stack or output, the report identifies that step. Pass unresolved values through without warning when the output is known to exist. Warn if the producing stack could not be evaluated or the output’s condition is undecidable. Retain deployed values for stable outputs. Use the recorded identity for unchanged and updated resources. Use an ARN-valued physical ID directly, or substitute the physical ID into the ARN template. For creation and replacement, derive the name, Ref and ARN from the new declaration. Ref returns a queue URL for SQS and an ARN for SNS topics, managed policies, Secrets Manager secrets and state machines. For an unnamed secret, use the logical ID as the prefix for the secret name in the ARN. Track the stack and logical ID internally to distinguish generated secrets. Mark generated names and service-assigned IDs as unresolved. Keep each field only when all plausible changes agree. Use these values for references, outputs, exports and the next step.
<!--@embedoc:end-->

## Check application access

<!--@embedoc:spec section="application"-->
Each entry in `apps` names a Lambda function (including SAM), ECS task definition or IAM role as `runsAs: stack/logicalId`. For an external role, use the full IAM role ARN, for example `runsAs: arn:aws:iam::123456789012:role/service/Orders`. The same source declarations apply. A matching function Role or task TaskRoleArn counts as declared. An unreadable, missing or cross-account role leaves the check indeterminate. ECS applications use `TaskRoleArn`. List source files under `sources` relative to the plan. The optional `names` map expands stack aliases only in `runsAs` and source declarations.

Write `@resource stack/logicalId` or `@resource arn:...` anywhere on a line, followed by `@actions service:Name, service:Name` on the next line. No particular comment prefix is required. Only whitespace and a closing delimiter (`*/`, `*/}`, `-->`, `"""` or `'''`) may follow the values. Each source must contain a declaration. The rehearsal always validates adjacent `@resource` and `@actions` lines, even if both values are malformed. Unpaired annotations without a resource or action value, such as Java's `@Resource private DataSource x;`, are ignored. Misspelled or unpaired markers, a colon after a marker, trailing text, empty entries and wildcard actions are input errors reported with the file and line number.

Append an optional path to a logical ID, for example `data/Orders/index/ByCustomer`. Without a path, S3 object actions use the bucket ARN followed by `/*`. Actions with `Object` or `Multipart` in their names qualify unless the name also contains `Bucket`. The rehearsal reads declarations without parsing code and cannot verify that the code matches them. Declare the required key actions separately for KMS-encrypted resources.

`examples/application.yaml`

```yaml
role: arn:aws:iam::123456789012:role/CfnDeploy
names: {data: sample-data}
apps:
  - runsAs: app/Worker
    sources: [worker.ts]
stacks:
  - {stack: app, template: worker.yaml}
  - {stack: sample-data, template: files.yaml}
```

`examples/worker.ts`

```ts
// @resource data/Files
// @actions s3:ListBucket, s3:GetObject
```
<!--@embedoc:end-->

## Names and capabilities

For a direct deployment, declare the acknowledgements you will send to CloudFormation. For example, set `capabilities: [CAPABILITY_NAMED_IAM, CAPABILITY_AUTO_EXPAND]` at the top of a plan for a SAM template with named roles. A stack list replaces the default. An empty list explicitly acknowledges none. Include the requirements of local nested templates in the parent list. `CAPABILITY_NAMED_IAM` also covers resources that need only `CAPABILITY_IAM`.

An explicit list that omits a required IAM capability blocks the plan. If you omit the list, the rehearsal warns only about new requirements that the previous acknowledgements do not cover. A missing `CAPABILITY_AUTO_EXPAND` produces a warning for an explicit list or a newly introduced macro. Direct stack creation and updates need it for macros. [Change sets](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_CreateChangeSet.html) ignore it, so you can safely include it for either method.

```sh
npx --no-install cfn-rehearsal run --stack app --template app.yaml --role "$ROLE_ARN" --capability CAPABILITY_NAMED_IAM --capability CAPABILITY_AUTO_EXPAND
```

Cloud Control checks for existing resources before creation or replacement with a new name. A snapshot stores the outcome for each checked identifier and the previous stack capabilities. Recapture if an old snapshot lacks a required lookup. Replay uses the recorded answers and still calls IAM for policy simulation.

Only plans creating explicitly named resources of the supported types, including replacements under new names, trigger a list scan, once per type across all steps and pages. For EC2 security groups, the scan reads each distinct ID missing a group name with GetResource, up to five at a time. If the list exceeds 200 rows, it skips all individual reads and reports `too many to compare` in Unchecked. Snapshots keep the outcome for each candidate and discard the listing.

## CI

<!--@embedoc:spec section="exits"-->
`--json FILE` Write the machine-readable rehearsal result to this file.

`durationMs` Elapsed milliseconds from rehearsal start through the last evaluation, including AWS reads.

- `0` Every step and any requested drift checks passed.
- `1` A step is blocked or indeterminate, input data is invalid, or an AWS request failed.
- `2` Invalid arguments.
<!--@embedoc:end-->

For named secrets, load balancers, target groups and security groups, the rehearsal caller needs `cloudformation:ListResources` and the list handler permissions for the types in use. No new runtime dependency is required. For example, the corresponding actions include `secretsmanager:ListSecrets`, `elasticloadbalancing:DescribeLoadBalancers`, `elasticloadbalancing:DescribeTargetGroups` and `ec2:DescribeSecurityGroups`.

For live rehearsal and snapshot capture, supplement the first statement with the read handler permissions for the types being checked (for example, `logs:DescribeLogGroups` for log groups). The caller uses `cloudformation:GetResource` to check names. Add the `DriftOnly` statement for drift detection. The caller also needs `cloudformation:DetectStackResourceDrift`, `cloudformation:BatchDescribeTypeConfigurations` and read permissions for the resource types in each selected stack. The execution role is the subject of the simulation. You can scope `ssm:GetParameters` to the parameter ARNs used by your templates.

<!--@embedoc:spec section="policy"-->
```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "cloudformation:GetResource",
      "cloudformation:ListResources",
      "cloudformation:DescribeStacks", "cloudformation:GetTemplate",
      "cloudformation:ListStackResources", "cloudformation:DescribeType",
      "cloudformation:ListExports", "cloudformation:ListImports",
      "iam:GetRole", "iam:ListRolePolicies", "iam:GetRolePolicy",
      "iam:ListAttachedRolePolicies", "iam:GetPolicy", "iam:GetPolicyVersion",
      "ssm:GetParameters", "iam:SimulateCustomPolicy"
    ],
    "Resource": "*"
  }, {
    "Sid": "DriftOnly",
    "Effect": "Allow",
    "Action": [
      "cloudformation:DetectStackDrift",
      "cloudformation:DescribeStackDriftDetectionStatus",
      "cloudformation:DescribeStackResourceDrifts"
    ],
    "Resource": "*"
  }]
}
```
<!--@embedoc:end-->

### GitHub Actions

Use a trusted, protected main branch. Pin `@foo-log-inc/cfn-rehearsal` in your lockfile. Set `REHEARSAL_READ_ROLE` to a read-only role with the live rehearsal permissions above. Restrict its OIDC trust to this repository and branch. Do not run untrusted PR or fork code in the credentials job. The deployment placeholder runs only after a successful rehearsal. A skipped, failed, indeterminate or timed-out rehearsal prevents deployment.

Keep `result.json` on the runner unless you have reviewed its contents and restricted artifact access and retention. It can contain configuration values. Local mode `0600` does not protect an uploaded artifact.

<!--@embedoc:spec section="workflow"-->
```yaml
name: Rehearse before deployment
on:
  push:
    branches: [main]
permissions: {}
jobs:
  rehearse:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020
        with:
          node-version: '24.24.0'
      # The trusted main branch pins @foo-log-inc/cfn-rehearsal in package-lock.json.
      - run: npm ci --ignore-scripts
      - uses: aws-actions/configure-aws-credentials@e1253824e5c10ff9df46874f81ed3ec929e19cfd
        with:
          role-to-assume: ${{ vars.REHEARSAL_READ_ROLE }}
          aws-region: us-east-1
      - run: npx --no-install cfn-rehearsal run examples/rollout.yaml --json result.json
  deploy:
    needs: rehearse
    if: success() && needs.rehearse.result == 'success'
    runs-on: ubuntu-24.04
    permissions: {}
    steps:
      - run: echo "Replace this step with your deployment of the rehearsed commit."
```
<!--@embedoc:end-->

### Snapshot and replay

```sh
npx --no-install cfn-rehearsal snapshot examples/rollout.yaml --out env.json
npx --no-install cfn-rehearsal run examples/rollout.yaml --snapshot env.json
```

<!--@embedoc:spec section="snapshot"-->
`--snapshot FILE` With a complete snapshot, the only AWS action needed for the rehearsal is iam:SimulateCustomPolicy. Capture the current state including nested stacks without invoking the policy simulator.
<!--@embedoc:end-->

## Example result

<!--@embedoc:spec section="output"-->
```text
Region: us-east-1
CREATE storage
CREATE app
DELETE old
Step 1: PASS
  storage: PASS
    create Logs (AWS::Logs::LogGroup)
    info Logs create: 2 permissions not needed because the associated properties are absent: logs:PutRetentionPolicy, logs:AssociateKmsKey
Step 2: BLOCKED
  app: BLOCKED
    create AppLogs (AWS::Logs::LogGroup)
    info AppLogs create: 2 permissions not needed because the associated properties are absent: logs:PutRetentionPolicy, logs:AssociateKmsKey
    error /sample/test already in use by storage (from step 1)
Step 3: PASS if step 2 succeeds
  old: PASS
Unchecked values storage: Logs
Unchecked values app: AppLogs
Checked: replacements, dataLoss, executionPermissions, references, names, capabilities, storageDecrease, sqsMappingTimeout, applicationPermissions
Not checked: drift
  Other service value rules, service quotas, organization policies (SCPs/RCPs), resource policies, custom resource logic
BLOCKED — errors: 1, warnings: 0
```
<!--@embedoc:end-->

### Reading replacements and deletions

`run` counts changes per stack at each step. Replacing the same resource in two steps counts twice. Each row shows up to five entries and the remaining count. Property names identify replacement causes without revealing values. Zero counts are omitted. The summary does not affect the verdict or exit code.

```text
Replacements (2): app/Sg (GroupDescription), app/Tg (Port)
Possible replacements (1): app/Subscription (FilterPolicy)
Deletions (1): app/Topic
Removed from stack, retained (1): data/Logs
```

The JSON `summary` always includes `replacements`, `possibleReplacements`, `deletions` and `retained`, even at zero. A `replace` entry in `changes` with `possibleReplacement: true` counts only towards possible replacements. A `delete` with `oldPolicy` set to `Retain` or `RetainExceptOnCreate` counts as retained. Replacing a resource while retaining the original counts only as a replacement.

## Check deployed stacks

```sh
npx --no-install cfn-rehearsal drift --stack data --stack app --json drift.json
npx --no-install cfn-rehearsal drift examples/rollout.yaml
npx --no-install cfn-rehearsal drift examples/rollout.yaml --stack app
npx --no-install cfn-rehearsal run examples/rollout.yaml --drift
```

Use `--region` and `--profile` to select the live environment. A plan supplies stack names and application declarations. Standalone drift ignores proposed templates and step order. Use repeated `--stack` options alone or with a plan. With a plan, name parent stacks to check in plan order, including their children and accepted drift. Stack-based applications run only for selected `runsAs` stacks. External role ARNs have no owning stack and remain in scope. Their targets may be read outside the selection. Missing stacks are errors. The report has an empty `steps` array.

With `run --drift`, detection starts against the initial state alongside rehearsal. New stacks are skipped. The check requires live data and cannot use `--snapshot`. All steps run even when drift is detected. The `drift` rows contribute to the summary, overall verdict and exit code without changing step verdicts.

[CloudFormation drift detection](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-stack-drift.html) runs on up to five stacks at once, including nested stacks. For internal failures, the tool retries up to 200 affected resources twice at three-second intervals. Look for child rows under `parent/logicalId`. Unaccepted modifications and deletions are errors. **JSON reports can contain sensitive expected and actual values, including environment variables.** Terminal output shows property paths only. Stale or unknown results, failed detection and stacks with no comparable resources produce warnings. Check `unchecked` for missing coverage.

Each selected `AWS::IAM::Policy` is checked against its target roles, even outside the selection. Missing or different documents are errors on the declaring stack. Roles with attachments or boundaries absent from the selected templates produce warnings. Unreadable roles and unresolved documents also produce warnings. User and group targets are unchecked. Application permission checks include unchanged resources and declared application actions. No resources are repaired.

### Accept specific differences in a plan

<!--@embedoc:spec section="acceptedDrift"-->
Accept only the exact stack, logical resource ID and property path for a documented reason. An accepted path passes regardless of how its value changes. A numeric array index matches the element at that position.

`examples/accepted-drift.yaml`

```yaml
stacks:
  - stack: compute
    template: worker.yaml
acceptedDrift:
  - stack: compute
    resource: Worker
    path: /Runtime
    reason: The deployment system manages runtime upgrades
```
<!--@embedoc:end-->

## Planned data loss

Only the [listed resource types and operations](#covered-operations-by-service) can block deployment for unacknowledged data loss. To propose an addition, [report a gap](https://github.com/foo-log-inc/cfn-rehearsal/security/advisories/new) with the type, operation and AWS documentation describing the data at risk.

> **CI warning**
> `Unchecked` lists deletions and definite or possible replacements of unreviewed types, except deletions that retain the resource. The exit code remains 0 if all other checks pass. CI that checks only the exit code will allow it.

The data loss check blocks unacknowledged operations listed for each resource type. See [the upstream list](https://github.com/foo-log-inc/cfn-rehearsal/blob/main/src/StatefulResources.json) and [additions](https://github.com/foo-log-inc/cfn-rehearsal/blob/main/src/stateful-additions.json). Nested stacks are checked through their resources, excluding the stack itself. A possible replacement produces a warning for types covered by the replacement check. A deletion with `Retain` or `RetainExceptOnCreate` keeps the resource, while `Snapshot` still removes it. A covered replacement requires acknowledgement regardless of the old resource's retention policy.

For `AWS::EC2::Instance`, only deletion requires acknowledgement. Routine AMI updates can replace instances. Before replacing one, back up instance store data and any EBS volumes set to delete on termination.

Declare each intended operation once. Each entry covers one matching operation in step order, including a possible replacement. Repeat the entry for each additional operation. Unused entries appear in input order. Use the exact stack path (for example `storage/Child`), logical ID and change. A `replace` entry also covers a possible replacement. It does not clear the separate warning `GetTemplate text loss may hide a replacement`. Remove the entry after deployment so it cannot authorize a later unintended operation. A single-stack command cannot supply these declarations.

```yaml
acceptedDataLoss:
  - { stack: storage, resource: Orders, change: delete, reason: Replaced by the new table }
```

Look for `check: data` in stack findings. Accepted findings include the reason. The summary counts accepted operations, and `unusedDataLoss` lists unmatched declarations. Other checks still apply.

### Covered operations by service

<!--@embedoc:spec section="data-loss"-->
| Service | Resource type | Operations |
|---|---|---|
| ACMPCA | `AWS::ACMPCA::CertificateAuthority` | delete, replace |
| APS | `AWS::APS::Workspace` | delete, replace |
| AWSExternalAnthropic | `AWS::AWSExternalAnthropic::Workspace` | delete, replace |
| AmazonMQ | `AWS::AmazonMQ::Broker` | delete, replace |
| Backup | `AWS::Backup::BackupVault` | delete, replace |
| Backup | `AWS::Backup::LogicallyAirGappedBackupVault` | delete, replace |
| Bedrock | `AWS::Bedrock::KnowledgeBase` | delete, replace |
| BedrockAgentCore | `AWS::BedrockAgentCore::Dataset` | delete, replace |
| BedrockAgentCore | `AWS::BedrockAgentCore::Memory` | delete, replace |
| Cases | `AWS::Cases::Domain` | delete, replace |
| Cassandra | `AWS::Cassandra::Keyspace` | delete, replace |
| Cassandra | `AWS::Cassandra::Table` | delete, replace |
| Chime | `AWS::Chime::AppInstance` | delete, replace |
| Chime | `AWS::Chime::Channel` | delete, replace |
| CleanRooms | `AWS::CleanRooms::IdMappingTable` | delete, replace |
| CleanRooms | `AWS::CleanRooms::IntermediateTable` | delete, replace |
| CleanRoomsML | `AWS::CleanRoomsML::TrainingDataset` | delete, replace |
| Cloud9 | `AWS::Cloud9::EnvironmentEC2` | delete, replace |
| CloudFormation | `AWS::CloudFormation::StackSet` | delete, replace |
| CloudFront | `AWS::CloudFront::KeyValueStore` | delete, replace |
| CloudHSM | `AWS::CloudHSM::Cluster` | delete, replace |
| CloudTrail | `AWS::CloudTrail::EventDataStore` | delete, replace |
| CodeArtifact | `AWS::CodeArtifact::Domain` | delete, replace |
| CodeArtifact | `AWS::CodeArtifact::Repository` | delete, replace |
| CodeCommit | `AWS::CodeCommit::Repository` | delete, replace |
| CodeStar | `AWS::CodeStar::GitHubRepository` | delete, replace |
| Cognito | `AWS::Cognito::IdentityPool` | delete, replace |
| Cognito | `AWS::Cognito::UserPool` | delete, replace |
| Connect | `AWS::Connect::DataTable` | delete, replace |
| Connect | `AWS::Connect::Instance` | delete, replace |
| CustomerProfiles | `AWS::CustomerProfiles::Domain` | delete, replace |
| DSQL | `AWS::DSQL::Cluster` | delete, replace |
| DataExchange | `AWS::DataExchange::DataSet` | delete, replace |
| DataZone | `AWS::DataZone::Domain` | delete, replace |
| Detective | `AWS::Detective::Graph` | delete, replace |
| DirectoryService | `AWS::DirectoryService::MicrosoftAD` | delete, replace |
| DirectoryService | `AWS::DirectoryService::SimpleAD` | delete, replace |
| DocDB | `AWS::DocDB::DBCluster` | delete, replace |
| DocDB | `AWS::DocDB::DBInstance` | delete, replace |
| DocDB | `AWS::DocDB::GlobalCluster` | delete, replace |
| DocDBElastic | `AWS::DocDBElastic::Cluster` | delete, replace |
| DocDBElastic | `AWS::DocDBElastic::ClusterSnapshot` | delete, replace |
| DynamoDB | `AWS::DynamoDB::GlobalTable` | delete, replace |
| DynamoDB | `AWS::DynamoDB::Table` | delete, replace |
| EC2 | `AWS::EC2::Instance` | delete |
| EC2 | `AWS::EC2::Snapshot` | delete, replace |
| EC2 | `AWS::EC2::Volume` | delete, replace |
| ECR | `AWS::ECR::PublicPremiumRepository` | delete, replace |
| ECR | `AWS::ECR::PublicRepository` | delete, replace |
| ECR | `AWS::ECR::Repository` | delete, replace |
| EFS | `AWS::EFS::FileSystem` | delete, replace |
| EKS | `AWS::EKS::Cluster` | delete, replace |
| EMR | `AWS::EMR::Cluster` | delete, replace |
| EMR | `AWS::EMR::WALWorkspace` | delete, replace |
| ElastiCache | `AWS::ElastiCache::CacheCluster` | delete, replace |
| ElastiCache | `AWS::ElastiCache::ReplicationGroup` | delete, replace |
| ElastiCache | `AWS::ElastiCache::ServerlessCache` | delete, replace |
| ElastiCache | `AWS::ElastiCache::ServerlessCacheSnapshot` | delete, replace |
| ElastiCache | `AWS::ElastiCache::Snapshot` | delete, replace |
| Elasticsearch | `AWS::Elasticsearch::Domain` | delete, replace |
| Events | `AWS::Events::Archive` | delete, replace |
| FSx | `AWS::FSx::Backup` | delete, replace |
| FSx | `AWS::FSx::FileSystem` | delete, replace |
| FSx | `AWS::FSx::Snapshot` | delete, replace |
| FSx | `AWS::FSx::Volume` | delete, replace |
| FinSpace | `AWS::FinSpace::Environment` | delete, replace |
| Forecast | `AWS::Forecast::Dataset` | delete, replace |
| Glue | `AWS::Glue::Database` | delete, replace |
| Glue | `AWS::Glue::Table` | delete, replace |
| Grafana | `AWS::Grafana::Workspace` | delete, replace |
| HealthAgent | `AWS::HealthAgent::Domain` | delete, replace |
| HealthImaging | `AWS::HealthImaging::Datastore` | delete, replace |
| HealthLake | `AWS::HealthLake::FHIRDatastore` | delete, replace |
| IoTAnalytics | `AWS::IoTAnalytics::Channel` | delete, replace |
| IoTAnalytics | `AWS::IoTAnalytics::Dataset` | delete, replace |
| IoTAnalytics | `AWS::IoTAnalytics::Datastore` | delete, replace |
| IoTSiteWise | `AWS::IoTSiteWise::Asset` | delete, replace |
| IoTSiteWise | `AWS::IoTSiteWise::AssetModel` | delete, replace |
| IoTSiteWise | `AWS::IoTSiteWise::Workspace` | delete, replace |
| IoTTwinMaker | `AWS::IoTTwinMaker::Workspace` | delete, replace |
| KMS | `AWS::KMS::Key` | delete, replace |
| KMS | `AWS::KMS::ReplicaKey` | delete, replace |
| Kendra | `AWS::Kendra::Index` | delete, replace |
| Kinesis | `AWS::Kinesis::Stream` | delete, replace |
| KinesisAnalyticsV2 | `AWS::KinesisAnalyticsV2::Snapshot` | delete, replace |
| KinesisFirehose | `AWS::KinesisFirehose::DeliveryStream` | delete, replace |
| KinesisVideo | `AWS::KinesisVideo::Stream` | delete, replace |
| Lightsail | `AWS::Lightsail::Bucket` | delete, replace |
| Lightsail | `AWS::Lightsail::Database` | delete, replace |
| Lightsail | `AWS::Lightsail::DatabaseSnapshot` | delete, replace |
| Lightsail | `AWS::Lightsail::Disk` | delete, replace |
| Lightsail | `AWS::Lightsail::DiskSnapshot` | delete, replace |
| Lightsail | `AWS::Lightsail::Domain` | delete, replace |
| Lightsail | `AWS::Lightsail::Instance` | delete, replace |
| Lightsail | `AWS::Lightsail::InstanceSnapshot` | delete, replace |
| Location | `AWS::Location::GeofenceCollection` | delete, replace |
| Location | `AWS::Location::Tracker` | delete, replace |
| Logs | `AWS::Logs::LogGroup` | delete, replace |
| Logs | `AWS::Logs::LogStream` | delete, replace |
| MSK | `AWS::MSK::Cluster` | delete, replace |
| MSK | `AWS::MSK::ServerlessCluster` | delete, replace |
| MSK | `AWS::MSK::Topic` | delete, replace |
| MWAA | `AWS::MWAA::Environment` | delete, replace |
| ManagedBlockchain | `AWS::ManagedBlockchain::Node` | delete, replace |
| MemoryDB | `AWS::MemoryDB::Cluster` | delete, replace |
| MemoryDB | `AWS::MemoryDB::MultiRegionCluster` | delete, replace |
| MemoryDB | `AWS::MemoryDB::Snapshot` | delete, replace |
| Neptune | `AWS::Neptune::DBCluster` | delete, replace |
| Neptune | `AWS::Neptune::DBInstance` | delete, replace |
| Neptune | `AWS::Neptune::GlobalCluster` | delete, replace |
| NeptuneGraph | `AWS::NeptuneGraph::Graph` | delete, replace |
| NeptuneGraph | `AWS::NeptuneGraph::GraphSnapshot` | delete, replace |
| ODB | `AWS::ODB::AutonomousDatabase` | delete, replace |
| ODB | `AWS::ODB::AutonomousDatabaseBackup` | delete, replace |
| ODB | `AWS::ODB::CloudAutonomousVmCluster` | delete, replace |
| ODB | `AWS::ODB::CloudVmCluster` | delete, replace |
| Omics | `AWS::Omics::AnnotationStore` | delete, replace |
| Omics | `AWS::Omics::ReferenceStore` | delete, replace |
| Omics | `AWS::Omics::SequenceStore` | delete, replace |
| Omics | `AWS::Omics::VariantStore` | delete, replace |
| OpenSearchMemory | `AWS::OpenSearchMemory::Space` | delete, replace |
| OpenSearchServerless | `AWS::OpenSearchServerless::Collection` | delete, replace |
| OpenSearchServerless | `AWS::OpenSearchServerless::CollectionIndex` | delete, replace |
| OpenSearchServerless | `AWS::OpenSearchServerless::Index` | delete, replace |
| OpenSearchService | `AWS::OpenSearchService::Domain` | delete, replace |
| Organizations | `AWS::Organizations::Account` | delete, replace |
| PCS | `AWS::PCS::Cluster` | delete, replace |
| PaymentCryptography | `AWS::PaymentCryptography::Key` | delete, replace |
| Personalize | `AWS::Personalize::Dataset` | delete, replace |
| Pinpoint | `AWS::Pinpoint::App` | delete, replace |
| QBusiness | `AWS::QBusiness::Index` | delete, replace |
| QLDB | `AWS::QLDB::Ledger` | delete, replace |
| QuickSight | `AWS::QuickSight::DataSet` | delete, replace |
| QuickSight | `AWS::QuickSight::KnowledgeBase` | delete, replace |
| RDS | `AWS::RDS::ClusterSnapshot` | delete, replace |
| RDS | `AWS::RDS::DBCluster` | delete, replace |
| RDS | `AWS::RDS::DBInstance` | delete, replace |
| RDS | `AWS::RDS::DBSnapshot` | delete, replace |
| RDS | `AWS::RDS::GlobalCluster` | delete, replace |
| Redshift | `AWS::Redshift::Cluster` | delete, replace |
| Redshift | `AWS::Redshift::Snapshot` | delete, replace |
| RedshiftServerless | `AWS::RedshiftServerless::Namespace` | delete, replace |
| RedshiftServerless | `AWS::RedshiftServerless::Snapshot` | delete, replace |
| Rekognition | `AWS::Rekognition::Collection` | delete, replace |
| Rekognition | `AWS::Rekognition::Dataset` | delete, replace |
| S3 | `AWS::S3::Bucket` | delete, replace |
| S3Express | `AWS::S3Express::DirectoryBucket` | delete, replace |
| S3Files | `AWS::S3Files::FileSystem` | delete, replace |
| S3Outposts | `AWS::S3Outposts::Bucket` | delete, replace |
| S3Tables | `AWS::S3Tables::Table` | delete, replace |
| S3Tables | `AWS::S3Tables::TableBucket` | delete, replace |
| S3Vectors | `AWS::S3Vectors::Index` | delete, replace |
| S3Vectors | `AWS::S3Vectors::VectorBucket` | delete, replace |
| SCN | `AWS::SCN::Dataset` | delete, replace |
| SCN | `AWS::SCN::Instance` | delete, replace |
| SDB | `AWS::SDB::Domain` | delete, replace |
| SES | `AWS::SES::MailManagerArchive` | delete, replace |
| SQS | `AWS::SQS::Queue` | delete, replace |
| SSO | `AWS::SSO::Instance` | delete, replace |
| SageMaker | `AWS::SageMaker::Cluster` | delete, replace |
| SageMaker | `AWS::SageMaker::Domain` | delete, replace |
| SageMaker | `AWS::SageMaker::FeatureGroup` | delete, replace |
| SageMaker | `AWS::SageMaker::NotebookInstance` | delete, replace |
| SageMaker | `AWS::SageMaker::Space` | delete, replace |
| SecretsManager | `AWS::SecretsManager::Secret` | delete, replace |
| ServiceCatalog | `AWS::ServiceCatalog::CloudFormationProvisionedProduct` | delete, replace |
| StorageGateway | `AWS::StorageGateway::Tape` | delete, replace |
| StorageGateway | `AWS::StorageGateway::Volume` | delete, replace |
| Timestream | `AWS::Timestream::Database` | delete, replace |
| Timestream | `AWS::Timestream::InfluxDBBackup` | delete, replace |
| Timestream | `AWS::Timestream::InfluxDBCluster` | delete, replace |
| Timestream | `AWS::Timestream::InfluxDBInstance` | delete, replace |
| Timestream | `AWS::Timestream::Table` | delete, replace |
| VerifiedPermissions | `AWS::VerifiedPermissions::PolicyStore` | delete, replace |
| VoiceID | `AWS::VoiceID::Domain` | delete, replace |
| Wisdom | `AWS::Wisdom::KnowledgeBase` | delete, replace |
| WorkSpaces | `AWS::WorkSpaces::Workspace` | delete, replace |
| WorkspacesInstances | `AWS::WorkspacesInstances::Volume` | delete, replace |
| WorkspacesInstances | `AWS::WorkspacesInstances::WorkspaceInstance` | delete, replace |
<!--@embedoc:end-->
