# cfn-rehearsal

<!--@embedoc:spec section="intro"-->
**Rehearse a CloudFormation rollout before you deploy it.**
<!--@embedoc:end-->
Find potential failures in individual steps, without changing anything in AWS.

Use rehearsal during pull request review to check execution role permissions and the order of changes.
Use [CloudFormation pre-deployment validation](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/validate-stack-deployments.html) for resource name conflicts and data protection checks against current state just before deployment.

With a narrowly scoped execution role, a denied optional operation can make a rehearsal `INDETERMINATE`.<br>
“The handler may need this action” means the operation depends on how the handler applies the change.<br>
Check the affected properties before and after the change, then grant the action only if the deployment needs it.

## Install and run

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

![How cfn-rehearsal works](https://github.com/foo-log-inc/cfn-rehearsal/raw/main/docs/images/how-it-works.svg)

## What it does

<!--@embedoc:spec section="features"-->
- **Rehearses the whole rollout.** Each step starts from the state the previous step leaves.
- **Collects findings in one run.** It also names the earlier step that caused a problem.
- **Finds missing deployment permissions.** It evaluates the execution role's policies and permissions boundary.
- **Checks application access.** Declare what your code uses, and it checks the role your code runs as.
- **Works out the deployment order.** It derives dependencies from exports, outputs and application declarations.
- **Detects drift.** It compares deployed stacks with their templates, including inline role policies.
- **Shows uncertainty.** A required check it cannot decide is `INDETERMINATE`, not `PASS`. Review the `Unchecked` lines too.
- **Reads only.** It creates no change sets and deploys nothing.
- **Uses your existing templates.** CloudFormation, SAM and synthesized CDK output all work.
- **Fits CI.** It returns exit codes and writes a JSON report.

## What it does not do

- **Deploy or repair resources.** CloudFormation does that.
- **Guarantee success.** The checks cover two service value rules. Other service value rules, service quotas, custom resource logic and other runtime failures are outside their scope.
- **Read resource policies, KMS key policies or organization policies (SCPs and RCPs).** These can still deny access after a `PASS`.
- **Read your code to find AWS calls.** It checks only what you declare.
- **Validate template syntax or company rules.** Use cfn-lint and CloudFormation Guard.
- **Fetch nested templates from remote URLs.** It warns about them instead.
<!--@embedoc:end-->

[Checks and limits](https://github.com/foo-log-inc/cfn-rehearsal/blob/main/docs/limits.md#checks)

## Where it fits

![Where cfn-rehearsal fits](https://github.com/foo-log-inc/cfn-rehearsal/raw/main/docs/images/where-it-fits.svg)

<!--@embedoc:spec section="comparison"-->
| | cfn-rehearsal | [Change sets][cs] ¹ | [Drift detection][dd] ² | [cfn-lint][cl] | [IAM policy simulator][ps] |
|---|:-:|:-:|:-:|:-:|:-:|
| Shows which resources change | ✅ | ✅ | – | – | – |
| Carries results from one stack to the next | ✅ | Nested stacks only | – | – | – |
| Checks the deployment role's permissions | ✅ | – | – | – | You list the actions |
| Checks an application's access to resources | ✅ As declared | – | – | – | You list the actions |
| Finds changes made outside CloudFormation | ✅ | ✅ Drift-aware mode | ✅ | – | – |
| Checks property names and types | – | ✅ | – | ✅ | – |
| Checks service quotas and non-empty buckets | – | ✅ | – | – | – |
| Creates anything in AWS | No | A change set | No | No | No |

¹ Includes [pre-deployment validation][pv]. `cdk diff` creates a change set by default. ² `cdk drift` uses the same operation.

Use them together: lint the template, rehearse the rollout, then deploy.

[cs]: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-updating-stacks-changesets.html
[dd]: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-stack-drift.html
[cl]: https://github.com/aws-cloudformation/cfn-lint
[ps]: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html
[pv]: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/validate-stack-deployments.html
<!--@embedoc:end-->

## Caller permissions

For a live rehearsal of the log group example, give the caller read access and IAM policy simulation. This example assumes the standard AWS partition. Scope resources where supported. Other resource types and drift detection require [additional permissions](https://github.com/foo-log-inc/cfn-rehearsal/blob/main/docs/guide.md#ci).

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "cloudformation:DescribeStacks", "cloudformation:GetTemplate",
      "cloudformation:ListStackResources", "cloudformation:DescribeType",
      "cloudformation:ListExports", "cloudformation:ListImports",
      "cloudformation:GetResource", "cloudformation:ListResources",
      "logs:DescribeLogGroups", "iam:GetRole", "iam:ListRolePolicies",
      "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:GetPolicy",
      "iam:GetPolicyVersion", "iam:SimulateCustomPolicy"
    ],
    "Resource": "*"
  }]
}
```

## Example plan and output

<!--@embedoc:spec section="try"-->
Check one stack. No plan file is needed.

```sh
npx --no-install cfn-rehearsal run --stack app --template examples/app.yaml
```

Rehearse several steps with a plan.

```yaml
# examples/rollout.yaml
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

```sh
npx --no-install cfn-rehearsal run examples/rollout.yaml --json result.json
```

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

Check that deployed stacks still match their templates.

```sh
npx --no-install cfn-rehearsal drift --stack data --stack app
```
<!--@embedoc:end-->

## Read the result

<!--@embedoc:spec section="results"-->
| Result | Meaning | Exit code |
|---|---|:-:|
| `PASS` | No problem found in the checks it covers. Review any `Unchecked` lines | 0 |
| `INDETERMINATE` | Something could not be decided. Read the warnings | 1 |
| `BLOCKED` | At least one step would fail, or drift was found | 1 |

Invalid arguments return 2.
<!--@embedoc:end-->

Exit code 1 also covers invalid input data and AWS request failures. Check stderr before interpreting the report.

- `Checked` lists the checks performed. A `PASS` applies only to that scope. Read `Not checked` for exclusions and `Unchecked` for specific gaps.
- `Replacements (1): app/Sg (GroupDescription)` means the change to `GroupDescription` requires replacing `Sg` in stack `app`. Review data retention before deployment. `Possible replacements` lists uncertain cases. Zero counts are omitted.
- For `INDETERMINATE`, follow the warning to the affected resource. Resolve unknown inputs, check caller access or refresh stale snapshots as appropriate, then rerun. Inspect optional handler permissions before changing the execution role.

## What the tests found

We tested 180 changes designed independently of development using simulated AWS responses. During development we found five missed failures (including cases where an unrelated warning stopped the run), one valid change that was blocked, and display errors. We fixed the findings except for the two known issues below.

The final 36 cases on the release candidate broke down as follows.

| Expected outcome | Cases | Observed |
|---|---:|---|
| Stop on a covered check | 13 | All 13 stopped |
| Allow the change | 22 | 20 passed, 2 indeterminate, 0 blocked |
| Outside coverage (a service value rule) | 1 | Passed |

With a broad execution role, the tool reached a definite verdict in 19 of 21 cases. In an earlier round with a narrowly scoped role, it did so in 17 of 32. These are different test sets. Simulated results cannot rule out remaining errors.

## Known issues

- Changing only security group rules can incorrectly list EC2 instances or other consumers of `GroupId` under `Possible replacements` and yield `INDETERMINATE`.
- Replacement reasons for types without an update handler, such as Lambda layer versions, omit the changed property names.

Both fixes are planned for 1.0.1. See [limits and known issues](https://github.com/foo-log-inc/cfn-rehearsal/blob/main/docs/limits.md#known-issues).

## Learn more

- [Guide](https://github.com/foo-log-inc/cfn-rehearsal/blob/main/docs/guide.md): plans, application access, drift, CI and the AWS permissions you need
- [Limits](https://github.com/foo-log-inc/cfn-rehearsal/blob/main/docs/limits.md): what a `PASS` does not cover
- [Judgment rules](https://github.com/foo-log-inc/cfn-rehearsal/blob/main/docs/judgment.md): how each result is decided
- [CLI reference](https://github.com/foo-log-inc/cfn-rehearsal/blob/main/docs/cli-reference.md): every command and option

- [Changelog](https://github.com/foo-log-inc/cfn-rehearsal/blob/main/CHANGELOG.md) and [Apache-2.0 license](https://github.com/foo-log-inc/cfn-rehearsal/blob/main/LICENSE)

## Report a problem

Use **Security → [Report a vulnerability](https://github.com/foo-log-inc/cfn-rehearsal/security/advisories/new)** for both bugs and vulnerabilities. Include versions, a minimal reproducer and the expected and actual results. Omit credentials and live templates.
