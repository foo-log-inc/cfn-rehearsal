import {operations as sdk} from "../dist/aws.js";
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { parse } from 'yaml';
import { CONTRACT_JSON_STR } from '../dist/generated/index.js';

const cli = JSON.parse(CONTRACT_JSON_STR).command_sets['cfn-rehearsal'];
const {run} = cli.commands;
const options = Object.fromEntries([...cli.global_options, ...run.options].map(option =>
  [option.name, {type: option.schema.type, multiple: option.repeatable ?? false}]));

function example(name) {
  const {command} = run.examples.find(item => item.name === name);
  const [launcher, mode, executable, subcommand, ...args] = command.split(/\s+/);
  assert.deepEqual([launcher, mode, executable, subcommand], ['npx', '--no-install', 'cfn-rehearsal', 'run']);
  const {values, positionals} = parseArgs({args, options, allowPositionals: true});
  const provided = new Set(Object.keys(values));
  positionals.forEach((_, index) => provided.add(run.arguments[index].name));
  const {requiredOneOf, requiredTogether, mutuallyExclusive} = run.constraints;
  const count = group => group.filter(key => provided.has(key)).length;
  assert.ok(count(requiredOneOf) > 0);
  for (const group of requiredTogether) assert.ok([0, group.length].includes(count(group)));
  for (const group of mutuallyExclusive) assert.ok(count(group) <= 1);
  return {values, positionals};
}

// @verifies DI-054-01
test('the single-stack example selects a template with a default stage', () => {
  const {values, positionals} = example('single');
  assert.deepEqual(positionals, []);
  assert.equal(values.stack, 'app');
  assert.equal(values.template, 'examples/app.yaml');
  const template = parse(readFileSync(values.template, 'utf8'), {
    customTags: [{tag: '!Sub', resolve: value => value}]
  });
  assert.equal(template.Parameters.Stage.Default, 'test');
  assert.equal(template.Resources.AppLogs.Type, 'AWS::Logs::LogGroup');
  assert.equal(template.Resources.AppLogs.Properties.LogGroupName, '/sample/${Stage}');
});

// @verifies DI-073-01 FR-008-02
test('the rollout example selects the tested plan and requests a JSON file', () => {
  const {values, positionals} = example('rollout');
  assert.deepEqual(positionals, ['examples/rollout.yaml']);
  assert.equal(values.json, 'result.json');
  const plan = parse(readFileSync(positionals[0], 'utf8'));
  const [storage, app] = plan.steps.map(step => step.stacks[0]);
  const template = parse(readFileSync(resolve(dirname(positionals[0]), storage.template), 'utf8'));
  assert.equal(template.Resources.Logs.Properties.LogGroupName, '/sample/' + app.parameters.Stage);
});

// @verifies FR-002-02 FR-008-02
test('the CI example lists only read and simulation operations for rehearsal and drift', () => {
  const operations = JSON.parse(readFileSync('spec/aws-operations.json', 'utf8'));
  const policy = JSON.parse(readFileSync('examples/ci-policy.json', 'utf8'));
  for(const op of operations)assert.match(op,/^(?:cloudformation:(?:Describe|Get|List)\w+|cloudformation:DetectStackDrift|iam:(?:Get\w+|List\w+|SimulateCustomPolicy)|ssm:GetParameters)$/);
  assert.ok(operations.includes('cloudformation:DetectStackDrift'));
  assert.deepEqual(Object.keys(sdk).sort(), [...operations].sort());
  assert.deepEqual(policy.Statement.flatMap(entry => entry.Action).sort(), operations.sort());
});
