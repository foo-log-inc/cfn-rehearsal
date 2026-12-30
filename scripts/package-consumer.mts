// Run in a clean consumer project with the packed package installed.
import { connection, role } from './package-aws.mts';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { cpSync, readFileSync } from 'node:fs';
import * as library from '@foo-log-inc/cfn-rehearsal';
import type { Plan, Result } from '@foo-log-inc/cfn-rehearsal';

assert.deepEqual(Object.keys(library).sort(), ['drift', 'run', 'snapshot']);
assert.throws(() => import.meta.resolve('@foo-log-inc/cfn-rehearsal/dist/ledger.js'),
  { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });

const base = 'node_modules/@foo-log-inc/cfn-rehearsal/';
cpSync(base + 'examples', 'examples', { recursive: true, force: false, errorOnExist: true });
const args = { plan: 'examples/rollout.yaml' };
const single: Plan = { stacks: [{ stack: 'app', template: 'examples/app.yaml', role }] };
const context = { connection };
const { run, drift, snapshot } = library;
const first = await run({}, single.stacks![0], context);
assert.equal(first.exitCode, 0, first.stderr);
assert.ok('result' in first);
assert.equal(first.result.verdict, 'PASS');

const response = await run(args, { json: 'result.json' }, context);
assert.equal(response.exitCode, 1);
assert.ok('result' in response, response.stderr);
const result: Result = response.result;
assert.equal(result.verdict, 'BLOCKED');
assert.equal(result.steps[0].stacks[0].findings.filter(f => f.necessity === 'NOT_REQUIRED').length, 2);
assert.match(response.stdout, /info Logs create: 2 permissions not needed/);
assert.equal(result.steps[1].stacks[0].findings.at(-1)?.causedByStep, 1);
assert.deepEqual(JSON.parse(readFileSync('result.json', 'utf8')), JSON.parse(JSON.stringify(result)));
for (const file of ['README.md', 'docs/guide.md']) {
  const doc = readFileSync(base + file, 'utf8');
  assert.ok(doc.includes(response.stdout.trimEnd()), file);
}
assert.equal((await snapshot(args, { out: 'env.json' }, context)).exitCode, 0);
const replay = await run(args, { snapshot: 'env.json' }, context);
assert.ok('stdout' in replay, replay.stderr);
assert.equal(replay.stdout, response.stdout);
const checked = await drift({}, { stack: ['old'] }, context);
// The old stack is empty, so there is no resource to compare.
assert.equal(checked.exitCode, 1, checked.stderr);
assert.ok('result' in checked);
assert.equal(checked.result.drift?.[0].verdict, 'INDETERMINATE');
console.log('Verified the installed API, rollout output, JSON and snapshot replay.');

const bin = 'node_modules/.bin/cfn-rehearsal';
const runCli = (argv:string[], expected:number) => {
  const child = spawnSync(bin, argv, {encoding:'utf8',env:{...process.env,
    NODE_OPTIONS:'--import=./package-aws.mts',AWS_REGION:connection.region,AWS_EC2_METADATA_DISABLED:'true'}});
  assert.ifError(child.error);
  assert.equal(child.status,expected,argv.join(' ')+'\n'+child.stderr+child.stdout);
  return child.stdout;
};
assert.equal(runCli(['--version'],0).trim(),result.tool);
assert.match(runCli(['--help'],0),/Usage: cfn-rehearsal/);
const examples = new Set<string>();
for (const file of ['README.md','docs/guide.md']) {
  const doc = readFileSync(base+file,'utf8');
  for(const match of doc.matchAll(/^npx (?:--no-install )?cfn-rehearsal (.+)$/gm))examples.add(match[1]);
}
assert.ok(examples.size>=8);
for(const command of examples){
  const argv=command.split(/\s+/);
  const output=runCli(argv,command.startsWith('snapshot ')?0:1);
  if(command==='run examples/rollout.yaml --json result.json'){
    assert.equal(output,response.stdout);
    const saved=JSON.parse(readFileSync('result.json','utf8'));
    assert.equal(saved.tool,result.tool);
    assert.equal(saved.verdict,'BLOCKED');
  }else if(command.includes('--snapshot'))assert.equal(output,response.stdout);
  else if(command.startsWith('snapshot '))assert.equal(output,'');
  else assert.match(output,/BLOCKED|INDETERMINATE/);
}
assert.equal(runCli(['run','--stack','app','--template','examples/app.yaml','--role',role],0),first.stdout);
console.log('Verified installed CLI examples:', examples.size);
