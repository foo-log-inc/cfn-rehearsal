import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {parseArgs} from 'node:util';
import {parse, parseAllDocuments} from 'yaml';

const read = file => readFileSync(file, 'utf8');
const overview = parse(read('spec/overview.yaml'));

// @verifies DI-073-01
test('each capability traces to a functional requirement', () => {
  const ids = new Set(parseAllDocuments(read('spec/requirements.yaml')).map(doc => doc.get('id')));
  for (const {requirement, text} of overview.features) {
    assert.ok(ids.has(requirement), text);
  }
});

// @verifies DI-073-01
test('each comparison column has a source and a cell in every row', () => {
  for (const url of [...overview.columns.map(column => column.url), overview.validation]) {
    assert.equal(new URL(url).protocol, 'https:');
  }
  for (const row of overview.rows) assert.equal(row.length, overview.columns.length + 1);
});

// @verifies DI-073-01
test('the diagram follows the rollout and its recorded step verdicts', () => {
  const {steps} = parse(read('examples/rollout.yaml'));
  const output = read('examples/output.txt');
  const svg = read('docs/images/how-it-works.svg');
  const groups = [...svg.matchAll(/<g\b[^>]*>(.*?)<\/g>/gs)].map(match => match[1]);
  const start = groups.findIndex(group => group.includes('>Step 1<'));
  const labels = [...groups.slice(start, start + 3).join('').matchAll(/<text x="(\d+)"[^>]*>([^<]+)<\/text>/g)]
    .map(([, x, text]) => [x, text]);
  const lines = output.split('\n');
  const columns = labels.filter(([, text]) => /^Step /.test(text));
  assert.equal(columns.length, steps.length);
  for (const [index, [x, title]] of columns.entries()) {
    const {stacks: [stack]} = steps[index];
    const [heading, action, ...verdict] = labels
      .filter(([position]) => position === x)
      .map(([, text]) => text);
    assert.equal(heading, 'Step ' + (index + 1));
    assert.equal(action, (stack.delete ? 'delete ' : 'create ') + stack.stack);
    assert.ok(lines.includes(action.split(' ')[0].toUpperCase() + ' ' + stack.stack));
    const result = lines.find(line => line.startsWith(title + ': '));
    assert.equal(title + ': ' + verdict.join(' '), result);
  }
});

// @verifies DI-083-01
test('the drift example selects two stacks using the repeatable option', () => {
  const {drift} = parse(read('contracts/cli-contract.yaml')).command_sets['cfn-rehearsal'].commands;
  const stack = drift.options.find(option => option.name === 'stack');
  const [launcher, mode, cli, command, ...args] = read('examples/drift.sh').trim().split(/\s+/);
  assert.deepEqual([launcher, mode, cli, command], ['npx', '--no-install', 'cfn-rehearsal', 'drift']);
  const {values} = parseArgs({args, options: {stack: {type: stack.schema.type, multiple: stack.repeatable}}});
  assert.deepEqual(values.stack, ['data', 'app']);
});

// @verifies DI-073-01 DI-075-01
test('the main-branch example gates deployment on a successful rehearsal',()=>{
  const source=read('examples/rehearsal.yaml');
  assert.ok(read('docs/guide.md').includes(source.trim()));
  const {on,permissions,jobs:{rehearse,deploy}}=parse(source);
  assert.deepEqual(on,{push:{branches:['main']}});
  assert.deepEqual(permissions,{});
  assert.deepEqual(rehearse.permissions,{contents:'read','id-token':'write'});
  assert.deepEqual(deploy.permissions,{});
  assert.equal(deploy.needs,'rehearse');
  assert.equal(deploy.if,"success() && needs.rehearse.result == 'success'");
  assert.ok(rehearse['timeout-minutes']>0);
  for(const step of rehearse.steps)if(step.uses)assert.match(step.uses,/@[a-f0-9]{40}$/);
  const {commands}=parse(read('contracts/cli-contract.yaml')).command_sets['cfn-rehearsal'];
  const [launcher,mode,bin,command,plan,option,file]=rehearse.steps.at(-1).run.split(' ');
  assert.deepEqual([launcher,mode,bin,command],['npx','--no-install','cfn-rehearsal','run']);
  assert.equal(commands[command].arguments[0].name,'plan');
  assert.ok(parse(read(plan)).steps.length);
  assert.equal(commands[command].options.find(o=>'--'+o.name===option).file.mode,'write');
  assert.equal(file,'result.json');
  const policy=JSON.parse(read('docs/guide.md').split('```json\n')[1].split('```')[0]);
  assert.ok(policy.Statement[0].Action.includes('iam:SimulateCustomPolicy'));
  assert.ok(policy.Statement[0].Action.includes('cloudformation:DescribeStacks'));
});
