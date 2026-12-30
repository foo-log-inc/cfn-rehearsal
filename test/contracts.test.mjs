import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { posix } from 'node:path';
import ts from 'typescript';
import { parse } from 'yaml';
import { Validator } from '@cfworker/json-schema';
import { schemas, CONTRACT_JSON_STR } from '../dist/generated/index.js';

// @verifies DI-074-01
test('package files match the runtime and declaration dependency graphs', () => {
  const { files } = JSON.parse(readFileSync('package.json', 'utf8'));
  for (const file of files) assert.ok(statSync(file).isFile(), file);

  const reachable = new Set(['dist/cli.js', 'dist/index.js', 'dist/index.d.ts']);
  for (const file of reachable) {
    if (file.endsWith('.json')) continue;
    const source = readFileSync(file, 'utf8');
    for (const { fileName } of ts.preProcessFile(source, true, true).importedFiles) {
      if (!fileName.startsWith('.')) continue;
      const path = posix.join(posix.dirname(file), fileName);
      // npm always includes the root manifest.
      if (path === 'package.json') continue;
      reachable.add(file.endsWith('.d.ts') ? path.replace(/\.js$/, '.d.ts') : path);
    }
  }
  assert.deepEqual(files.filter(file => file.startsWith('dist/')).sort(), [...reachable].sort());
});

// @verifies DI-074-01 FR-007-02
test('generated modules have no runtime imports from development tools or commander', () => {
  const {devDependencies} = JSON.parse(readFileSync('package.json', 'utf8'));
  const excluded = new Set([...Object.keys(devDependencies), 'commander']);
  for (const dir of ['src/generated', 'dist']) {
    for (const name of readdirSync(dir, {recursive: true})) {
      if (!/\.[jt]s$/.test(name) || name.endsWith('.d.ts')) continue;
      const file = `${dir}/${name}`;
      const source = readFileSync(file, 'utf8');
      const js = name.endsWith('.ts')
        ? ts.transpileModule(source, {compilerOptions: {module: ts.ModuleKind.ESNext}}).outputText
        : source;
      for (const {fileName} of ts.preProcessFile(js, true, true).importedFiles) {
        const pkg = fileName.split('/').slice(0, fileName.startsWith('@') ? 2 : 1).join('/');
        assert.ok(!excluded.has(pkg), `${file} imports ${fileName}`);
      }
    }
  }
});

// @verifies DI-001-01
test('validate the example plan and distinguish deletion from deployment', () => {
  const plan = parse(readFileSync('examples/rollout.yaml', 'utf8'));
  const validator = new Validator(schemas.Plan);
  assert.ok(validator.validate(plan).valid);
  plan.steps.at(-1).stacks[0].template = 'old.yaml';
  assert.equal(validator.validate(plan).valid, false);
});

// @verifies DI-005-01
test('a conditional pass can name all earlier blockers and retain their findings', () => {
  const validator = new Validator(schemas.Result);
  const conflict = {check: 'name', severity: 'error', message: 'Log group already in use', causedByStep: 1};
  const step = (stack, operation, verdict, findings = []) =>
    ({verdict, stacks: [{stack, operation, verdict, changes: [], findings}]});
  const report = {
    region: 'us-east-1', tool:'0.1.0', inputs:{}, durationMs: 125, verdict: 'BLOCKED', planErrors: [],
    steps: [
      step('storage', 'CREATE', 'PASS'),
      step('app', 'CREATE', 'BLOCKED', [conflict]),
      step('web', 'UPDATE', 'BLOCKED', [
        {check: 'template', severity: 'error', message: 'Unknown logical ID in output'},
        {check: 'parameter', severity: 'error', message: 'Stage is required'}
      ]),
      {...step('old', 'DELETE', 'PASS'), verdict: 'CONDITIONAL_PASS', conditionalOnSteps: [2, 3]}
    ],
    summary: {error: 3, warning: 0}
  };
  assert.ok(validator.validate(report).valid);
  conflict.causedByStep = 0;
  assert.equal(validator.validate(report).valid, false);
  conflict.causedByStep = 1;
  report.steps.at(-1).conditionalOnSteps = [];
  assert.equal(validator.validate(report).valid, false);
});

// @verifies DI-075-01
test('generated metadata preserves parser inputs for the generated program', () => {
  const source = parse(readFileSync('contracts/cli-contract.yaml', 'utf8'));
  const generated = JSON.parse(CONTRACT_JSON_STR);
  const cli = generated.command_sets['cfn-rehearsal'];
  const original = source.command_sets['cfn-rehearsal'];
  assert.deepEqual(cli.global_options, original.global_options);
  for (const [name, command] of Object.entries(original.commands)) {
    for (const key of ['arguments', 'options', 'constraints']) {
      assert.deepEqual(cli.commands[name][key], command[key]);
    }
  }
});

// @verifies DI-069-01
test('the contract represents type changes and non-applicable operations', () => {
  const change = {logicalId: 'Logs', type: 'AWS::Logs::LogGroup', change: 'invalid', handlers: []};
  const finding = {check: 'permission', severity: 'none', necessity: 'NOT_REQUIRED',
    action: 'logs:PutRetentionPolicy', message: 'RetentionInDays absent on both sides'};
  assert.ok(new Validator(schemas.Change).validate(change).valid);
  assert.ok(new Validator(schemas.Finding).validate(finding).valid);
});

// @verifies DI-083-01
test('validate the acceptedDrift example against the generated Plan schema',()=>{
  const plan=parse(readFileSync('examples/accepted-drift.yaml','utf8'));
  const validator=new Validator(schemas.Plan);
  assert.ok(validator.validate(plan).valid);
  plan.acceptedDrift[0].reason='';
  assert.equal(validator.validate(plan).valid,false);
});

// @verifies DI-083-01
test('only drift allows repeated stack filters alongside a plan',()=>{
  const {run,drift}=JSON.parse(CONTRACT_JSON_STR).command_sets['cfn-rehearsal'].commands;
  assert.deepEqual(drift.constraints.requiredOneOf,['plan','stack']);
  assert.ok(!drift.constraints.mutuallyExclusive?.some(group=>group.includes('stack')&&group.includes('plan')));
  assert.ok(run.constraints.mutuallyExclusive.some(group=>group.includes('stack')&&group.includes('plan')));
  assert.ok(drift.usage.some(line=>line.includes('rollout.yaml [--stack NAME]...')));
});

// @verifies FR-008-01 DI-073-01
test('the checked-in CLI reference follows the command description',async()=>{
  const {generateMarkdown,normalizeContract,resolveRefs,parseContractFile}=await import('cli-contracts');
  const contract=await parseContractFile('contracts/cli-contract.yaml');
  const render=async()=> (await generateMarkdown(await normalizeContract(resolveRefs(structuredClone(contract))),{includeToc:false})).trim();
  const original=await render();
  assert.ok(readFileSync('docs/cli-reference.md','utf8').includes(original));
  assert.equal(await render(),original);
  contract.command_sets['cfn-rehearsal'].commands.run.description='Changed rehearsal description.';
  assert.match(await render(),/Changed rehearsal description\./);
});

// @verifies FR-007-01 DI-074-01
test('runtime packages match the documented SDK and parsing needs',()=>{
  const {dependencies}=JSON.parse(readFileSync('package.json','utf8'));
  assert.deepEqual(Object.keys(dependencies).sort(),[
    '@aws-sdk/client-cloudcontrol','@aws-sdk/client-cloudformation','@aws-sdk/client-iam','@aws-sdk/client-ssm','yaml'
  ]);
  const doc=readFileSync('docs/judgment.md','utf8').split('### Runtime packages')[1].split('###')[0];
  for(const purpose of ['CloudFormation for stack and schema reads','IAM for role reads and simulation',
    'SSM for parameter lookups','yaml for template and plan parsing'])assert.ok(doc.includes(purpose));
});

// @verifies FR-002-02 DI-023-01
test('every imported SDK command is a declared read, simulation or drift detection',()=>{
  const allowed=JSON.parse(readFileSync('spec/aws-operations.json','utf8'));
  const imported=new Set();
  for(const name of readdirSync('src').filter(name=>name.endsWith('.ts'))){
    const source=ts.createSourceFile(name,readFileSync('src/'+name,'utf8'),ts.ScriptTarget.Latest);
    for(const stmt of source.statements){
      if(!ts.isImportDeclaration(stmt)||!stmt.moduleSpecifier.text.startsWith('@aws-sdk/client-'))continue;
      const service=stmt.moduleSpecifier.text.split('client-')[1];
      const bindings=stmt.importClause.namedBindings;
      assert.ok(ts.isNamedImports(bindings));
      for(const entry of bindings.elements){
        const id=(entry.propertyName??entry.name).text;
        if(id.endsWith('Command'))imported.add((service==='cloudcontrol'?'cloudformation':service)+':'+id.slice(0,-7));
      }
    }
  }
  assert.deepEqual([...imported].sort(),allowed.sort());
});

// @verifies DI-090-01
test('require mutation suites for new finding and verdict producers',()=>{
  const runner=ts.createSourceFile('mutate.mjs',readFileSync('scripts/mutate.mjs','utf8'),ts.ScriptTarget.Latest);
  const suites=runner.statements.filter(ts.isVariableStatement).flatMap(s=>s.declarationList.declarations)
    .find(d=>d.name.text==='suites').initializer.properties.map(p=>p.name.text+'.ts');
  const exceptions={
    'generated/schemas.ts':'Generated JSON Schema definitions describe fields without making decisions.',
    'index.ts':'Run orchestration and output formatting; execution identity decisions have their own suite.',
    'applications.ts':'Application dependencies are covered by application integration tests.',
    'drift.ts':'Drift classification has a separate drift fixture suite.',
    'extensions.ts':'Transform expansion diagnostics are covered by template fixtures.',
    'nested.ts':'Nested template input diagnostics are exercised through engine tests.',
    'sam.ts':'SAM transform diagnostics are covered by SAM fixtures.'
  };
  for(const path of readdirSync('src',{recursive:true})){
    const name=path.replaceAll('\\','/');
    if(!name.endsWith('.ts')||suites.includes(name)||Object.hasOwn(exceptions,name))continue;
    const source=ts.createSourceFile(name,readFileSync('src/'+name,'utf8'),ts.ScriptTarget.Latest);
    function visit(node){
      if(ts.isPropertyAssignment(node)||ts.isShorthandPropertyAssignment(node)||
          ts.isBinaryExpression(node)&&node.operatorToken.kind===ts.SyntaxKind.EqualsToken){
        const field=node.name??node.left.name??node.left.argumentExpression;
        assert.ok(!['severity','verdict'].includes(field?.text),name+' missing from mutation suites');
      }
      ts.forEachChild(node,visit);
    }
    visit(source);
  }
});

// @verifies DI-070-01 DI-025-01
test('limit mode changes and truncation to the intended output descriptors',async t=>{
  const {default:fs}=await import('node:fs');
  const {syncBuiltinESMExports}=await import('node:module');
  const {tmpdir}=await import('node:os');
  const {join}=await import('node:path');
  const {run}=await import('../dist/index.js');
  const dir=fs.mkdtempSync(join(tmpdir(),'output-'));
  const plan=join(dir,'plan'),json=join(dir,'report'),snapshot=join(dir,'snapshot');
  fs.writeFileSync(plan,JSON.stringify({steps:[{stacks:[{stack:'demo',template:'empty'}]}]}));
  fs.writeFileSync(join(dir,'empty'),'{"Resources":{}}');
  fs.writeFileSync(snapshot,JSON.stringify({account:'123456789012',region:'us-east-1',absent_stacks:['demo'],
    roles:{},managed_policies:{},stacks:{},schemas:{}}));
  const saved='original contents';
  fs.writeFileSync(json,saved);
  const {fstatSync}=fs;
  let kind='owned';
  t.after(()=>{
    t.mock.restoreAll();
    syncBuiltinESMExports();
    fs.rmSync(dir,{recursive:true});
  });
  t.mock.method(fs,'fstatSync',fd=>{
    const stat=fstatSync(fd);
    if(kind==='foreign')stat.uid++;
    if(kind==='pipe')stat.isFile=()=>false;
    return stat;
  });
  const chmod=t.mock.method(fs,'fchmodSync',()=>{throw Error('mode change failed');});
  const truncate=t.mock.method(fs,'ftruncateSync');
  syncBuiltinESMExports();
  const context={connection:{region:'us-east-1',call:async()=>assert.fail('unexpected AWS call')}};
  const execute=()=>run({plan},{json,snapshot},context);
  const written=await execute();
  assert.match(written.stderr,/^Cannot set mode 0600 on [^\n]+$/);
  assert.equal(JSON.parse(readFileSync(json,'utf8')).verdict,written.result.verdict);
  for(kind of ['foreign','pipe']){
    const out=await execute();
    assert.deepEqual(JSON.parse(readFileSync(json,'utf8')),JSON.parse(JSON.stringify(out.result)));
    assert.equal(chmod.mock.callCount(),1);
    assert.equal(truncate.mock.callCount(),2);
  }
});
