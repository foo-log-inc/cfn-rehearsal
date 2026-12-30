import {test} from 'node:test';
import assert from 'node:assert/strict';
import {chmodSync, statSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Validator} from '@cfworker/json-schema';
import {schemas} from '../dist/generated/index.js';
import {iamPattern} from '../dist/permissions.js';
import {run,snapshot} from '../dist/index.js';

const role='arn:aws:iam::123456789012:role/CfnDeploy';
const type='AWS::Logs::LogGroup';
const identity={Statement:[{Effect:'Allow',Action:'*',Resource:'*'}]};
const schema={handlers:{create:{permissions:['logs:CreateLogGroup']},update:{permissions:['logs:PutRetentionPolicy']},
  delete:{permissions:['logs:DeleteLogGroup']}}};
// @implements DI-072
const recorded = (input,decision='allowed') => ({
  EvaluationResults: input.ActionNames.map(EvalActionName=>({EvalActionName,EvalDecision:decision}))
});
const read=file=>JSON.parse(readFileSync(file,'utf8'));
const logs=name=>({Type:type,Properties:{LogGroupName:name}});
const stack=(stack,template='empty')=>({stack,template});
// Other tests exercise permissions and propagation with intended changes.
function planned(t,paths,overrides){
  const acceptedDataLoss=paths.split(' ').map(path=>{
    const change=path.startsWith('-')?'delete':'replace';
    const parts=path.replace(/^-/,'').split('/');
    const resource=parts.pop();
    return {stack:parts.join('/'),resource,change,reason:'Intentional fixture change'};
  });
  return setup(t,overrides,acceptedDataLoss);
}
function setup(t,overrides={},acceptedDataLoss) {
  const dir=mkdtempSync(join(tmpdir(),'rehearsal-'));
  t.after(()=>rmSync(dir,{recursive:true}));
  function file(name,data){
    const path=join(dir,name);
    if(data!==undefined)writeFileSync(path,typeof data==='string'?data:JSON.stringify(data));
    return path;
  }
  file('empty',{Resources:{}});
  const calls=[];
  const responses={
    ListResources:{ResourceDescriptions:[]},
    GetResource:()=>{throw Object.assign(Error('Not found'),{name:'ResourceNotFoundException'});},
    DescribeStacks:()=>{throw Error('Stack does not exist');},
    ListExports:{Exports:[]},DescribeType:{Schema:JSON.stringify(schema)},
    GetRole:({RoleName})=>({Role:{Arn:role.replace('CfnDeploy',RoleName)}}),
    GetPolicy:()=>{throw Object.assign(Error('Unknown policy'),{name:'NoSuchEntity'});},
    ListRolePolicies:{PolicyNames:['grant']},ListAttachedRolePolicies:{AttachedPolicies:[]},
    GetRolePolicy:{PolicyDocument:encodeURIComponent(JSON.stringify(identity))},
    SimulateCustomPolicy:recorded,...overrides
  };
  const context={connection:{region:'us-east-1',async call(op,input){
    const name=op.split(':')[1];
    calls.push({name,input});
    assert.ok(Object.hasOwn(responses,name),'Unexpected '+op);
    const reply=responses[name];
    return typeof reply==='function'?reply(input):reply;
  }}};
  const plan=(...steps)=>({plan:file('plan',{role,acceptedDataLoss,steps:steps.map(stacks=>({stacks}))})});
  const exec=(...steps)=>run(plan(...steps),{},context);
  return {file,context,plan,exec,calls,responses};
}

// @verifies DI-026-01 DI-036-01
test('ignore unnamed decisions and bound incompatible batches by the binary tree size',async()=>{
  const {simulator}=await import('../dist/simulation.js');
  const request={ActionNames:['logs:CreateLogGroup'],PolicyInputList:['{}']};
  const simulate=simulator({async call(_,input){
    return {EvaluationResults:[{},...recorded(input).EvaluationResults]};
  }});
  const first=simulate(request);
  assert.equal(simulate(request),first);
  const response=await Promise.race([first,
    new Promise((_,reject)=>setImmediate(()=>reject(Error('Unsettled simulation after mock reply'))))]);
  assert.deepEqual(response.EvaluationResults,recorded(request).EvaluationResults);
  let count=0;
  const invalid=simulator({async call(){
    if(++count>7)return new Promise(()=>{});
    throw Object.assign(Error('incompatible'),{name:'InvalidInput'});
  }});
  const replies=await Promise.race([
    Promise.allSettled([0,1,2,3].map(i=>invalid({...request,ActionNames:['logs:Op'+i]}))),
    new Promise((_,reject)=>setImmediate(()=>reject(Error('Unsettled batch after all mock replies'))))
  ]);
  assert.equal(count,7);
  for(const reply of replies)assert.equal(reply.reason.name,'InvalidInput');
});

// @verifies DI-001-01 DI-002-01 DI-054-01 DI-055-01
test('only invalid plans prevent reads, even for a later structural error',async t=>{
  const {exec,file,calls,context}=setup(t);
  for(const entries of [[],[stack('a'),stack('a')],[stack('a','missing')],[{stack:'a',delete:true,parameters:{}}]]){
    const bad=await exec([stack('valid')],entries);
    assert.ok(bad.result.planErrors.length);
    assert.equal(calls.length,0);
  }
  file('bad','Resources: [');
  file('params','Parameters: {A: {Type: String}, B: {Type: String, AllowedValues: [red]}}\nResources: {}\nOutputs: {Early: {Value: !ImportValue Later}}');
  const {result}=await exec([{...stack('one','params'),parameters:{B:'blue'}}],[{stack:'two',delete:true}],[stack('three','bad')],[stack('last')]);
  assert.deepEqual(result.planErrors,[]);
  assert.equal(result.summary.error,5);
  assert.equal(result.steps.length,4);
  assert.equal((await run({},{stack:'one',template:file('params'),param:['A=x=y','B=red'],role},context)).result.summary.error,1);
});

// @verifies DI-003-01 DI-021-01 DI-006-01 FR-001-01
test('imports see preceding steps only, and removing a consumer unblocks its source',async t=>{
  const {file,exec}=setup(t);
  file('producer','Resources: {}\nOutputs: {Label: {Value: blue, Export: {Name: Color}}}');
  file('consumer','Resources: {}\nOutputs: {Label: {Value: !ImportValue Color}}');
  const a=stack('source','producer'),b=stack('sink','consumer');
  for(const peers of [[a,b],[b,a]])assert.equal((await exec(peers)).result.summary.error,1);
  const {result}=await exec([a],[b],[stack('source')]);
  assert.deepEqual(result.steps.map(s=>s.verdict),['PASS','PASS','BLOCKED']);
  assert.equal(result.steps[2].stacks[0].findings[0].causedByStep,2);
  const clean=await exec([a],[b],[stack('sink')],[{stack:'source',delete:true}]);
  assert.equal(clean.exitCode,0);
});

// @verifies DI-004-01 DI-005-01 DI-019-01 DI-053-01
test('unknown stack state, independent collisions and conditional passes survive prior errors',async t=>{
  const {file,exec}=setup(t);
  file('bad','Resources: {');
  file('same',{Resources:{Group:logs('occupied')}});
  const {result}=await exec([stack('a','bad')],[stack('a')],[stack('free')],[stack('b','same'),stack('c','same')]);
  assert.equal(result.steps[1].stacks[0].findings[0].causedByStep,1);
  assert.deepEqual(result.steps[2].conditionalOnSteps,[1,2]);
  assert.deepEqual(result.steps[3].stacks.map(s=>s.verdict),['BLOCKED','BLOCKED']);
  const {stdout}=await exec([stack('ok')],[{stack:'absent',delete:true}],[stack('later')]);
  assert.match(stdout,/PASS if step 2 succeeds/);
});

// @verifies DI-023-01 DI-024-01 DI-025-01 DI-026-01 DI-072-01
test('capture originals and comparison flags, replay with simulation only',async t=>{
  const {file,context,calls,plan}=setup(t,{
    DescribeStacks:{Stacks:[{StackStatus:'CREATE_COMPLETE',StackId:'arn:aws:cloudformation:us-east-1:123456789012:stack/sample/id',
      Parameters:[{ParameterKey:'Location',ParameterValue:'/sample',ResolvedValue:'old-value'}]}]},
    GetTemplate:{TemplateBody:'Parameters: {Location: {Type: "AWS::SSM::Parameter::Value<String>"}}\nResources: {}'},
    ListStackResources:{StackResourceSummaries:[]},
    ListExports:{Exports:[{Name:'one',ExportingStackId:'sample'},{Name:'two',ExportingStackId:'other'}]},
    ListImports:()=>{throw Error('Export is not imported by any stack');},
    GetParameters:{Parameters:[{Name:'/sample',Value:'new-value'}]}
  });
  file('next',{Resources:{Logs:logs('events'),Other:{Type:'AWS::Lambda::Function',Properties:{Role:role+'Resource'}}}});
  const args=plan([stack('sample','next')]);
  const out=file('snapshot');
  assert.deepEqual(await snapshot(args,{out},context),{exitCode:0});
  assert.equal(read(out).stacks.sample.ssm_equal.Location,false);
  assert.doesNotMatch(readFileSync(out,'utf8'),/old-value|new-value/);
  const inputs=name=>calls.filter(c=>c.name===name).map(c=>c.input);
  assert.deepEqual(inputs('ListImports'),[{ExportName:'one'}]);
  assert.deepEqual(inputs('ListRolePolicies'),[{RoleName:'CfnDeploy'}]);
  assert.equal(inputs('GetRole').length,2);
  assert.equal(inputs('GetParameters').length,1);
  assert.equal(inputs('GetParameters')[0].WithDecryption,false);
  assert.equal(inputs('GetTemplate')[0].TemplateStage,'Original');
  assert.equal(inputs('SimulateCustomPolicy').length,0);
  calls.length=0;
  const replay=await run(args,{snapshot:out},context);
  assert.equal(replay.exitCode,0,replay.stdout??replay.stderr);
  assert.ok(calls.length && calls.every(c=>c.name==='SimulateCustomPolicy'));
});

// @verifies DI-068-01 DI-069-01 DI-070-01 DI-073-01 FR-006-02
test('published output matches the example rollout and the result schema',async t=>{
  const {file,context}=setup(t,{DescribeStacks:({StackName})=>{
    if(StackName==='old')return {Stacks:[{}]};
    throw Error('Stack does not exist');
  },GetTemplate:{TemplateBody:{Resources:{}}},ListStackResources:{},
    DescribeType:{Schema:{primaryIdentifier:['/properties/LogGroupName'],handlers:{create:{permissions:['logs:CreateLogGroup','logs:PutRetentionPolicy','logs:AssociateKmsKey']}}}},
    SimulateCustomPolicy:input=>({EvaluationResults:input.ActionNames.map(EvalActionName=>({
      EvalActionName,EvalDecision:!input.ContextEntries||EvalActionName==='logs:CreateLogGroup'?'allowed':'implicitDeny'
    }))})});
  const json=file('output');
  const out=await run({plan:'examples/rollout.yaml'},{json},context);
  assert.equal(out.exitCode,1);
  const report=read(json);
  assert.equal(new Validator(schemas.Result).validate(report).valid,true);
  assert.equal(report.steps[1].stacks[0].findings.at(-1).causedByStep,1);
  for(const step of report.steps.slice(0,2)){
    const absent=step.stacks[0].findings.filter(f=>f.necessity==='NOT_REQUIRED');
    assert.equal(absent.length,2);
    assert.ok(absent.every(f=>f.severity==='none' && f.message.includes('The associated property is absent.')));
  }
  assert.equal(out.stdout,readFileSync('examples/output.txt','utf8'));
});

// @verifies DI-026-01 DI-036-01
test('request count scales with distinct stacks and targets, not repeated steps',async t=>{
  for(const [steps,stacks,resources] of [[1,1,1],[3,2,2],[6,4,5]]){
    const {file,calls,exec}=setup(t);
    const entries=Array.from({length:stacks},(_,i)=>{
      const name='group'+i;
      file(name,{Resources:Object.fromEntries(Array.from({length:resources},(_,j)=>['Log'+j,logs(name+'-'+j)]))});
      return stack(name,name);
    });
    const out=await exec(...Array(steps).fill(entries));
    assert.equal(out.exitCode,0,out.stderr??out.stdout);
    const simulations=calls.filter(c=>c.name==='SimulateCustomPolicy');
    assert.equal(new Set(simulations.map(c=>JSON.stringify(c.input))).size,simulations.length);
    assert.equal(calls.length,6+stacks+simulations.length);
    console.log({steps,stacks,resources,total:calls.length,simulations:simulations.length});
  }
});

// @verifies DI-006-01 DI-034-01 DI-002-01 FR-004-01
test('role overrides persist only for the lifetime of a stack',async t=>{
  const {file,context}=setup(t);
  const deploy=stack('unit');
  const steps=[[{...deploy,role}],[deploy],[{stack:'unit',delete:true}],[deploy]];
  const out=await run({plan:file('steps',{steps:steps.map(stacks=>({stacks}))})},{},context);
  const rows=out.result.steps.map(s=>s.stacks[0]);
  assert.deepEqual(rows.map(s=>s.role),[role,role,role,undefined]);
  assert.deepEqual(rows.map(s=>s.operation),['CREATE','UPDATE','DELETE','CREATE']);
  assert.equal(rows.at(-1).verdict,'INDETERMINATE');
});

// @verifies DI-020-01
test('resolve parameter ARNs and separate missing external references from uncertain imports',async t=>{
  const {file,context}=setup(t);
  const input=file('parameters',{
    Parameters:{Present:{Type:'AWS::SSM::Parameter::Value<String>',Default:'arn:aws:ssm:us-east-1:123456789012:parameter/config'},
      Hidden:{Type:'String',NoEcho:true}},
    Resources:{Worker:{Type:'AWS::Lambda::Function',Properties:{Role:role+'Unknown',Description:'{{resolve:ssm:/gone}}'}}},
    Outputs:{Title:{Value:{'Fn::ImportValue':{Ref:'Hidden'}}}}
  });
  const stored=file('stored',{account:'123456789012',region:'us-east-1',ssm_parameters:['/config'],
    stacks:{work:{template:{Resources:{}},parameters:{Hidden:'****'}}}});
  const out=await run({},{stack:'work',template:input,snapshot:stored,role},context);
  const refs=out.result.steps[0].stacks[0].findings.filter(f=>f.check==='reference');
  assert.deepEqual(refs.map(f=>f.severity).sort(),['error','error','warning']);
  assert.match(refs.map(f=>f.message).join(' '),/Missing parameter \/gone/);
});

// @verifies DI-026-01 DI-071-01 DI-070-01 FR-006-03
test('reads overlap and the duration includes them, with one simulation per distinct input',async t=>{
  let started=0;
  const {context,file,exec,calls,responses}=setup(t,{
    async DescribeStacks(){
      started++;
      await Promise.resolve();
      assert.equal(started,2);
      throw Error('Stack does not exist');
    }
  });
  const clock=t.mock.method(performance,'now',()=>started?225:100);
  file('same',{Resources:{Shared:logs('shared')}});
  const out=await exec([stack('a','same'),stack('b','same')]);
  clock.mock.restore();
  assert.equal(out.result.durationMs,125);
  assert.equal(calls.filter(c=>c.name==='SimulateCustomPolicy' && c.input.ContextEntries).length,1);
  responses.DescribeStacks=()=>{throw Error('SDK request failed\nextra detail');};
  assert.deepEqual(await run({},{template:file('same'),stack:'a',role},context),{exitCode:1,stderr:'Error: SDK request failed'});
});

// @verifies DI-035-01 DI-004-01 DI-069-01
test('policies attach after local roles and their removal affects the next step',async t=>{
  const target=role.replace('CfnDeploy','StageRunner');
  const {file,exec}=setup(t,{
    GetRole:({RoleName})=>{
      if(RoleName==='StageRunner')throw Object.assign(Error(),{name:'NoSuchEntity'});
      return {Role:{Arn:role}};
    },
    DescribeType:({TypeName})=>({Schema:TypeName===type?
      {handlers:{create:{permissions:['logs:PutRetentionPolicy']}}}:schema}),
    SimulateCustomPolicy:input=>recorded(input,input.PolicyInputList.join('').includes('Restricted')?'explicitDeny':'allowed')
  });
  const runner={Type:'AWS::IAM::Role',Properties:{RoleName:'StageRunner',Policies:[{PolicyName:'base',PolicyDocument:identity}]}};
  file('grant',{Resources:{Runner:runner}});
  const restricted={Type:'AWS::IAM::Policy',Properties:{Roles:[{Ref:'Runner'}],PolicyName:'restriction',
    PolicyDocument:{Statement:[{Sid:'Restricted',Effect:'Deny',Action:'logs:PutRetentionPolicy',Resource:'*'}]}}};
  file('restrict',{Resources:{Extra:restricted,Runner:runner}});
  file('logs',{Resources:{Log:{Type:type,Properties:{LogGroupName:'daily',RetentionInDays:7}}}});
  const app={...stack('app','logs'),role:target};
  const out=await exec([stack('base','restrict')],[app],[stack('base','grant')],[{stack:'app',delete:true}],[app]);
  const steps=out.result.steps;
  assert.equal(steps[1].stacks[0].findings[0].causedByStep,1,out.stdout);
  assert.equal(steps[4].stacks[0].verdict,'PASS',out.stdout);
});

// @verifies DI-067-01
test('pass the generated role at its proposed path and preserve its recorded ARN on update',async t=>{
  const {file,context,exec}=setup(t,{DescribeType:({TypeName})=>({Schema:TypeName==='AWS::IAM::Role'?
    {...schema,createOnlyProperties:['/properties/Path']}:
    {handlers:{create:{permissions:['iam:PassRole']},update:{permissions:['iam:PassRole']}}}})});
  const fn=(RolePath,Timeout)=>({Transform:'AWS::Serverless-2016-10-31',Resources:{Job:{Type:'AWS::Serverless::Function',
    Properties:{RolePath,Timeout,Runtime:'nodejs22.x',Handler:'index.run',InlineCode:'exports.run = async () => 1'}}}});
  file('first',fn('/blue/',3));
  file('second',fn('/green/',4));
  const out=await exec([stack('work','first')],[stack('work','second')]);
  const pass=step=>step.stacks[0].findings.find(f=>f.action==='iam:PassRole');
  const [a,b]=out.result.steps.map(pass);
  assert.equal(a.necessity,'REQUIRED');
  assert.match(a.resource,/role\/blue\//);
  assert.match(b.resource,/role\/green\//);
  const arn='arn:aws:iam::123456789012:role/green/recorded';
  const stored=file('stored',{region:'us-east-1',account:'123456789012',
    stacks:{work:{template:fn('/green/',3),resources:[{logical_id:'JobRole',type:'AWS::IAM::Role',physical_id:'recorded',arn}]}},
    roles:{CfnDeploy:{arn:role,managed_policy_arns:[],policies:[{name:'allow',document:identity}]}},
    schemas:{'AWS::Lambda::Function':{handlers:{update:{permissions:['iam:PassRole']}}}}});
  const update=await run({},{stack:'work',role,template:file('second'),snapshot:stored},context);
  assert.equal(pass(update.result.steps[0]).resource,arn);
});

// @verifies DI-019-01 DI-076-01 DI-069-01
test('a fixed physical name blocks only definite replacements',async t=>{
  const {file,exec,responses}=setup(t);
  const group=GroupDescription=>({Resources:{Access:{Type:'AWS::EC2::SecurityGroup',Properties:{GroupName:'constant',VpcId:'vpc-fixed',GroupDescription}}}});
  file('left',group('first'));
  file('right',group('second'));
  for(const [field,expected] of [['conditionalCreateOnlyProperties','INDETERMINATE'],['createOnlyProperties','BLOCKED']]){
    responses.DescribeType={Schema:{...schema,[field]:['/properties/GroupDescription']}};
    const out=await exec([stack('network','left')],[stack('network','right')]);
    assert.equal(out.result.verdict,expected,out.stdout);
    assert.equal(out.result.steps[1].stacks[0].changes[0].change,'replace');
    assert.equal(new Validator(schemas.Result).validate(JSON.parse(JSON.stringify(out.result))).valid,true);
  }
});

// @verifies DI-054-01 DI-070-01 DI-033-01 FR-005-03
test('equivalent single and plan forms ignore inapplicable denials',async t=>{
  const {file,exec,context}=setup(t,{
    DescribeType:{Schema:{handlers:{create:{permissions:['logs:PutRetentionPolicy']}}}},
    SimulateCustomPolicy:input=>recorded(input,input.ContextEntries?'implicitDeny':'allowed')
  });
  const template=file('single',{Parameters:{Name:{Type:'String'},Extra:{Type:'String'}},
    Resources:{Logs:logs({Ref:'Name'})}});
  const single=await run({},{stack:'same',role,template,param:['Name=unit','Extra=x=y']},context);
  const plan=await exec([{stack:'same',template,parameters:{Name:'unit',Extra:'x=y'}}]);
  assert.equal(single.exitCode,0,single.stdout);
  assert.deepEqual(single.result.steps,plan.result.steps);
  assert.equal(single.result.steps[0].stacks[0].findings[0].necessity,'NOT_REQUIRED');
});

// @verifies DI-068-01 FR-006-02
test('group operations for absent properties separately by stack and execution role',async t=>{
  const {file,exec}=setup(t,{
    DescribeType:{Schema:{handlers:{create:{permissions:['logs:PutRetentionPolicy','logs:CreateLogGroup','logs:AssociateKmsKey','logs:PutIndexPolicy']}}}},
    SimulateCustomPolicy:input=>recorded({...input,ActionNames:input.ActionNames.filter(a=>a!=='logs:PutIndexPolicy')},
      input.ContextEntries?'implicitDeny':'allowed')
  });
  const stacks=['one','two'].map(name=>({
    stack:name,role:role+name,template:file(name,{Resources:{Logs:logs(name)}})
  }));
  const out=await exec(stacks);
  assert.equal(out.exitCode,1,out.stderr);
  assert.deepEqual(out.result.steps[0].stacks.map(row=>row.role),stacks.map(s=>s.role));
  assert.equal(out.stdout.match(/info Logs create: 2 permissions not needed/g)?.length,2);
  assert.equal(out.stdout.match(/error Logs .*logs:CreateLogGroup/g)?.length,2);
  assert.equal(out.stdout.match(/warning Logs .*logs:PutIndexPolicy/g)?.length,2);
  assert.equal(out.result.summary.error,2);
  assert.equal(out.result.summary.warning,2);
  for(const row of out.result.steps[0].stacks)assert.equal(row.findings.length,4);
});

// @verifies DI-068-01
test('keep unnecessary create and delete operations separate during replacement',async t=>{
  const {file,exec}=setup(t,{
    DescribeStacks:{Stacks:[{StackStatus:'CREATE_COMPLETE'}]},
    GetTemplate:{TemplateBody:{Resources:{Logs:logs('old')}}},ListStackResources:{},
    DescribeType:{Schema:{createOnlyProperties:['/properties/LogGroupName'],handlers:{
      create:{permissions:['logs:PutRetentionPolicy']},delete:{permissions:['logs:DeleteRetentionPolicy']}
    }}},
    SimulateCustomPolicy:input=>recorded(input,input.ContextEntries?'implicitDeny':'allowed')
  });
  const out=await exec([stack('replace',file('new',{Resources:{Logs:logs('new')}}))]);
  assert.match(out.stdout,/info Logs create: 1 permission .*: logs:PutRetentionPolicy\n/);
  assert.match(out.stdout,/info Logs delete: 1 permission .*: logs:DeleteRetentionPolicy\n/);
});

// @verifies DI-074-01
test('the SDK resolves both default and named profile regions without a request',async t=>{
  const {file}=setup(t);
  const {connect}=await import('../dist/aws.js');
  const config=file('config','[default]\nregion = us-west-2\n[profile trial]\nregion = eu-west-1\n');
  const saved={...process.env};
  try {
    delete process.env.AWS_PROFILE;
    delete process.env.AWS_REGION;
    process.env.AWS_CONFIG_FILE=config;
    for(const [profile,region] of [[undefined,'us-west-2'],['trial','eu-west-1']]){
      const client=await connect(undefined,profile);
      try {assert.equal(client.region,region);}
      finally {client.close();}
    }
  } finally {
    delete process.env.AWS_CONFIG_FILE;
    Object.assign(process.env,saved);
  }
});

// @verifies DI-077-01
test('unexported outputs use the start of each step and identify removals',async t=>{
  const {file,exec}=planned(t,'sink/Logs',{DescribeType:{Schema:{...schema,createOnlyProperties:['/properties/LogGroupName']}}});
  file('consumer','Parameters: {Label: {Type: String}}\nResources: {Logs: {Type: AWS::Logs::LogGroup, Properties: {LogGroupName: !Ref Label}}}');
  const consumer={...stack('sink','consumer'),parameters:{Label:{output:'source/Label'}}};
  for(const value of ['first','second'])file(value,{Resources:{},Outputs:{Label:{Value:value}}});
  const first=stack('source','first'),second=stack('source','second');
  for(const step of [[consumer,first],[first,consumer]]){
    const {result}=await exec(step,[consumer]);
    const row=result.steps[0].stacks.find(row=>row.stack==='sink');
    assert.ok(row.findings.some(f=>f.check==='reference' && f.severity==='error'));
    assert.equal(result.steps[1].stacks[0].verdict,'PASS');
  }
  const {result}=await exec([first],[second,consumer],[consumer],[stack('source')],[consumer]);
  const target=row=>row.findings.find(f=>f.action)?.resource;
  assert.match(target(result.steps[1].stacks[1]),/log-group:first:/);
  assert.match(target(result.steps[2].stacks[0]),/log-group:second:/);
  const missing=result.steps[4].stacks[0].findings.find(f=>f.check==='reference');
  assert.equal(missing.causedByStep,4);
  assert.match(missing.message,/source\/Label/);
  file('unknown','Conditions: {Maybe: !Equals [!Ref AWS::StackId, id]}\nResources: {}\nOutputs: {Label: {Condition: Maybe, Value: possible}}');
  const pending=await exec([stack('source','unknown')],[consumer]);
  assert.equal(pending.result.steps[1].verdict,'INDETERMINATE',pending.stdout);
  assert.equal(pending.result.steps[1].stacks[0].findings[0].causedByStep,1);
});

// @verifies DI-077-01 DI-025-01
test('an output-only stack needs a single description and no template or importer reads',async t=>{
  const {file,exec,calls}=setup(t,{
    DescribeStacks:({StackName})=>{
      if(StackName!=='upstream')throw Error('Stack does not exist');
      return {Stacks:[{Outputs:[{OutputKey:'Selected',OutputValue:role+'Runtime'}]}]};
    },
    ListExports:{Exports:[{Name:'elsewhere',ExportingStackId:'upstream'}]}
  });
  file('fn','Parameters: {Runtime: {Type: String}}\nResources: {Worker: {Type: AWS::Lambda::Function, Properties: {Role: !Ref Runtime}}}');
  const member=stackName=>({...stack(stackName,'fn'),parameters:{Runtime:{output:'upstream/Selected'}}});
  const out=await exec([member('left'),member('right')]);
  assert.equal(out.exitCode,0,out.stderr??out.stdout);
  assert.equal(calls.filter(c=>c.input.StackName==='upstream').length,1);
  assert.equal(calls.filter(c=>c.input.RoleName==='CfnDeployRuntime').length,1);
});

function batchFixture(t,count,overrides={}) {
  const actions=Array.from({length:count},(_,i)=>'logs:Operation'+i);
  const {calls,exec,file}=setup(t,{
    DescribeType:{Schema:{handlers:{create:{permissions:actions}}}},...overrides
  });
  file('batch',{Resources:{Group:logs('batch')}});
  return {actions,runBatch:()=>exec([stack('sample','batch')]),
    requests:()=>calls.filter(c=>c.name==='SimulateCustomPolicy').map(c=>c.input)};
}
const decisions=(actions,denied)=>actions.map(EvalActionName=>({
  EvalActionName,EvalDecision:EvalActionName===denied?'explicitDeny':'allowed'
}));

// @verifies DI-026-01 DI-031-01 DI-036-01
test('forty actions on one target use one applicability request and one role request',async t=>{
  const {actions,runBatch,requests}=batchFixture(t,40);
  const {result}=await runBatch();
  assert.equal(result.verdict,'PASS');
  assert.equal(result.steps[0].stacks[0].findings.length,40);
  assert.deepEqual(requests().map(i=>i.ActionNames),[actions,actions]);
  assert.equal(requests()[0].ContextEntries,undefined);
  assert.ok(requests()[1].ContextEntries);
});

// @verifies DI-026-01 DI-031-01 DI-036-01
test('join reversed pages by action, leaving an omitted decision unresolved',async t=>{
  const {runBatch,requests}=batchFixture(t,5,{SimulateCustomPolicy:({ActionNames,Marker,ContextEntries})=>{
    const rows=decisions([...ActionNames].reverse(),ContextEntries?'logs:Operation3':undefined);
    if(!Marker)return {EvaluationResults:rows.slice(0,2),IsTruncated:true,Marker:'more'};
    assert.equal(Marker,'more');
    return {EvaluationResults:rows.slice(2,ContextEntries?4:5),IsTruncated:false};
  }});
  const {result}=await runBatch();
  assert.deepEqual(requests().map(i=>i.Marker),[undefined,'more',undefined,'more']);
  assert.deepEqual(result.steps[0].stacks[0].findings.map(f=>f.decision),
    ['NoResult','allowed','allowed','explicitDeny','allowed']);
  assert.equal(result.verdict,'INDETERMINATE');
});

// @verifies DI-026-01 DI-031-01
test('bisect incompatible groups, keeping only the individually invalid decision',async t=>{
  const {requests,runBatch}=batchFixture(t,4,{SimulateCustomPolicy:({ActionNames,ContextEntries})=>{
    if((!ContextEntries && ActionNames.length===4) || (ContextEntries && ActionNames.includes('logs:Operation1')))
      throw Object.assign(Error('incompatible'),{name:'InvalidInputException'});
    return {EvaluationResults:decisions(ActionNames)};
  }});
  const {result}=await runBatch();
  assert.deepEqual(result.steps[0].stacks[0].findings.map(f=>f.decision),['allowed','InvalidInput','allowed','allowed']);
  assert.deepEqual(requests().map(i=>i.ActionNames.length),[4,2,2,4,2,2,1,1]);
  assert.equal(result.summary.warning,1);
});

// @verifies DI-036-01
test('share pending and completed actions but separate identities, boundaries, targets and contexts',async ()=>{
  const {simulator}=await import('../dist/simulation.js');
  const calls=[];
  const simulate=simulator({async call(_,input){calls.push(input);return recorded(input);}});
  const request={ActionNames:['logs:CreateLogGroup'],PolicyInputList:['{}'],ResourceArns:['*']};
  const first=simulate(request);
  assert.equal(first,simulate(request));
  await Promise.all([first,simulate({...request,ActionNames:['logs:DeleteLogGroup']}),
    simulate({...request,PolicyInputList:['{"Statement":[]}']}),
    simulate({...request,PermissionsBoundaryPolicyInputList:['{}']}),
    simulate({...request,ResourceArns:['arn:aws:logs:us-east-1:123456789012:log-group:one']}),
    simulate({...request,ContextEntries:[{ContextKeyName:'aws:RequestedRegion',ContextKeyValues:['us-east-1']}]})]);
  assert.equal(first,simulate(request));
  assert.deepEqual(calls.map(c=>c.ActionNames.length),[2,1,1,1,1]);
});

// @verifies DI-077-01 DI-022-01
test('matching claims through an output and an import warn while a stable value is retained',async t=>{
  const {file,context}=setup(t);
  const table='AWS::DynamoDB::Table';
  const make=KeySchema=>({Resources:{Table:{Type:table,Properties:{KeySchema}},Group:{Type:'AWS::EC2::SecurityGroup'}},
    Outputs:{Name:{Value:{Ref:'Table'},Export:{Name:'Public'}},Group:{Value:{'Fn::GetAtt':['Group','GroupId']}}}});
  const data={account:'123456789012',region:'us-east-1',absent_stacks:['Name','Group','feed'],schemas:{[table]:{...schema,createOnlyProperties:['/properties/KeySchema']},[type]:schema},
    roles:{CfnDeploy:{arn:role,managed_policy_arns:[],policies:[{name:'grant',document:identity}]}},
    stacks:{data:{template:make('old'),outputs:{Name:'old-table',Group:'sg-1'},resources:[{logical_id:'Table',physical_id:'old-table',type:table}]}},
    exports:{Public:{stack:'data',value:'old-table',importers:[]}}};
  file('replace',make('new'));
  file('read','Parameters: {Name: {Type: String}}\nResources: {Log: {Type: AWS::Logs::LogGroup, Properties: {LogGroupName: !Ref Name}}}');
  file('import','Resources: {Log: {Type: AWS::Logs::LogGroup, Properties: {LogGroupName: !ImportValue Public}}}');
  const use=key=>({...stack(key,'read'),parameters:{Name:{output:'data/'+key}}});
  const args={plan:file('plan',{role,steps:[{stacks:[stack('data','replace')]},{stacks:[use('Name'),use('Group'),stack('feed','import')]}]})};
  const out=await run(args,{snapshot:file('data',data)},context);
  const rows=out.result.steps[1].stacks;
  assert.deepEqual(rows.map(r=>r.verdict),['INDETERMINATE','PASS','INDETERMINATE'],out.stdout);
  assert.match(rows[1].findings[0].resource,/sg-1/);
  assert.doesNotMatch(JSON.stringify(rows),/old-table/);
});

// @verifies DI-015-01
test('a parameter write supersedes a snapshot equality and deletion removes its ARN',async t=>{
  const {file,context,plan}=setup(t);
  const param='AWS::SSM::Parameter';
  const writer=Value=>({Resources:{Config:{Type:param,Properties:{Name:'/tone',Value}}}});
  const reader={Parameters:{Tone:{Type:'AWS::SSM::Parameter::Value<String>'}},
    Resources:{Log:logs({Ref:'Tone'})}};
  const data={region:'us-east-1',account:'123456789012',ssm_parameters:['/tone','arn:aws:ssm:us-east-1:123456789012:parameter/tone'],
    stacks:{writer:{template:writer('red')},reader:{template:reader,parameters:{Tone:'/tone'},ssm_equal:{Tone:true}}}};
  file('write',writer('blue'));file('read',reader);
  for(const pair of [[stack('writer','write'),stack('reader','read')],[stack('reader','read'),stack('writer','write')]]){
    const concurrent=await run(plan(pair,[stack('reader','read')]),{snapshot:file('stored',data)},context);
    assert.equal(concurrent.result.steps[1].stacks[0].verdict,'INDETERMINATE',concurrent.stdout);
    assert.equal(concurrent.result.steps[1].stacks[0].changes[0].change,'update');
  }
  const out=await run(plan([stack('writer','write')],[stack('reader','read')],[{stack:'writer',delete:true}],[stack('reader','read')]),
    {snapshot:file('stored',data)},context);
  assert.equal(out.result.steps[1].stacks[0].changes[0].change,'update');
  assert.ok(out.result.steps[3].stacks[0].findings.some(f=>f.check==='reference' && f.causedByStep===3));
});

// @verifies DI-048-01
test('previous unsupported transforms matter on both update and deletion',async t=>{
  const {file,plan,context}=setup(t);
  const snapshot=file('snap',{region:'us-east-1',account:'123456789012',stacks:{unit:{template:{Transform:'Macro',Resources:{}}}}});
  for(const op of [stack('unit'),{stack:'unit',delete:true}]){
    const out=await run(plan([op]),{snapshot},context);
    assert.equal(out.result.verdict,'INDETERMINATE');
  }
});

// @verifies DI-019-01
test('registry identifiers are conclusive and name heuristics are tentative',async t=>{
  const {file,exec,responses}=setup(t);
  for(const [Type,key,primary,expected] of [['AWS::RDS::DBInstance','DBInstanceIdentifier',true,'BLOCKED'],
      ['AWS::ECS::Service','ServiceName',false,'PASS'],
      ['AWS::ElasticLoadBalancingV2::TargetGroup','Name',false,'BLOCKED'],
      ['AWS::ElasticLoadBalancingV2::LoadBalancer','Name',false,'BLOCKED']]){
    const field='/properties/'+key;
    responses.DescribeType={Schema:{...schema,primaryIdentifier:primary?[field]:['/properties/Arn'],
      readOnlyProperties:['/properties/Arn'],createOnlyProperties:[field]}};
    for(const name of ['a','b']){
      const scope=Type==='AWS::ECS::Service'?{Cluster:'cluster-'+name}:{};
      file(name,{Resources:{Unit:{Type,Properties:{[key]:'shared',...scope}}}});
    }
    for(const order of [['a','b'],['b','a']]){
      const out=await exec(order.map(name=>stack(name,name)));
      assert.deepEqual(out.result.steps[0].stacks.map(s=>s.verdict),[expected,expected]);
    }
  }
});

// @verifies DI-020-01
test('SSM input parameters must exist before the stack runs, unlike local dynamic references',async t=>{
  const {file,exec}=setup(t,{GetParameters:{}});
  for(const suffix of ['Name','Value<String>']){
    file('params',{Parameters:{Setting:{Type:'AWS::SSM::Parameter::'+suffix,Default:'/new'}},
      Resources:{SettingSource:{Type:'AWS::SSM::Parameter',Properties:{Name:'/new',Value:'v'}}}});
    const out=await exec([stack('config','params')]);
    assert.ok(out.result.steps[0].stacks[0].findings.some(f=>f.check==='reference'));
  }
});

// @verifies DI-030-01
test('a policy in the same stack targets the complete role path',async t=>{
  const {exec,file}=setup(t,{DescribeType:{Schema:{handlers:{create:{permissions:['iam:PutRolePolicy']}}}}});
  file('roles',{Resources:{Worker:{Type:'AWS::IAM::Role',Properties:{RoleName:'Worker',Path:'/jobs/'}},
    Extra:{Type:'AWS::IAM::Policy',Properties:{Roles:[{Ref:'Worker'}],PolicyName:'grant',PolicyDocument:identity}}}});
  const out=await exec([stack('app','roles')]);
  assert.match(out.result.steps[0].stacks[0].findings.find(f=>f.logicalId==='Extra').resource,/role\/jobs\/Worker$/);
});

// @verifies DI-004-01 DI-044-01
test('non-list inline policies and conditional SAM policy objects stay local to the affected stack',async t=>{
  const {exec,file}=setup(t,{DescribeType:{Schema:{handlers:{create:{permissions:['iam:AttachRolePolicy']}}}}});
  const sam={Conditions:{Active:true},Resources:{Fn:{Type:'AWS::Serverless::Function',Properties:{
    Runtime:'nodejs22.x',Handler:'index.run',InlineCode:'return 1',Policies:[{'Fn::If':['Active',identity,{Ref:'AWS::NoValue'}]}]}}}};
  for(const template of [sam,{Resources:{Runner:{Type:'AWS::IAM::Role',Properties:{Policies:identity}}}}]){
    file('policy',template);
    const out=await exec([stack('app','policy')],[stack('last')]);
    assert.equal(out.result?.steps.length,2,out.stderr);
    assert.notEqual(out.result.steps[0].verdict,'PASS');
    assert.equal(out.result.steps[1].stacks[0].verdict,'PASS');
  }
});

// @verifies DI-004-01 DI-021-01
test('an invalid producer leaves its declared export undecidable',async t=>{
  const {exec,file}=setup(t);
  file('bad','Resources: {}\nOutputs: {Data: {Value: !Select [2, [one]], Export: {Name: Config}}}');
  file('read','Resources: {}\nOutputs: {Data: {Value: !ImportValue Config}}');
  const out=await exec([stack('source','bad')],[stack('client','read')]);
  const f=out.result.steps[1].stacks[0].findings[0];
  assert.deepEqual([f.severity,f.causedByStep],['warning',1]);
});

// @verifies DI-026-01 DI-070-01
test('wildcard validation failures leave concrete actions and subsequent steps intact',async t=>{
  const {file,exec,calls}=setup(t,{DescribeType:{Schema:{handlers:{create:{permissions:['logs:Describe*','logs:CreateLogGroup']}}}},
    SimulateCustomPolicy:input=>{
      if(input.ActionNames.includes('logs:Describe*'))throw Object.assign(Error('wildcard'),{name:'ValidationError'});
      return recorded(input);
    }});
  file('one',{Resources:{Logs:logs('one')}});
  const out=await exec([stack('a','one')],[stack('b')]);
  assert.deepEqual(out.result?.steps.map(s=>s.verdict),['INDETERMINATE','CONDITIONAL_PASS'],out.stderr);
  assert.equal(out.exitCode,1);
  assert.ok(out.result.notChecked.includes("drift"));
  assert.ok(out.result.uncheckedChanges.some(c=>c.logicalId==="Logs"));
  assert.match(out.stdout,/PASS if step 1 succeeds[\s\S]*Checked: .*\nNot checked: .*\n  Other .*\nINDETERMINATE — errors: 0, warnings: 1/);
  assert.ok(out.result.checked.includes("dataLoss"));
  assert.deepEqual(out.result.steps[0].stacks[0].findings.map(f=>f.severity),['warning','none']);
  assert.ok(calls.filter(c=>c.input.ActionNames).every(c=>c.input.ActionNames.length===1));
});

// @verifies DI-005-01 DI-070-01 FR-006-01
test('a possible denial exits one and all preceding nonpasses qualify later steps',async t=>{
  const {file,exec}=setup(t,{DescribeType:{Schema:{handlers:{create:{permissions:['logs:DescribeLogGroups']}}}},SimulateCustomPolicy:r=>recorded(r,r.ContextEntries?'implicitDeny':'allowed')});
  file('new',{Resources:{Log:logs('new')}});
  const warn=stack('warn','new');
  const out=await exec([stack('first')],[warn],[stack('last')]);
  assert.equal(out.exitCode,1);
  assert.equal(out.result.verdict,'INDETERMINATE');
  assert.match(out.stdout,/PASS if step 2 succeeds/);
  const second=await exec([warn],[{stack:'missing',delete:true}],[stack('last')]);
  assert.equal(second.exitCode,1);
  assert.equal(second.result.verdict,'BLOCKED');
  assert.deepEqual(second.result.steps[2].conditionalOnSteps,[1,2]);
});

// @verifies DI-019-01
test('a group can reuse its name across VPCs and a log group has a distinct namespace',async t=>{
  const {file,exec}=setup(t,{DescribeType:{Schema:{...schema,createOnlyProperties:['/properties/VpcId']}}});
  for(const VpcId of ['old','new'])file(VpcId,{Resources:{Group:{Type:'AWS::EC2::SecurityGroup',Properties:{GroupName:'shared',VpcId}}}});
  file('logs',{Resources:{Logs:logs('shared')}});
  const out=await exec([stack('group','old'),stack('logs','logs')],[stack('group','new')]);
  assert.deepEqual(out.result.steps.map(s=>s.verdict),['PASS','PASS']);
});

// @verifies DI-021-01
test('an active import blocks a changed export until the consumer removes its reference',async t=>{
  const {file,exec}=setup(t);
  for(const Value of ['one','two'])file(Value,{Resources:{},Outputs:{Title:{Value,Export:{Name:'Title'}}}});
  file('use','Resources: {}\nOutputs: {Label: {Value: !ImportValue Title}}');
  const a=stack('data','one'),b=stack('app','use'),c=stack('data','two');
  assert.equal((await exec([a],[b],[c])).result.steps[2].verdict,'BLOCKED');
  assert.equal((await exec([a],[b],[stack('app')],[c])).exitCode,0);
  file('maybe',{Resources:{},Outputs:{Title:{Value:{Ref:'AWS::StackId'},Export:{Name:'Title'}}}});
  assert.equal((await exec([a],[b],[stack('data','maybe')])).result.steps[2].verdict,'INDETERMINATE');
});

// @verifies DI-048-01
test('unsupported constructs never pass, while a Lambda service token is supported',async t=>{
  const {file,exec}=setup(t);
  const custom=ServiceToken=>({Resources:{X:{Type:'Custom::Handler',Properties:{ServiceToken}}}});
  for(const input of [{Transform:'Macro'},
    {Metadata:{'Fn::Transform':{Name:'AWS::Include'}}},{Resources:{'Fn::ForEach::Items':[]}},
    {Resources:{Child:{Type:'AWS::CloudFormation::Stack'}}},custom('topic')]){
    file('case',{Resources:{},...input});
    const result=await exec([stack('demo','case')]);
    assert.equal(result.exitCode,1);
    assert.ok(result.result.steps[0].stacks[0].findings.some(f=>f.message.includes('Unsupported')));
  }
  file('case',custom('arn:aws:lambda:us-east-1:123456789012:function:unit'));
  assert.equal((await exec([stack('demo','case')])).exitCode,0);
});

// @verifies DI-076-01
test('only a definite replacement makes a required create denial conclusive',async t=>{
  const {file,exec,responses,plan,context}=planned(t,'demo/Log');
  for(const Key of ['a','b'])file(Key,{Resources:{Log:{Type:type,Properties:{Key,LogGroupName:Key,RetentionInDays:1}}}});
  const runCase=()=>exec([stack('demo','a')],[stack('demo','b')]);
  const handlers={...schema.handlers,create:{permissions:['logs:PutRetentionPolicy']}};
  responses.DescribeType={Schema:{handlers,conditionalCreateOnlyProperties:['/properties/Key']}};
  assert.equal((await runCase()).exitCode,0);
  const stored={account:'123456789012',region:'us-east-1',roles:{CfnDeploy:{arn:role,managed_policy_arns:[],policies:[{name:'grant',document:identity}]}},
    stacks:{demo:{template:read(file('a')),resources:[{logical_id:'Log',type,physical_id:'current'}]}}};
  const evaluateCase=async field=>{
    stored.schemas={[type]:{handlers,[field]:['/properties/Key']}};
    responses.SimulateCustomPolicy=r=>recorded(r,r.ContextEntries && r.ActionNames.includes('logs:PutRetentionPolicy')?'explicitDeny':'allowed');
    return run(plan([{stack:'demo',template:file('b')}]),{snapshot:file('state',stored)},context);
  };
  assert.equal((await evaluateCase('conditionalCreateOnlyProperties')).result.verdict,'INDETERMINATE');
  assert.equal((await evaluateCase('createOnlyProperties')).result.verdict,'BLOCKED');
});

// @verifies DI-077-01
test('a later producer cannot satisfy an earlier output parameter',async t=>{
  const {file,exec}=setup(t);
  file('late',{Resources:{},Outputs:{Title:{Value:'later'}}});
  file('early',{Parameters:{Title:{Type:'String'}},Resources:{}});
  const out=await exec([{...stack('client','early'),parameters:{Title:{output:'producer/Title'}}}],[stack('producer','late')]);
  assert.equal(out.result.steps[0].stacks[0].findings[0].severity,'error');
  assert.equal(out.result.steps[1].verdict,'CONDITIONAL_PASS');
});

// @verifies DI-026-01 DI-032-01
test('only wildcard input errors are isolated from the wider SDK error path',async t=>{
  const {file,exec,responses}=setup(t);
  file('one',{Resources:{Group:logs('key')}});
  for(const [action,name,isolated] of [['logs:List*','InvalidInput',true],['logs:List*','AccessDenied',false],
      ['logs:ListGroups','ValidationError',false]]){
    responses.DescribeType={Schema:{handlers:{create:{permissions:[action]}}}};
    responses.SimulateCustomPolicy=()=>{throw Object.assign(Error('SDK failure'),{name});};
    const out=await exec([stack('first','one')],[stack('last')]);
    if(isolated){
      assert.equal(out.result.steps.length,2);
      assert.equal(out.result.steps[0].stacks[0].findings[0].severity,'warning');
    }else assert.match(out.stderr,/SDK failure/);
  }
});

// @verifies DI-015-01 DI-076-01
test('unversioned references and unknown SSM comparisons check each plausible replacement',async t=>{
  const {file,context,plan,responses}=planned(t,'demo/Group maybe/Log');
  const handlers={...schema.handlers,create:{permissions:['logs:PutRetentionPolicy']}};
  for(const Key of ['{{resolve:ssm:/input}}',{Ref:'Input'}]){
    const template={Parameters:{Input:{Type:'AWS::SSM::Parameter::Value<String>',Default:'/input'}},
      Resources:{Group:{Type:type,Properties:{Key,RetentionInDays:2}}}};
    file('template',template);
    const snapshot=file('state',{account:'123456789012',region:'us-east-1',ssm_parameters:['/input'],
      schemas:{[type]:{handlers,createOnlyProperties:['/properties/Key']}},
      roles:{CfnDeploy:{arn:role,policies:[{name:'grant',document:identity}],managed_policy_arns:[]}},
      stacks:{demo:{status:'CREATE_COMPLETE',template,ssm_equal:{Input:null},resources:[{logical_id:'Group',type,physical_id:'group'}]}}});
    for(const decision of ['allowed','explicitDeny']){
      responses.SimulateCustomPolicy=r=>recorded(r,r.ContextEntries && r.ActionNames.includes('logs:PutRetentionPolicy')?decision:'allowed');
      const out=await run(plan([stack('demo','template')]),{snapshot},context);
      assert.equal(out.result.verdict,decision==='allowed'?'PASS':'INDETERMINATE',out.stdout);
    }
  }
});

// @verifies DI-030-01 DI-077-01
test('replacement redirects an inline denial to the new execution role',async t=>{
  const {file,exec}=setup(t,{
    GetRole:({RoleName})=>{
      if(RoleName!=='CfnDeploy')throw Object.assign(Error(),{name:'NoSuchEntity'});
      return {Role:{Arn:role}};
    },
    DescribeType:({TypeName})=>({Schema:TypeName==='AWS::IAM::Role'?
      {...schema,createOnlyProperties:['/properties/RoleName']}:TypeName==='AWS::IAM::Policy'?
      {handlers:{create:{permissions:['iam:PutRolePolicy']},update:{permissions:['iam:PutRolePolicy']}}}:TypeName===type?
      {handlers:{create:{permissions:['logs:PutRetentionPolicy']}}}:schema}),
    SimulateCustomPolicy:r=>recorded(r,r.PolicyInputList.join('').includes('Restricted')?'explicitDeny':'allowed')
  });
  for(const RoleName of ['Old','New'])file(RoleName,{Resources:{
    Grant:{Type:'AWS::IAM::Policy',Properties:{Roles:[{Ref:'Runner'}],PolicyName:'limit',
      PolicyDocument:{Statement:[{Sid:'Restricted',Effect:'Deny',Action:'logs:PutRetentionPolicy',Resource:'*'}]}}},
    Runner:{Type:'AWS::IAM::Role',Properties:{RoleName,Policies:[{PolicyName:'base',PolicyDocument:identity}]}}
  }});
  file('app',{Resources:{Log:{Type:type,Properties:{LogGroupName:'daily',RetentionInDays:7}}}});
  const out=await exec([stack('auth','Old')],[stack('auth','New')],[{...stack('app','app'),role:role.replace('CfnDeploy','New')}]);
  assert.match(out.result.steps[1].stacks[0].findings.find(f=>f.logicalId==='Grant').resource,/role\/New$/);
  assert.equal(out.result.steps[2].verdict,'BLOCKED',out.stdout);
});

// @verifies DI-030-01
test('a later attachment uses the policy ARN created in the preceding step',async t=>{
  const expected='arn:aws:iam::123456789012:policy/Guard';
  const {file,exec}=setup(t,{
    DescribeType:({TypeName})=>({Schema:TypeName==='AWS::IAM::Role'?
      {handlers:{create:{permissions:['iam:AttachRolePolicy']}}}:schema}),
    SimulateCustomPolicy:r=>recorded(r,r.ContextEntries?.some(c=>c.ContextKeyName==='iam:PolicyARN' &&
      c.ContextKeyValues[0]===expected)?'explicitDeny':'allowed')
  });
  const Guard={Type:'AWS::IAM::ManagedPolicy',Properties:{ManagedPolicyName:'Guard',PolicyDocument:identity}};
  file('policy',{Resources:{Guard}});
  file('attach',{Resources:{Guard,Worker:{Type:'AWS::IAM::Role',Properties:{RoleName:'Worker',ManagedPolicyArns:[{Ref:'Guard'}]}}}});
  const out=await exec([stack('base','policy')],[stack('base','attach')]);
  assert.equal(out.result.steps[1].verdict,'BLOCKED',out.stdout);
});

// @verifies DI-019-01 DI-077-01
test('replaced bucket policy claims the new name and the output carries it to a consumer',async t=>{
  const {file,exec}=planned(t,'data/B',{DescribeType:({TypeName})=>{
    const key=TypeName==='AWS::S3::BucketPolicy'?'Bucket':'BucketName';
    return {Schema:{...schema,primaryIdentifier:['/properties/'+key],createOnlyProperties:['/properties/'+key]}};
  }});
  for(const BucketName of ['first','second'])file(BucketName,{Resources:{
    B:{Type:'AWS::S3::Bucket',Properties:{BucketName}},
    P:{Type:'AWS::S3::BucketPolicy',Properties:{Bucket:{Ref:'B'},PolicyDocument:identity}}},
    Outputs:{Name:{Value:{Ref:'B'}}}});
  file('log',{Parameters:{Label:{Type:'String'}},Resources:{Log:logs({Ref:'Label'})}});
  const use=name=>({...stack(name,'log'),parameters:{Label:{output:'data/Name'}}});
  const out=await exec([stack('data','first')],[stack('data','second'),use('one')],[use('two')]);
  assert.equal(out.result.verdict,'PASS',out.stdout);
  assert.match(out.result.steps[1].stacks[1].findings[0].resource,/log-group:first:/);
  assert.match(out.result.steps[2].stacks[0].findings[0].resource,/log-group:second:/);
});

// @verifies DI-019-01
test('tentative names only warn within the same logical resource and scope',async t=>{
  const {file,exec,responses}=setup(t);
  for(const [Type,key,scope] of [['AWS::Lambda::Alias','Name','FunctionName'],['AWS::ECS::Service','ServiceName','Cluster']]){
    responses.DescribeType={Schema:{...schema,createOnlyProperties:[key,scope,'Revision'].map(k=>'/properties/'+k)}};
    for(const [name,owner,Revision] of [['base','a',1],['move','b',2],['stay','a',2]])
      file(name,{Resources:{Item:{Type,Properties:{[key]:'live',[scope]:owner,Revision}}}});
    for(const [name,expected] of [['move','PASS'],['stay','INDETERMINATE']]){
      const out=await exec([stack('source','base')],[stack('source',name)]);
      assert.equal(out.result.steps[1].verdict,expected,out.stdout);
    }
  }
});

// @verifies DI-019-01
test('two definite claims still conflict when a possible replacement comes first',async t=>{
  const {file,exec}=setup(t,{DescribeType:{Schema:{...schema,conditionalCreateOnlyProperties:['/properties/LogGroupName']}}});
  file('old',{Resources:{Log:logs('old')}});
  file('shared',{Resources:{Log:logs('shared')}});
  for(const order of [['maybe','a','b'],['b','a','maybe']]){
    const out=await exec([stack('maybe','old')],order.map(s=>stack(s,'shared')));
    for(const row of out.result.steps[1].stacks)
      assert.equal(row.verdict,row.stack==='maybe'?'INDETERMINATE':'BLOCKED',out.stdout);
  }
});

// @verifies DI-065-01
test('unresolved SAM managed policy names are comparable without an unconditional warning',async t=>{
  const {file,exec}=setup(t);
  for(const name of ['One','Two'])file(name,{Resources:{Job:{Type:'AWS::Serverless::Function',
    Properties:{Runtime:'nodejs22.x',Handler:'index.run',InlineCode:'return 1',Policies:[name]}}}});
  const out=await exec([{...stack('app','One'),capabilities:['CAPABILITY_IAM']}],[stack('app','One')],[stack('app','Two')]);
  assert.equal(out.result.verdict,'PASS',out.stdout);
  assert.deepEqual(out.result.steps.map(step=>step.stacks[0].changes.find(c=>c.logicalId==='JobRole').change),
    ['create','none','update']);
});

// @verifies DI-077-01
test('output parameters distinguish an assigned ID from a failed producer',async t=>{
  const {file,exec}=setup(t);
  file('network',{Resources:{Network:{Type:'AWS::EC2::VPC',Properties:{CidrBlock:'10.0.0.0/16'}}},
    Outputs:{VpcId:{Value:{Ref:'Network'}}}});
  file('failed',{Resources:{},Outputs:{VpcId:{Value:{'Fn::Select':[2,['one']]}}}});
  file('consumer',{Parameters:{Network:{Type:'String'}},Resources:{Subnet:{Type:'AWS::EC2::Subnet',
    Properties:{VpcId:{Ref:'Network'},CidrBlock:'10.0.1.0/24'}}}});
  const client={...stack('app','consumer'),parameters:{Network:{output:'net/VpcId'}}};
  const runCase=async template=>(await exec([stack('net',template)],[client])).result.steps[1].stacks[0];
  const failure=(await runCase('failed')).findings.find(f=>f.check==='reference');
  assert.deepEqual([failure.severity,failure.causedByStep],['warning',1]);
  assert.equal((await runCase('network')).verdict,'PASS');
});

// @verifies DI-077-01 DI-076-01
test('output parameter comparisons',async suite=>{
  for(const scenario of ['switch target groups','replace VPC','reuse output','inherit parameter','equal known values']){
    await suite.test('output parameter comparison: '+scenario,async t=>{
      const {file,exec}=setup(t,{
        DescribeType:({TypeName})=>({Schema:TypeName==='AWS::EC2::VPC'
          ? {...schema,createOnlyProperties:['/properties/CidrBlock']}:schema}),
        SimulateCustomPolicy:r=>recorded(r,r.ContextEntries && r.ActionNames.includes('logs:PutRetentionPolicy')
          ? 'explicitDeny':'allowed')
      });
      const group={Type:'AWS::ElasticLoadBalancingV2::TargetGroup'};
      const known=scenario==='equal known values';
      file('groups',{Resources:{Blue:group,Green:group},Outputs:{
        Blue:{Value:known?'fixed':{Ref:'Blue'}},Green:{Value:known?'fixed':{Ref:'Green'}}}});
      for(const [name,CidrBlock] of [['original','10.0.0.0/16'],['replacement','10.1.0.0/16']])
        file(name,{Resources:{Network:{Type:'AWS::EC2::VPC',Properties:{CidrBlock}}},Outputs:{VpcId:{Value:{Ref:'Network'}}}});
      file('consumer',{Parameters:{Source:{Type:'String'}},Resources:{Log:{Type:type,Properties:{
        LogGroupName:'daily',RetentionInDays:7,Tags:[{Key:'source',Value:{Ref:'Source'}}]}}}});
      const app=output=>({...stack('app','consumer'),parameters:{Source:{output}}});
      const vpc=app('net/VpcId');
      const inherited=stack('app','consumer');
      const steps={
        'switch target groups':[stack('lb','groups'),app('lb/Blue'),app('lb/Green')],
        'replace VPC':[stack('net','original'),vpc,stack('net','replacement'),vpc],
        'reuse output':[stack('net','original'),vpc,stack('net','original'),vpc],
        'inherit parameter':[stack('net','original'),vpc,stack('net','replacement'),inherited],
        'equal known values':[stack('lb','groups'),app('lb/Blue'),app('lb/Green')]
      }[scenario];
      const out=await exec(...steps.map(op=>[op]));
      const row=out.result.steps.at(-1).stacks[0];
      const changed=scenario==='switch target groups'||scenario==='replace VPC';
      assert.equal(row.verdict,changed?'INDETERMINATE':'PASS',out.stdout);
      assert.equal(row.changes[0].change,changed?'update':'none');
      assert.equal(row.findings.some(f=>f.action==='logs:PutRetentionPolicy' && f.decision==='explicitDeny'),changed);
    });
  }
});

// @verifies DI-019-01
test('unresolved names warn only for compatible claims in the same namespace',async t=>{
  const {file,exec}=setup(t,{GetParameters:({Names})=>({Parameters:Names.map(Name=>({Name,Value:'ignored'}))})});
  for(const [key,name] of [['known','v-logs'],['other','v-data'],['maybe','{{resolve:ssm:/prefix}}-logs'],
    ['prefix','v-{{resolve:ssm:/suffix}}'],['auto',undefined]])
    file(key,{Resources:{Log:logs(name)}});
  const runCase=async (...names)=>exec(...names.map((key,i)=>[stack('s'+i,key)]));
  for(const names of [['known','maybe'],['maybe','known'],['prefix','maybe'],['maybe','maybe']]){
    const out=await runCase(...names);
    const warnings=out.result.steps[1].stacks[0].findings.filter(f=>f.check==='name');
    assert.deepEqual(warnings.map(f=>f.severity),['warning'],out.stdout);
  }
  for(const names of [['maybe'],['other','maybe'],['auto','auto']]){
    const out=await runCase(...names);
    assert.ok(out.result.steps.every(step=>!step.stacks[0].findings.some(f=>f.check==='name')),out.stdout);
  }
  const same=await exec([stack('a','maybe'),stack('b','maybe')]);
  assert.deepEqual(same.result.steps[0].stacks.map(row=>row.findings.filter(f=>f.check==='name').length),[1,1]);
});

// @verifies DI-019-01
test('a known difference in a composite name rules out a collision',async t=>{
  const keys=['/properties/UserPoolId','/properties/GroupName'];
  const {file,exec}=setup(t,{DescribeType:{Schema:{...schema,primaryIdentifier:keys,createOnlyProperties:keys}}});
  for(const GroupName of ['admin','reader'])file(GroupName,{Resources:{Group:{Type:'AWS::Cognito::UserPoolGroup',
    Properties:{GroupName,UserPoolId:{Ref:'AWS::StackId'}}}}});
  for(const [key,expected] of [['admin','INDETERMINATE'],['reader','PASS']]){
    const out=await exec([stack('a','admin'),stack('b',key)]);
    assert.equal(out.result.verdict,expected,out.stdout);
  }
});

// @verifies DI-034-01
test('unresolved policy recipients affect only matching execution roles in later steps',async t=>{
  const {file,exec}=setup(t,{GetParameters:{Parameters:[{Name:'/role',Value:'ignored'}]}});
  file('consumer',{Resources:{Log:logs('daily')}});
  for(const [source,expected] of [['Cfn',1],['Other',0],['',1]]){
    const target=source?{'Fn::Join':['',[source,{Ref:'Recipient'}]]}:{Ref:'Recipient'};
    for(const Type of ['AWS::IAM::Policy','AWS::IAM::ManagedPolicy']){
      file('producer',{Parameters:{Recipient:{Type:'AWS::SSM::Parameter::Value<String>',Default:'/role'}},
        Resources:{Policy:{Type,Properties:{Roles:source?[target]:target,PolicyDocument:{
          Statement:[{Effect:'Deny',Action:'logs:*',Resource:'*'}]}}}}});
      const out=await exec([stack('base','producer')],[stack('app','consumer')]);
      const rows=out.result.steps[1].stacks[0].findings.filter(f=>f.severity==='warning');
      const repeated=await exec([stack("app","consumer")],[stack("base","producer")],[stack("app","consumer")]);
      assert.equal(repeated.result.steps[2].stacks[0].verdict,"PASS",repeated.stdout);
      assert.equal(rows.length,expected,out.stdout);
      if(expected)assert.equal(rows[0].causedByStep,1);
    }
  }
});

// @verifies DI-030-01
test('removing a grant with an unresolved recipient qualifies later steps',async t=>{
  const {file,plan,context}=setup(t);
  const Type='AWS::IAM::Policy';
  const template={Parameters:{Recipient:{Type:'AWS::SSM::Parameter::Value<String>',Default:'/role'}},
    Resources:{P:{Type,Properties:{Roles:[{Ref:'Recipient'}],PolicyName:'grant',PolicyDocument:identity}}}};
  const snapshot=file('state',{region:'us-east-1',account:'123456789012',absent_stacks:['app'],schemas:{[Type]:schema,[type]:schema},
    roles:{CfnDeploy:{arn:role,managed_policy_arns:[],policies:[{name:'grant',document:identity}]}},
    stacks:{base:{template,parameters:{Recipient:'/role'},resources:[{type:Type,logical_id:'P',physical_id:'grant'}]}}});
  file('consumer',{Resources:{Log:logs('daily')}});
  const out=await run(plan([{stack:'base',delete:true}],[stack('app','consumer')]),{snapshot},context);
  assert.ok(out.result.steps[1].stacks[0].findings.some(f=>f.severity==='warning' && f.causedByStep===1),out.stdout);
});

// @verifies DI-077-01
test('SAM invocation destinations retain unresolved parameter origins across queue replacement',async t=>{
  const {file,exec}=setup(t,{DescribeType:({TypeName})=>({Schema:TypeName==='AWS::SQS::Queue'?
    {...schema,createOnlyProperties:['/properties/FifoQueue']}:schema})});
  for(const FifoQueue of [false,true])file(String(FifoQueue),{Resources:{Q:{Type:'AWS::SQS::Queue',Properties:{FifoQueue}}},
    Outputs:{Destination:{Value:{'Fn::GetAtt':['Q','Arn']}}}});
  file('function',{Parameters:{Target:{Type:'String'}},Resources:{Job:{Type:'AWS::Serverless::Function',Properties:{
    InlineCode:'return 1',Runtime:'nodejs22.x',Handler:'index.run',Role:role,
    EventInvokeConfig:{DestinationConfig:{OnSuccess:{Type:'SQS',Destination:{Ref:'Target'}}}}}}}});
  const app={...stack('app','function'),parameters:{Target:{output:'source/Destination'}}};
  const out=await exec([stack('source','false')],[app],[stack('source','true')],[app]);
  assert.equal(out.result.steps[3].stacks[0].changes.find(c=>c.logicalId==='JobEventInvokeConfig').change,'update',out.stdout);
});

// @verifies DI-008-01 DI-077-01
test('a constraint on an unresolved output warns only in the consumer',async t=>{
  const {file,exec}=setup(t);
  file('producer',{Resources:{},Outputs:{Name:{Value:{Ref:'AWS::StackId'}}}});
  file('consumer',{Parameters:{Name:{Type:'String',AllowedValues:['blue']}},Resources:{}});
  const out=await exec([stack('a','producer')],[{...stack('b','consumer'),parameters:{Name:{output:'a/Name'}}}]);
  assert.equal(out.result.steps[0].verdict,'PASS');
  assert.deepEqual(out.result.steps[1].stacks[0].findings.map(f=>[f.check,f.severity]),[['parameter','warning']]);
});

// @verifies DI-066-01
test('a generated role receiving a policy does not affect an unrelated execution role',async t=>{
  const {file,exec}=setup(t);
  file('producer',{Resources:{Worker:{Type:'AWS::IAM::Role'},Grant:{Type:'AWS::IAM::Policy',
    Properties:{PolicyName:'grant',PolicyDocument:identity,Roles:[{Ref:'Worker'}]}}}});
  file('consumer',{Resources:{Log:logs('app')}});
  const out=await exec([stack('auth','producer')],[stack('app','consumer')]);
  assert.equal(out.result.steps[1].stacks[0].verdict,'PASS',out.stdout);
});

// @verifies DI-019-01
test('deployed names come from evaluated declarations and disappear after deletion',async t=>{
  const {file,plan,context}=setup(t);
  const Type='AWS::EC2::SecurityGroup';
  const group=(GroupName,VpcId='vpc-a')=>({Type,Properties:{GroupName,VpcId}});
  const template={Resources:{Old:group({'Fn::Sub':'${AWS::StackName}-sg'})}};
  const snapshot=file('state',{account:'123456789012',region:'us-east-1',absent_stacks:['new'],
    schemas:{[Type]:schema},roles:{CfnDeploy:{arn:role,managed_policy_arns:[],policies:[{name:'base',document:identity}]}},
    stacks:{orig:{status:'CREATE_COMPLETE',termination_protection:false,template,resources:[{logical_id:'Old',type:Type,physical_id:'sg-1'}]}}});
  file('create',{Resources:{New:group('orig-sg')}});
  for(const name of ['orig','new']){
    const out=await run(plan([stack(name,'create')]),{snapshot},context);
    assert.equal(out.result.verdict,'BLOCKED',out.stdout);
  }
  const out=await run(plan([{stack:'orig',delete:true}],[stack('new','create')]),{snapshot},context);
  assert.equal(out.result.verdict,'PASS',out.stdout);
});

// @verifies DI-019-01
test('group names are scoped by VPC, including unresolved VPC identifiers',async t=>{
  const {file,exec}=setup(t);
  for(const [key,VpcId] of [['one','vpc-a'],['two','vpc-b'],['unknown',{Ref:'AWS::StackId'}]])
    file(key,{Resources:{G:{Type:'AWS::EC2::SecurityGroup',Properties:{VpcId,GroupName:'shared'}}}});
  for(const [key,expected] of [['one','BLOCKED'],['two','PASS'],['unknown','INDETERMINATE']]){
    const out=await exec([stack('a','one'),stack('b',key)]);
    assert.equal(out.result.verdict,expected,out.stdout);
  }
});

// @verifies DI-030-01
test('a RolePolicy cannot target a role removed in the preceding step',async t=>{
  const {file,exec}=setup(t);
  file('worker',{Resources:{Worker:{Type:'AWS::IAM::Role',Properties:{RoleName:'Worker'}}}});
  file('policy',{Resources:{Rule:{Type:'AWS::IAM::RolePolicy',Properties:{RoleName:'Worker',PolicyName:'read',PolicyDocument:identity}}}});
  const out=await exec([stack('auth','worker')],[{stack:'auth',delete:true}],[stack('app','policy')]);
  assert.ok(out.result.steps[2].stacks[0].findings.some(f=>f.check==='reference'&&f.causedByStep===2),out.stdout);
});

// @verifies DI-019-01
test('regional and global DynamoDB tables share a name namespace',async t=>{
  const {file,exec}=setup(t);
  for(const name of ['Table','GlobalTable'])file(name,{Resources:{Data:{Type:'AWS::DynamoDB::'+name,Properties:{TableName:'same'}}}});
  const out=await exec([stack('a','Table'),stack('b','GlobalTable')]);
  assert.equal(out.result.verdict,'BLOCKED',out.stdout);
});

// @verifies DI-056-01
test('changes to globals apply to the corresponding unexpanded SAM type',async t=>{
  const {file,exec}=setup(t);
  for(const Name of ['first','second'])file(Name,{Globals:{Api:{Name}},Resources:{
    Api:{Type:'AWS::Serverless::Api'},Table:{Type:'AWS::Serverless::SimpleTable'}}});
  const out=await exec([stack('app','first')],[stack('app','second')]);
  assert.deepEqual(out.result.steps[1].stacks[0].changes.map(c=>c.change),['update','none']);
});

// @verifies DI-030-01
test('unresolved attachments are compared using the source field',async t=>{
  const {file,context,plan}=setup(t);
  for(const [Type,key] of [['AWS::IAM::Role','ManagedPolicyArns'],['AWS::IAM::ManagedPolicy','Roles']]){
    const template={Parameters:{Value:{Type:'AWS::SSM::Parameter::Value<String>',Default:'/id'}},Resources:{
      R:{Type,Properties:{[key]:[{'Fn::Join':['',['Other-',{Ref:'Value'}]]}],Description:'old'}}}};
    const fresh=structuredClone(template);
    fresh.Resources.R.Properties.Description='new';
    file('new',fresh);
    for(const same of [false,true]){
      const snapshot=file('state',{account:'123456789012',region:'us-east-1',ssm_parameters:['/id'],
        stacks:{app:{template,ssm_equal:{Value:same}}},schemas:{[Type]:{handlers:{update:{permissions:['iam:AttachRolePolicy','iam:DetachRolePolicy']}}}},
        roles:{CfnDeploy:{arn:role,managed_policy_arns:[],policies:[{name:'base',document:identity}]}}});
      const out=await run(plan([stack('app','new')]),{snapshot},context);
      assert.deepEqual(out.result.steps[0].stacks[0].findings.filter(f=>f.action).map(f=>f.necessity),
        same?[]:['POSSIBLE','POSSIBLE'],out.stdout);
    }
  }
});

// @verifies DI-025-01
test('parameter references discover dynamic SSM values',async t=>{
  const {file,exec}=setup(t,{GetParameters:{Parameters:[]}});
  file('app',{Parameters:{Value:{Type:'String',Default:'{{resolve:ssm:/gone:1}}'}},Resources:{Log:logs({Ref:'Value'})}});
  const out=await exec([stack('app','app')]);
  assert.ok(out.result.steps[0].stacks[0].findings.some(f=>f.message.includes('Missing parameter /gone')),out.stdout);
});

// @verifies DI-015-01
test('unresolved SSM keys need a matching ledger entry',async t=>{
  const {file,exec}=setup(t);
  file('source',{Resources:{},Outputs:{Key:{Value:{Ref:'AWS::StackId'}}}});
  file('consumer',{Parameters:{Key:{Type:'AWS::SSM::Parameter::Value<String>'}},Resources:{}});
  const out=await exec([stack('base','source')],[{...stack('app','consumer'),parameters:{Key:{output:'base/Key'}}}]);
  assert.equal(out.result.steps[1].verdict,'INDETERMINATE',out.stdout);
});

// @verifies DI-024-01
test('snapshot replay distinguishes confirmed absence from an uninspected stack',async t=>{
  const {file,context,plan}=setup(t);
  const out=file('snapshot');
  assert.equal((await snapshot(plan([stack('new')]),{out},context)).exitCode,0);
  assert.equal((await run(plan([stack('new')]),{snapshot:out},context)).exitCode,0);
  const result=await run(plan([stack('new')],[stack('later')]),{snapshot:out},context);
  assert.equal(result.exitCode,1);
  assert.match(result.stderr,/snapshot.*later/i);
});

// @verifies DI-019-01
test('an evaluated SAM child name is indexed by its deployed stack',async t=>{
  const {file,context,plan}=setup(t);
  const Type='AWS::Events::Rule';
  const template={Resources:{Job:{Type:'AWS::Serverless::Function',Properties:{Runtime:'nodejs22.x',
    Handler:'index.handler',InlineCode:'return 1',Events:{Tick:{Type:'Schedule',Properties:{
      Name:{'Fn::Sub':'${AWS::StackName}-tick'},Schedule:'rate(1 hour)'}}}}}}};
  const snapshot=file('state',{region:'us-east-1',account:'123456789012',absent_stacks:['new'],
    stacks:{app:{template,resources:[{type:Type,logical_id:'JobTick',physical_id:'legacy-id'}]}},
    schemas:{[Type]:schema},roles:{CfnDeploy:{arn:role,managed_policy_arns:[],policies:[{name:'base',document:identity}]}}});
  file('rule',{Resources:{Rule:{Type,Properties:{Name:'app-tick'}}}});
  const out=await run(plan([stack('new','rule')]),{snapshot},context);
  assert.equal(out.result.verdict,'BLOCKED',out.stdout);
});

// @verifies DI-019-01
test('API root GET conflicts with another root GET but not a new path',async t=>{
  const {file,plan,context}=setup(t);
  const api='AWS::ApiGateway::RestApi',method='AWS::ApiGateway::Method',path='AWS::ApiGateway::Resource';
  const RestApiId={Ref:'Api'},root={'Fn::GetAtt':['Api','RootResourceId']};
  const get=ResourceId=>({Type:method,Properties:{RestApiId,ResourceId,HttpMethod:'GET',AuthorizationType:'NONE'}});
  const template={Resources:{Api:{Type:api,Properties:{Name:'shop'}},Root:get(root)}};
  const keys=['RestApiId','ResourceId','HttpMethod'].map(k=>'/properties/'+k);
  const snapshot=file('state',{region:'us-east-1',account:'123456789012',
    schemas:{[api]:schema,[path]:schema,[method]:{...schema,primaryIdentifier:keys,createOnlyProperties:keys}},
    roles:{CfnDeploy:{arn:role,managed_policy_arns:[],policies:[{name:'base',document:identity}]}},
    stacks:{api:{status:'CREATE_COMPLETE',template,resources:[{type:api,logical_id:'Api',physical_id:'abc123'},{type:method,logical_id:'Root',physical_id:'root-get'}]}}});
  file('orders',{Resources:{...template.Resources,Orders:{Type:path,Properties:{RestApiId,ParentId:root,PathPart:'orders'}},OrdersGet:get({Ref:'Orders'})}});
  file('rename',{Resources:{Api:template.Resources.Api,NewRoot:get(root)}});
  const added=await run(plan([stack('api','orders')]),{snapshot},context);
  assert.equal(added.result.verdict,'PASS',added.stdout);
  const renamed=await run(plan([stack('api','rename')]),{snapshot},context);
  assert.ok(renamed.result.steps[0].stacks[0].findings.some(f=>f.check==='name' && f.severity!=='none'),renamed.stdout);
});

// @verifies DI-019-01
test('an observed bucket name wins over an unresolved parameter until deletion',async t=>{
  const {file,plan,context}=planned(t,'-data/B');
  const Type='AWS::S3::Bucket',bucket=BucketName=>({Type,Properties:{BucketName}});
  const template={Parameters:{P:{Type:'AWS::SSM::Parameter::Value<String>',Default:'/bucket'}},Resources:{B:bucket({Ref:'P'})}};
  const snapshot=file('state',{region:'us-east-1',account:'123456789012',absent_stacks:['logs'],schemas:{[Type]:schema},
    roles:{CfnDeploy:{arn:role,managed_policy_arns:[],policies:[{name:'base',document:identity}]}},
    stacks:{data:{status:'CREATE_COMPLETE',termination_protection:false,template,parameters:{P:'/bucket'},ssm_equal:{P:true},resources:[{type:Type,logical_id:'B',physical_id:'shop-data'}]}}});
  for(const [name,verdict] of [['shop-logs','PASS'],['shop-data','BLOCKED']]){
    file('bucket',{Resources:{New:bucket(name)}});
    const out=await run(plan([stack('logs','bucket')]),{snapshot},context);
    assert.equal(out.result.verdict,verdict,out.stdout);
  }
  const reuse=await run(plan([{stack:'data',delete:true}],[stack('logs','bucket')]),{snapshot},context);
  assert.equal(reuse.result.verdict,'PASS',reuse.stdout);
});

// @verifies DI-019-01
test('API method collisions by path',async suite=>{
  for(const HttpMethod of ['GET','OPTIONS'])await suite.test('API root and path methods are distinct in either deployment order: '+HttpMethod,async t=>{
    const {file,plan,context}=setup(t);
    const api='AWS::ApiGateway::RestApi',method='AWS::ApiGateway::Method',path='AWS::ApiGateway::Resource';
    const keys=['RestApiId','ResourceId','HttpMethod'].map(k=>'/properties/'+k);
    const schemas={[api]:schema,[path]:schema,[method]:{...schema,primaryIdentifier:keys,createOnlyProperties:keys}};
    const roles={CfnDeploy:{arn:role,managed_policy_arns:[],policies:[{name:'base',document:identity}]}};
    const root={'Fn::GetAtt':['Api','RootResourceId']},RestApiId={Ref:'Api'};
    const route=(ResourceId,api=RestApiId)=>({Type:method,Properties:{RestApiId:api,ResourceId,HttpMethod,AuthorizationType:'NONE'}});
    const Api={Type:api,Properties:{Name:'shop'}};
    const Orders={Type:path,Properties:{RestApiId,ParentId:root,PathPart:'orders'}};
    const Child=route({Ref:'Orders'});
    const resources=[{type:api,logical_id:'Api',physical_id:'abc123'},{type:path,logical_id:'Orders',physical_id:'r9x8'},
      {type:method,logical_id:'Child',physical_id:'orders-method'}];
    const env={region:'us-east-1',account:'123456789012',schemas,roles,
      stacks:{api:{status:'CREATE_COMPLETE',template:{Resources:{Api,Orders,Child}},resources}}};
    file('both',{Resources:{Api,Orders,Child,Root:route(root)}});
    const check=()=>run(plan([stack('api','both')]),{snapshot:file('state',env)},context);
    const reverse=await check();
    assert.equal(reverse.result.verdict,'PASS',reverse.stdout);
    env.stacks.other={template:{Resources:{Old:route('known-root','abc123')}},
      resources:[{type:method,logical_id:'Old',physical_id:'old-method'}]};
    const conflict=await check();
    assert.ok(conflict.result.steps[0].stacks[0].findings.some(f=>f.check==='name' && f.severity==='warning'),conflict.stdout);
    delete env.stacks.other;
    delete env.stacks.api;
    env.absent_stacks=['source','target'];
    file('source',{Resources:{Api},Outputs:{Root:{Value:root,Export:{Name:'ApiRoot'}}}});
    for(const viaOutput of [true,false]){
      const id=viaOutput?{Ref:'RootId'}:{'Fn::ImportValue':'ApiRoot'};
      const target=stack('target','target');
      if(viaOutput)target.parameters={RootId:{output:'source/Root'}};
      file('target',{Parameters:viaOutput?{RootId:{Type:'String'}}:{},Resources:{
        Orders:{Type:path,Properties:{RestApiId:'abc123',ParentId:id,PathPart:'orders'}},
        Root:route(id,'abc123'),Child:route({Ref:'Orders'},'abc123')}});
      const out=await run(plan([stack('source','source')],[target]),{snapshot:file('state',env)},context);
      assert.equal(out.result.verdict,'PASS',out.stdout);
    }
  });
});

// @verifies DI-019-01
test('two methods on the same generated path conflict across declarations and steps',async t=>{
  const method='AWS::ApiGateway::Method';
  const keys=['RestApiId','ResourceId','HttpMethod'].map(key=>'/properties/'+key);
  const {file,exec}=setup(t,{DescribeType:({TypeName})=>({Schema:TypeName===method?
    {...schema,primaryIdentifier:keys,createOnlyProperties:keys}:schema})});
  const RestApiId={Ref:'Api'},root={'Fn::GetAtt':['Api','RootResourceId']};
  const child=PathPart=>({Type:'AWS::ApiGateway::Resource',Properties:{RestApiId,ParentId:root,PathPart}});
  const route=ResourceId=>({Type:method,Properties:{RestApiId,ResourceId,HttpMethod:'GET'}});
  const base={Api:{Type:'AWS::ApiGateway::RestApi'},Orders:child('orders'),Items:child('items')};
  for(const target of [root,{Ref:'Orders'}]){
    const get=route(target);
    for(const [name,methods] of [['one',{A:get}],['two',{B:get}],['both',{A:get,B:get}],['distinct',{A:get,B:route({Ref:'Items'})}]])
      file(name,{Resources:{...base,...methods}});
    for(const steps of [['both'],['one','two'],['distinct']]){
      const out=await exec(...steps.map(name=>[stack('api',name)]));
      assert.equal(out.result.steps.at(-1).verdict,steps[0]==='distinct'?'PASS':'INDETERMINATE',out.stdout);
    }
  }
});

// @verifies DI-019-01
test('physical ARNs supply deployed names for collision checks and deletion',async t=>{
  const {file,plan,context}=planned(t,'-dep/X');
  for(const [Type,suffix] of [
    ['AWS::ElasticLoadBalancingV2::TargetGroup','elasticloadbalancing:us-east-1:123456789012:targetgroup/shop-main/50dc6c495c0c9188'],
    ['AWS::ElasticLoadBalancingV2::LoadBalancer','elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/shop-main/50dc6c495c0c9188'],
    ['AWS::SecretsManager::Secret','secretsmanager:us-east-1:123456789012:secret:shop-main-AbCdEf']
  ]){
    const resource=Name=>({Type,Properties:{Name}});
    const template={Parameters:{P:{Type:'AWS::SSM::Parameter::Value<String>',Default:'/n'}},Resources:{X:resource({Ref:'P'})}};
    file('old',template);
    const snapshot=file('state',{region:'us-east-1',account:'123456789012',absent_stacks:['new'],ssm_parameters:['/n'],schemas:{[Type]:schema},
      resource_checks:{[JSON.stringify(['list',Type+':shop-other','region'])]:{status:'absent'}},
      roles:{CfnDeploy:{arn:role,managed_policy_arns:[],policies:[{name:'base',document:identity}]}},
      stacks:{dep:{status:'CREATE_COMPLETE',termination_protection:false,template,parameters:{P:'/n'},ssm_equal:{P:true},resources:[{type:Type,logical_id:'X',physical_id:'arn:aws:'+suffix}]}}});
    for(const [name,expected] of [['shop-other','PASS'],['shop-main','BLOCKED']]){
      file('create',{Resources:{Y:resource(name)}});
      const out=await run(plan([stack('dep','old')],[stack('new','create')]),{snapshot},context);
      assert.equal(out.result.verdict,expected,Type+out.stdout);
    }
    const reuse=await run(plan([{stack:'dep',delete:true}],[stack('new','create')]),{snapshot},context);
    assert.equal(reuse.result.verdict,'PASS',reuse.stdout);
  }
});

// @verifies DI-002-01 DI-023-01
test('stack status and termination protection use the existing stack description',async t=>{
  const desc={StackId:'arn:aws:cloudformation:us-east-1:123456789012:stack/app/id'};
  const {file,exec,calls,context,plan}=setup(t,{DescribeStacks:{Stacks:[desc]},
    GetTemplate:{TemplateBody:{Resources:{}}},ListStackResources:{}});
  const update=[stack('app')],remove=[{stack:'app',delete:true}];
  for(const [status,expected] of [['ROLLBACK_COMPLETE','BLOCKED'],['ROLLBACK_FAILED','BLOCKED'],
    ['DELETE_FAILED','BLOCKED'],['UPDATE_ROLLBACK_FAILED','BLOCKED'],['IMPORT_ROLLBACK_FAILED','BLOCKED'],
    ['UPDATE_IN_PROGRESS','INDETERMINATE'],['CREATE_FAILED','INDETERMINATE'],['UPDATE_FAILED','INDETERMINATE'],
    ['UPDATE_ROLLBACK_COMPLETE','PASS'],['CREATE_COMPLETE','PASS']]){
    desc.StackStatus=status;
    calls.length=0;
    const out=await exec(update,update);
    assert.equal(out.result.steps[0].verdict,expected,status+out.stdout);
    assert.equal(out.result.steps[1].stacks[0].verdict,'PASS',out.stdout);
    assert.equal(calls.filter(c=>c.name==='DescribeStacks').length,1);
  }
  desc.EnableTerminationProtection=true;
  const protectedUpdate=await exec(update,remove);
  assert.deepEqual(protectedUpdate.result.steps.map(s=>s.verdict),['PASS','BLOCKED']);
  const args=plan(remove),path=file('snapshot');
  await snapshot(args,{out:path},context);
  const replay=await run(args,{snapshot:path},context);
  assert.equal(replay.result.verdict,'BLOCKED',replay.stdout);
  desc.EnableTerminationProtection=false;
  assert.equal((await exec(remove)).result.verdict,'PASS');
});

// @verifies DI-029-01 DI-077-01
test('a scoped role can target a recorded subnet or a named rule, but a new subnet ID is unknown',async t=>{
  const ec2='AWS::EC2::Subnet',events='AWS::Events::Rule';
  const id='subnet-0123456789abcdef0',subnet='arn:aws:ec2:us-east-1:123456789012:subnet/'+id;
  const rule='arn:aws:events:us-east-1:123456789012:rule/nightly';
  const targets=[subnet,rule,'arn:aws:ec2:us-east-1:123456789012:vpc/vpc-1'];
  const network=MapPublicIpOnLaunch=>({Type:ec2,Properties:{VpcId:'vpc-1',MapPublicIpOnLaunch}});
  const {file,exec}=setup(t,{
    DescribeStacks:({StackName})=>{
      if(StackName!=='live')throw Error('Stack does not exist');
      return {Stacks:[{StackId:'arn:aws:cloudformation:us-east-1:123456789012:stack/live/id'}]};
    },
    GetTemplate:{TemplateBody:{Resources:{Subnet:network(false)}}},
    ListStackResources:{StackResourceSummaries:[{LogicalResourceId:'Subnet',ResourceType:ec2,PhysicalResourceId:id}]},
    DescribeType:({TypeName})=>({Schema:TypeName===ec2?{
      primaryIdentifier:['/properties/SubnetId'],readOnlyProperties:['/properties/SubnetId'],
      handlers:{create:{permissions:['ec2:CreateSubnet']},update:{permissions:['ec2:ModifySubnetAttribute']}}
    }:{primaryIdentifier:['/properties/Arn'],readOnlyProperties:['/properties/Arn'],
      createOnlyProperties:['/properties/Name'],handlers:{create:{permissions:['events:PutRule']}}}}),
    GetRolePolicy:{PolicyDocument:encodeURIComponent(JSON.stringify({Statement:[{Effect:'Allow',Action:'*',Resource:targets}]}))},
    SimulateCustomPolicy:req=>recorded(req,!req.ContextEntries||targets.some(pattern=>iamPattern(pattern,req.ResourceArns[0]))?'allowed':'implicitDeny')
  });
  file('network',{Resources:{Subnet:network(true)}});
  file('rule',{Resources:{Nightly:{Type:events,Properties:{Name:'nightly',ScheduleExpression:'rate(1 day)'}}}});
  const out=await exec([stack('live','network'),stack('schedule','rule')],[stack('fresh','network')]);
  assert.deepEqual(out.result.steps.map(s=>s.verdict),['PASS','INDETERMINATE'],out.stdout);
  const resources=out.result.steps.flatMap(s=>s.stacks.flatMap(x=>x.findings.filter(f=>f.action).map(f=>f.resource)));
  assert.deepEqual(resources,[subnet,rule,subnet.replace(id,'*'),subnet.replace('subnet/'+id,'vpc/vpc-1')]);
});
// @verifies DI-029-01 DI-077-01
test('custom bus rules and regional table replicas use the scoped resource',async t=>{
  for(const [Type,Properties,action,scope,pass] of [
    ['AWS::Events::Rule',{Name:'r1',EventBusName:'bus1'},'events:PutRule','rule/r',false],
    ['AWS::Events::Rule',{Name:'r1',EventBusName:'bus1'},'events:PutRule','rule/bus1/r',true],
    ['AWS::DynamoDB::GlobalTable',{TableName:'t1'},'dynamodb:CreateTable','table/',true]
  ]){
    const prefix='arn:aws:'+action.split(':')[0]+':us-east-1:123456789012:'+scope;
    const {file,exec}=setup(t,{
      DescribeType:{Schema:{handlers:{create:{permissions:[action]}}}},
      GetRolePolicy:{PolicyDocument:encodeURIComponent(JSON.stringify({Statement:[{Effect:'Allow',Action:'*',Resource:prefix+'*'}]}))},
      SimulateCustomPolicy:req=>recorded(req,!req.ContextEntries||req.ResourceArns[0].startsWith(prefix)?'allowed':'implicitDeny')
    });
    file('unit',{Resources:{Unit:{Type,Properties}}});
    const out=await exec([stack('app','unit')]);
    assert.equal(out.result.verdict==='PASS',pass,out.stdout);
  }
});

// @verifies DI-029-01 DI-077-01
test('a scoped role can target a recorded instance or a named rule, but a new instance ID is unknown',async t=>{
  const ec2='AWS::EC2::Instance',events='AWS::Events::Rule';
  const id='i-0123456789abcdef0',instance='arn:aws:ec2:us-east-1:123456789012:instance/'+id;
  const rule='arn:aws:events:us-east-1:123456789012:rule/nightly';
  const targets=[instance,rule];
  const server=InstanceType=>({Type:ec2,Properties:{ImageId:'ami-abc',InstanceType}});
  const {file,exec}=setup(t,{
    DescribeStacks:({StackName})=>{
      if(StackName!=='live')throw Error('Stack does not exist');
      return {Stacks:[{StackId:'arn:aws:cloudformation:us-east-1:123456789012:stack/live/id'}]};
    },
    GetTemplate:{TemplateBody:{Resources:{Server:server('t3.small')}}},
    ListStackResources:{StackResourceSummaries:[{LogicalResourceId:'Server',ResourceType:ec2,PhysicalResourceId:id}]},
    DescribeType:({TypeName})=>({Schema:TypeName===ec2?{
      primaryIdentifier:['/properties/InstanceId'],readOnlyProperties:['/properties/InstanceId'],
      handlers:{create:{permissions:['ec2:RunInstances']},update:{permissions:['ec2:ModifyInstanceAttribute']}}
    }:{primaryIdentifier:['/properties/Arn'],readOnlyProperties:['/properties/Arn'],
      createOnlyProperties:['/properties/Name'],handlers:{create:{permissions:['events:PutRule']}}}}),
    GetRolePolicy:{PolicyDocument:encodeURIComponent(JSON.stringify({Statement:[{Effect:'Allow',Action:'*',Resource:targets}]}))},
    SimulateCustomPolicy:req=>recorded(req,!req.ContextEntries||targets.some(pattern=>iamPattern(pattern,req.ResourceArns[0]))?'allowed':'implicitDeny')
  });
  file('server',{Resources:{Server:server('t3.medium')}});
  file('rule',{Resources:{Nightly:{Type:events,Properties:{Name:'nightly',ScheduleExpression:'rate(1 day)'}}}});
  const out=await exec([stack('live','server'),stack('schedule','rule')],[stack('fresh','server')]);
  assert.deepEqual(out.result.steps.map(s=>s.verdict),['PASS','INDETERMINATE'],out.stdout);
  const resources=out.result.steps.flatMap(s=>s.stacks.flatMap(x=>x.findings.filter(f=>f.action).map(f=>f.resource)));
  const prefix='arn:aws:ec2:us-east-1:123456789012:';
  assert.deepEqual(resources,[instance,rule,instance.replace(id,'*'),prefix+'subnet/*',
    'arn:aws:ec2:us-east-1::image/ami-abc',prefix+'security-group/*',prefix+'network-interface/*',prefix+'volume/*']);
});

// @verifies DI-013-01 DI-091-01
test('property twins distinguish ASCII matches from ambiguous replacements',async t=>{
  const {file,exec,responses}=setup(t,{DescribeStacks:{Stacks:[{StackStatus:'CREATE_COMPLETE'}]}});
  const split=(text,sep)=>({'Fn::Split':[sep,text]});
  const select=(text,sep)=>({'Fn::Select':[0,split(text,sep)]});
  const encode=text=>({'Fn::Base64':text});
  const expressions={split,select,encode,sub:text=>encode({'Fn::Sub':text+' ${AWS::Region}'})};
  for(const [name,expr] of Object.entries(expressions))for(const fixed of [true,false]){
    const Type='AWS::AutoScaling::LaunchConfiguration';
    const make=(text,sep)=>({Resources:{X:{Type,Properties:{UserData:expr(text,sep)}}}});
    responses.DescribeType={Schema:{...schema,createOnlyProperties:fixed?['/properties/UserData']:[]}};
    responses.ListStackResources={StackResourceSummaries:[{LogicalResourceId:'X',ResourceType:Type,PhysicalResourceId:'old'}]};
    const cases=[['a?b','?','a?b','?'],['本番,b',',','本番,b',','],['本番,b',',','検証,b',',']];
    if(expr===split||expr===select)cases.push(['a、b','、','a、b','、'],['a、b','、','a、b','?']);
    for(const [old,sep,next,delimiter] of cases){
      const ascii=text=>text.replace('本番','aa').replace('検証','bb').replaceAll('、','|');
      responses.GetTemplate={TemplateBody:make(ascii(old),ascii(sep))};
      file('next',make(ascii(next),ascii(delimiter)));
      const control=await exec([stack('live','next')]);
      const expected=control.result.steps[0].stacks[0].changes[0].change;
      assert.equal(expected,old===next&&sep===delimiter?'none':fixed?'replace':'update');
      const current=JSON.stringify(make(old,sep)).replace(/[^\x00-\x7f]/gu,'?');
      responses.GetTemplate={TemplateBody:JSON.parse(current)};
      file('next',make(next,delimiter));
      const out=await exec([stack('live','next')]);
      const row=out.result.steps[0].stacks[0];
      const ambiguous=old!=='a?b';
      const label=[name,fixed,old,sep,next,delimiter].join(' ');
      assert.equal(row.changes[0].change,'none',label);
      assert.equal(out.exitCode,Number(fixed&&ambiguous),label);
      assert.equal(out.result.unchecked.length,Number(ambiguous)+Number(fixed&&ambiguous),label);
      assert.equal(out.result.unchecked.some(item=>item.includes("possible replace X")),fixed&&ambiguous,label);
      assert.equal(row.findings.some(f=>f.severity==='warning'&&f.message.includes('GetTemplate text loss may hide a replacement')),fixed&&ambiguous,label);
    }
  }
});

// @verifies DI-091-01 DI-094-01
test('a lossy DBName replacement warns even when data loss is accepted',async t=>{
  const Type='AWS::RDS::DBInstance';
  const db=text=>({Resources:{DB:{Type,Properties:{DBName:{'Fn::Select':[0,{'Fn::Split':[',',text+',b']}]}}}}});
  const {file,context}=setup(t,{
    DescribeStacks:{Stacks:[{StackStatus:'CREATE_COMPLETE'}]},
    GetTemplate:{TemplateBody:db('??')},DescribeType:{Schema:{...schema,createOnlyProperties:['/properties/DBName']}},
    ListStackResources:{StackResourceSummaries:[{LogicalResourceId:'DB',ResourceType:Type,PhysicalResourceId:'old'}]}
  });
  file('next',db('検証'));
  for(const accepted of [false,true]){
    const acceptedDataLoss=accepted?[{stack:'live',resource:'DB',change:'replace',reason:'Planned'}]:[];
    const out=await run({plan:file('plan',{role,acceptedDataLoss,steps:[{stacks:[stack('live','next')]}]})},{},context);
    assert.equal(out.exitCode,1,out.stdout);
    const {findings}=out.result.steps[0].stacks[0];
    assert.ok(findings.some(f=>f.check==='template'&&f.severity==='warning'&&f.message.includes('may hide a replacement')));
    assert.equal(findings.find(f=>f.check==='data').severity,accepted?'none':'warning');
  }
});

// @verifies DI-013-01 DI-028-01 DI-033-01 DI-091-01
test('GetTemplate text loss is unchecked only for deployed state',async t=>{
  const template=Description=>({Resources:{Log:{...logs('name'),Properties:{LogGroupName:'name',Description,RetentionInDays:7}}}});
  const {file,exec,responses,plan,context}=setup(t,{
    DescribeStacks:{Stacks:[{StackStatus:'CREATE_COMPLETE',StackId:'arn:aws:cloudformation:us-east-1:123456789012:stack/live/id'}]},
    GetTemplate:{TemplateBody:template('a??')},ListStackResources:{StackResourceSummaries:[{LogicalResourceId:'Log',ResourceType:type,PhysicalResourceId:'name'}]}
  });
  file('new',template('a\u65e5\u672c'));
  const check=async()=> (await exec([stack('live','new')])).result.verdict;
  assert.equal(await check(),'PASS');
  responses.SimulateCustomPolicy=r=>recorded(r,r.ContextEntries?'implicitDeny':'allowed');
  assert.equal(await check(),'INDETERMINATE');
  const args=plan([stack('live','new')]);
  const out=file('snapshot');
  assert.equal((await snapshot(args,{out},context)).exitCode,0);
  const replay=await run(args,{snapshot:out},context);
  assert.deepEqual(replay.result.unchecked,['live/Log: cannot compare non-ASCII text; GetTemplate returns "?"']);
  assert.equal(replay.result.verdict,'INDETERMINATE');
  const row=replay.result.steps[0].stacks[0];
  assert.deepEqual(row.changes,[{logicalId:'Log',type,change:'none',handlers:[]}]);
  assert.ok(row.findings.some(f=>f.severity==='warning'&&f.message.includes('may hide an update')),replay.stdout);
  file('later',template('a文字'));
  const staged=await exec([stack('live','new')],[stack('live','later')]);
  assert.equal(staged.result.steps[1].stacks[0].changes[0].change,'update');
  assert.deepEqual(staged.result.unchecked,replay.result.unchecked);
  const changed=template('b\u65e5\u672c');
  file('new',changed);
  const {result}=await exec([stack('live','new')]);
  assert.equal(result.steps[0].stacks[0].changes[0].change,'update');
  assert.equal(result.verdict,'INDETERMINATE');
  changed.Resources.Log.Properties.RetentionInDays=14;
  file('new',changed);
  assert.equal(await check(),'INDETERMINATE');
  responses.SimulateCustomPolicy=r=>recorded(r,r.ContextEntries?'explicitDeny':'allowed');
  assert.equal(await check(),'BLOCKED');
});

// @verifies DI-082-01
const nestedType='AWS::CloudFormation::Stack';
const nested=(TemplateURL,Parameters={})=>({Type:nestedType,Properties:{TemplateURL,Parameters}});
const get=(id,key)=>({'Fn::GetAtt':[id,'Outputs.'+key]});
const handlers=(prefix,name)=>({handlers:Object.fromEntries(['create','update','delete'].map(op=>
  [op,{permissions:[prefix+':'+op[0].toUpperCase()+op.slice(1)+name]}]))});
const nestedSchemas=({TypeName})=>({Schema:TypeName===nestedType?handlers('cloudformation','Stack'):schema});

// @verifies DI-082-01
test('propagate nested and sibling outputs through the next step and delete both levels',async t=>{
  const {file,exec}=planned(t,'-demo/Colour -demo/A/Leaf/Logs',{DescribeType:nestedSchemas});
  const param={Parameters:{Name:{Type:'String',AllowedValues:['blue']}}};
  file('leaf',{...param,Resources:{Logs:logs({Ref:'Name'})},Outputs:{Name:{Value:{Ref:'Name'}}}});
  file('inner',{...param,Resources:{Leaf:nested('leaf',{Name:{Ref:'Name'}})},Outputs:{Out:{Value:get('Leaf','Name')}}});
  file('reader',{...param,Resources:{},Outputs:{Copy:{Value:{Ref:'Name'}}}});
  file('parent',{Parameters:{Path:{Type:'String'}},Resources:{
    B:nested('reader',{Name:get('A','Out')}),A:nested({Ref:'Path'},{Name:{Ref:'Colour'}}),
    Colour:logs('blue-source')},Outputs:{Result:{Value:get('B','Copy')}}});
  const parent={...stack('demo','parent'),parameters:{Path:'inner'}};
  const source=read(file('parent'));
  source.Resources.A.Properties.Parameters.Name={'Fn::Select':[0,{'Fn::Split':['-',{Ref:'Colour'}]}]};
  file('parent',source);
  const {result}=await exec([parent],[{...stack('consumer','reader'),parameters:{Name:{output:'demo/Result'}}}],[stack('demo')]);
  assert.equal(result.verdict,'PASS',JSON.stringify(result.steps.flatMap(s=>s.stacks.flatMap(r=>r.findings.filter(f=>f.severity!=='none')))));
  assert.deepEqual(result.steps[0].stacks.map(r=>r.stack).sort(),['demo','demo/A','demo/A/Leaf','demo/B']);
  assert.ok(result.steps[0].stacks.every(r=>r.role===role));
  assert.equal(result.steps[2].stacks.find(r=>r.stack==='demo/A/Leaf').changes[0].change,'delete');
});

// @verifies DI-082-01
test('distinguish invalid child parameters, missing outputs and remote URLs',async t=>{
  const {file,exec}=setup(t,{DescribeType:nestedSchemas});
  file('leaf',{Parameters:{Name:{Type:'String'}},Resources:{}});
  file('root',{Resources:{A:nested('leaf')},Outputs:{Oops:{Value:get('A','Missing')}}});
  const rows=(await exec([stack('demo','root')])).result.steps[0].stacks;
  assert.ok(rows[0].findings.some(f=>f.severity==='error'&&f.message.includes('Missing output')));
  assert.ok(rows[1].findings.some(f=>f.severity==='error'&&f.message.includes('Missing parameter')));
  file('root',{Resources:{A:nested('https://example.org/template.yaml')}});
  assert.equal((await exec([stack('demo','root')])).result.verdict,'INDETERMINATE');
});

// @verifies DI-082-01
test('isolate identical child IDs across parents and respect retention on deletion',async t=>{
  const {file,exec}=setup(t,{DescribeType:nestedSchemas});
  file('root',{Resources:{C:nested('empty')}});
  file('keep',{Resources:{C:{...nested('empty'),DeletionPolicy:'Retain'}}});
  const {result}=await exec([stack('a','root'),stack('ab','keep')],[stack('a','root'),stack('ab','keep')],
    [{stack:'a',delete:true},{stack:'ab',delete:true}]);
  assert.deepEqual(result.steps[1].stacks.map(r=>r.stack),['a','a/C','ab','ab/C']);
  assert.ok(result.steps[1].stacks.every(r=>r.operation==='UPDATE'&&r.changes.every(c=>c.change==='none')));
  assert.deepEqual(result.steps[2].stacks.map(r=>r.stack),['a','a/C','ab']);
});

// @verifies DI-082-01
test('capture a child by ARN, ignore URL-only changes and report denied updates',async t=>{
  const arn='arn:aws:cloudformation:us-east-1:123456789012:stack/root-C-xyz/id';
  const old={Parameters:{P:{Type:'String'}},Resources:{Logs:logs({Ref:'P'})}};
  const {file,context,plan,calls,responses}=setup(t,{
    DescribeType:nestedSchemas,
    DescribeStacks:({StackName})=>({Stacks:[StackName===arn?{StackId:arn,RoleARN:role+'Old',Parameters:[{ParameterKey:'P',ParameterValue:'old'}]}:{StackId:arn.replace('root-C-xyz','root')}]}),
    GetTemplate:({StackName})=>({TemplateBody:StackName===arn?old:{Resources:{C:nested('https://example.org/old',{P:'old'})}}}),
    ListStackResources:({StackName})=>({StackResourceSummaries:StackName===arn?
      [{LogicalResourceId:'Logs',ResourceType:type,PhysicalResourceId:'old'}]:
      [{LogicalResourceId:'C',ResourceType:nestedType,PhysicalResourceId:arn}]})
  });
  file('child',old);
  file('root',{Resources:{C:nested('child',{P:'old'})}});
  const args=plan([stack('root','root')]),out=file('snapshot');
  await snapshot(args,{out},context);
  assert.equal(read(out).stacks['root/C'].parameters.P,'old');
  calls.length=0;
  const replay=async()=> (await run(args,{snapshot:out},context)).result.steps[0].stacks;
  const rows=await replay();
  assert.equal(rows.length,2);
  assert.ok(rows.every(r=>r.role===(r.stack==='root'?role:role+'Old')&&r.changes.every(c=>c.change==='none')),JSON.stringify(rows));
  assert.equal(calls.length,0);
  file('grand',{Resources:{}});
  file('child',{...old,Resources:{...old.Resources,Grand:nested('grand')}});
  const added=await replay();
  assert.ok(added.some(r=>r.stack==='root/C/Grand' && r.operation==='CREATE'),JSON.stringify(added));
  file('child',{...old,Resources:{Logs:logs('new')}});
  responses.SimulateCustomPolicy=input=>recorded(input,input.ResourceArns[0]===arn?'explicitDeny':'allowed');
  const changed=await replay();
  assert.ok(changed[0].findings.some(f=>f.action==='cloudformation:UpdateStack'&&f.resource===arn&&f.severity==='error'),JSON.stringify(changed));
  file('root',{Resources:{C:nested('child')}});
  assert.ok((await replay())[1].findings.some(f=>f.message.includes('Missing parameter P')));
});

// @verifies DI-082-01
test('expand LanguageExtensions before SAM in a child with a URL and gradual deployment',async t=>{
  const {file,exec,responses}=setup(t,{
    DescribeType:({TypeName})=>TypeName===nestedType?nestedSchemas({TypeName}):
      {Schema:handlers(TypeName.split('::')[1].toLowerCase(),TypeName.split('::')[2])},
    GetRole:({RoleName})=>({Role:{Arn:role.replace('CfnDeploy',RoleName),
      AssumeRolePolicyDocument:{Statement:[{Effect:'Allow',Action:'sts:AssumeRole',Principal:{Service:['lambda.amazonaws.com','cloudformation.amazonaws.com']}}]}}})
  });
  const each=(key,fragment)=>[key,{Ref:'Names'},fragment];
  file('sam',{Transform:['AWS::LanguageExtensions','AWS::Serverless-2016-10-31'],
    Parameters:{Names:{Type:'CommaDelimitedList'}},
    Conditions:{'Fn::ForEach::Flags':each('N',{'Use${N}':{'Fn::Equals':[{'Fn::Length':{Ref:'Names'}},1]}})},
    Resources:{'Fn::ForEach::Functions':each('N',{'Job${N}':{
      Type:'AWS::Serverless::Function',Condition:'Use${N}',DeletionPolicy:{'Fn::If':['Use${N}','Delete','Retain']},
      UpdateReplacePolicy:{'Fn::FindInMap':['M','A','Policy',{DefaultValue:'Retain'}]},
      Properties:{FunctionName:'blue-job',Runtime:'nodejs22.x',Handler:'index.run',InlineCode:'return 1',Role:role+'App',
        AutoPublishAlias:'live',FunctionUrlConfig:{AuthType:'NONE'},DeploymentPreference:{Type:'AllAtOnce'},
        Environment:{Variables:{'Fn::ForEach::Keys':['K',['A','B'],{'Var${K}':{'Fn::ToJsonString':{name:'${N}'}}}]}}}
    }})},Mappings:{M:{A:{Other:'x'}}},
    Outputs:{'Fn::ForEach::Results':each('N',{'Out${N}':{Value:'${N}'}})}});
  file('parent',{Resources:{C:nested('sam',{Names:'Blue'})},Outputs:{Color:{Value:get('C','OutBlue')}}});
  const input=[{...stack('root','parent'),capabilities:['CAPABILITY_AUTO_EXPAND','CAPABILITY_NAMED_IAM']}];
  const {result}=await exec(input);
  const rows=result.steps[0].stacks;
  assert.equal(result.verdict,'PASS',JSON.stringify(rows.flatMap(r=>r.findings.filter(f=>f.severity!=='none'))));
  for(const id of ['JobBlueUrl','JobBlueDeploymentGroup','JobBlueURLInvokeAllowPublicAccess'])
    assert.ok(rows[1].changes.some(c=>c.logicalId===id));
  responses.SimulateCustomPolicy=input=>({EvaluationResults:input.ActionNames.map(EvalActionName=>({
    EvalActionName,EvalDecision:input.ContextEntries&&EvalActionName==='lambda:CreateFunction'?'implicitDeny':'allowed'}))});
  const denied=await exec(input);
  assert.ok(denied.result.steps[0].stacks[1].findings.some(f=>f.action==='lambda:CreateFunction'&&f.severity==='error'),JSON.stringify(denied.result.steps[0].stacks[1].findings.filter(f=>f.action==='lambda:CreateFunction')));
});

// @verifies DI-082-01
test('warn about unresolved loops and sibling imports',async t=>{
  const {file,exec}=setup(t,{DescribeType:nestedSchemas});
  file('loop',{Transform:'AWS::LanguageExtensions',Resources:{'Fn::ForEach::Loop':['K',{Ref:'Unknown'},{'X${K}':logs('x')}]}});
  assert.equal((await exec([stack('root','loop')])).result.verdict,'INDETERMINATE');
  file('a',{Resources:{},Outputs:{Color:{Value:'blue',Export:{Name:'Shared'}}}});
  file('b',{Resources:{Log:logs({'Fn::ImportValue':'Shared'})}});
  file('root',{Resources:{A:nested('a'),B:{...nested('b'),DependsOn:'A'}}});
  const {result}=await exec([stack('root','root')]);
  assert.equal(result.verdict,'INDETERMINATE');
  assert.equal(result.summary.error,0);
});

// @verifies DI-082-01
test('delete inactive children and propagate output-only changes',async t=>{
  const {file,exec}=planned(t,'-parent/Child/Log',{DescribeType:nestedSchemas});
  for(const Value of ['old','new']) file(Value,{Resources:{Log:logs('same')},Outputs:{Key:{Value}}});
  for(const path of ['old','new','off']) file(path+'Parent',{Conditions:{Active:path!=='off'},
    Resources:{Child:{...nested(path),Condition:'Active'}}});
  const {result}=await exec(...['old','new','off'].map(path=>[stack('parent',path+'Parent')]));
  assert.equal(result.verdict,'PASS');
  assert.equal(result.steps[1].stacks[0].changes[0].change,'update');
  assert.equal(result.steps[2].stacks[1].changes[0].change,'delete');
  for(const [i,action] of ['CreateStack','UpdateStack','DeleteStack'].entries())
    assert.ok(result.steps[i].stacks[0].findings.some(f=>f.action==='cloudformation:'+action));
});

// @verifies DI-082-01
test('evaluate child resources using the explicit execution role',async t=>{
  const {file,exec}=setup(t,{DescribeType:nestedSchemas,
    GetRolePolicy:({RoleName})=>({PolicyDocument:{Statement:[{...identity.Statement[0],Sid:RoleName}]}}),
    SimulateCustomPolicy:r=>recorded(r,r.PolicyInputList.some(p=>p.includes('ChildRole'))?'explicitDeny':'allowed')
  });
  const C=nested('child');
  C.Properties.RoleARN=role+'ChildRole';
  file('parent',{Resources:{C}});
  file('child',{Resources:{Logs:logs('blue')}});
  const {result}=await exec([stack('demo','parent')]);
  const child=result.steps[0].stacks[1];
  assert.equal(child.role,C.Properties.RoleARN);
  assert.ok(child.findings.some(f=>f.action==='logs:CreateLogGroup'&&f.severity==='error'),JSON.stringify(child));
});

// @verifies DI-082-01
test('accept a present output with an unknown value but warn for an unreadable child',async t=>{
  const {file,exec}=setup(t,{DescribeType:nestedSchemas});
  file('child',{Resources:{Log:logs('named')},Outputs:{Value:{Value:{'Fn::GetAtt':['Log','UnknownValue']}}}});
  for(const path of ['child','https://example.org/child']){
    file('parent',{Resources:{C:nested(path)},Outputs:{Copy:{Value:get('C','Value')}}});
    const {result}=await exec([stack('demo','parent')]);
    const warnings=result.steps[0].stacks[0].findings.filter(f=>f.message.includes('Unresolved output'));
    assert.equal(warnings.length,path==='child'?0:1);
  }
});

// @verifies DI-082-01
test('share role existence within a nested operation and isolate independent stacks',async t=>{
  const {file,exec}=setup(t,{DescribeType:nestedSchemas,GetRole:({RoleName})=>{
    if(RoleName==='CfnDeploy')return {Role:{Arn:role}};
    throw Object.assign(Error('missing'),{name:'NoSuchEntity'});
  }});
  const provider={Type:'AWS::IAM::Role',Properties:{RoleName:'Shared',AssumeRolePolicyDocument:{Statement:[]}}};
  const ref=role.replace('CfnDeploy','Shared');
  file('provider',{Resources:{Provider:provider}});
  file('child',{Resources:{Use:{Type:type,Properties:{LogGroupName:'child',Role:ref}}}});
  for(const mode of ['parent','sibling','independent']){
    const resources={C:nested('child')};
    if(mode==='parent')resources.Provider=provider;
    if(mode==='sibling')resources.S=nested('provider');
    file('parent',{Resources:resources});
    const ops=[stack('demo','parent')];
    if(mode==='independent')ops.push(stack('other','provider'));
    const {result}=await exec(ops);
    const child=result.steps[0].stacks.find(r=>r.stack==='demo/C');
    assert.equal(child.findings.some(f=>f.message.includes('Missing role')),mode==='independent',JSON.stringify(child));
  }
  const C=nested('child');
  C.Properties.RoleARN={'Fn::GetAtt':['Provider','Arn']};
  file('parent',{Resources:{Provider:provider,C}});
  const {result}=await exec([stack('demo','parent')]);
  assert.ok(result.steps[0].stacks[1].findings.some(f=>f.severity==='warning'&&f.message.includes('Execution role unavailable')),JSON.stringify(result));
});

// @verifies DI-082-01
test('resolve sibling outputs through a parent resource and reject indirect cycles',async t=>{
  const {file,exec}=setup(t,{DescribeType:nestedSchemas});
  file('a',{Resources:{},Outputs:{Name:{Value:'blue'}}});
  file('b',{Parameters:{Name:{Type:'String',AllowedValues:['blue']}},Resources:{}});
  const resources={B:nested('b',{Name:{Ref:'Bridge'}}),Bridge:logs(get('A','Name')),A:nested('a')};
  file('parent',{Resources:resources});
  const runParent=async()=> (await exec([stack('demo','parent')])).result;
  const result=await runParent();
  assert.equal(result.verdict,'PASS',JSON.stringify(result));
  resources.A.Properties.Parameters={Name:get('B','Out')};
  file('parent',{Resources:resources});
  assert.ok((await runParent()).steps[0].stacks[0].findings.some(f=>f.message.includes('Circular nested')));
});

// @verifies DI-082-01
test('keep the same logical child key in snapshots and every projected step',async t=>{
  const arn='arn:aws:cloudformation:us-east-1:123456789012:stack/root-C-abc/id';
  const {file,context,plan}=setup(t,{
    DescribeType:nestedSchemas,
    DescribeStacks:({StackName})=>({Stacks:[{StackId:StackName===arn?arn:arn.replace('root-C-abc','root')}]}),
    GetTemplate:({StackName})=>({TemplateBody:{Resources:StackName===arn?{}:{C:nested('empty')}}}),
    ListStackResources:({StackName})=>({StackResourceSummaries:StackName===arn?[]:
      [{LogicalResourceId:'C',ResourceType:nestedType,PhysicalResourceId:arn}]})
  });
  file('parent',{Resources:{C:nested('empty')}});
  const step=[stack('root','parent')],args=plan(step,step),out=file('capture');
  await snapshot(args,{out},context);
  assert.deepEqual(Object.keys(read(out).stacks).sort(),['root','root/C']);
  const {result}=await run(args,{snapshot:out},context);
  for(const current of result.steps)assert.deepEqual(current.stacks.map(s=>s.stack),['root','root/C']);
});

// @verifies DI-064-01
test('treat a local artifact replacing an S3 location as a possible update',async t=>{
  const make=CodeUri=>({Transform:'AWS::Serverless-2016-10-31',Resources:{Job:{
    Type:'AWS::Serverless::Function',Properties:{FunctionName:'Job',Runtime:'nodejs22.x',Handler:'main.run',Role:role,CodeUri}
  }}});
  const {file,exec,responses}=setup(t,{
    DescribeStacks:{Stacks:[{StackId:'arn:aws:cloudformation:us-east-1:123456789012:stack/demo/id'}]},
    GetTemplate:{TemplateBody:make('s3://bucket/artifact.zip')},
    ListStackResources:{StackResourceSummaries:[{LogicalResourceId:'Job',ResourceType:'AWS::Lambda::Function',PhysicalResourceId:'Job'}]},
    DescribeType:{Schema:handlers('lambda','Function')},
    GetRole:()=>({Role:{Arn:role,AssumeRolePolicyDocument:{Statement:[{Effect:'Allow',Action:'sts:AssumeRole',Principal:{Service:['lambda.amazonaws.com','cloudformation.amazonaws.com']}}]}}})
  });
  file('local',make('./source'));
  const runLocal=async()=> (await exec([{...stack('demo','local'),capabilities:['CAPABILITY_AUTO_EXPAND','CAPABILITY_NAMED_IAM']}])).result;
  const allowed=await runLocal();
  assert.equal(allowed.verdict,'PASS',JSON.stringify(allowed));
  responses.SimulateCustomPolicy=r=>recorded(r,r.ContextEntries?'explicitDeny':'allowed');
  const denied=await runLocal();
  assert.equal(denied.verdict,'INDETERMINATE',JSON.stringify(denied));
  assert.ok(denied.steps[0].stacks[0].findings.some(f=>f.action==='lambda:UpdateFunction'&&f.severity==='warning'));
});

// @verifies DI-082-01
test('pass individual unresolved parameters to the child and warn only for an unknown map',async t=>{
  const {file,exec}=setup(t,{DescribeType:nestedSchemas});
  file('child',{Parameters:{Target:{Type:'String'}},Resources:{},Outputs:{Copy:{Value:{Ref:'Target'}}}});
  const input={Target:{'Fn::GetAtt':['Q','Arn']}};
  for(const Parameters of [input,{'Fn::If':['Flag',input,{}]}]){
    file('parent',{Conditions:{Flag:{'Fn::Equals':[{'Fn::GetAtt':['Q','Arn']},'known']}},
      Resources:{Q:{Type:'AWS::SQS::Queue'},C:nested('child',Parameters)}});
    const {result}=await exec([stack('demo','parent')]);
    const findings=result.steps[0].stacks.flatMap(row=>row.findings);
    assert.equal(findings.some(f=>f.message.includes('Unresolved nested stack parameters')),Parameters!==input,JSON.stringify(findings));
    assert.equal(result.verdict,Parameters===input?'PASS':'INDETERMINATE',JSON.stringify(findings));
  }
});

// @verifies DI-082-01
test('a parent adding another grant leaves the child continuously allowed',async t=>{
  const {file,exec}=setup(t,{DescribeType:nestedSchemas});
  file('child',{Resources:{Log:logs('foo')}});
  const C=nested('child');
  C.Properties.RoleARN=role+'Child';
  for(const kind of ['Policy','RolePolicy','ManagedPolicy']){
    const target=kind==='RolePolicy'?{RoleName:'CfnDeployChild'}:{Roles:['CfnDeployChild']};
    const policy={Type:'AWS::IAM::'+kind,Properties:{...target,PolicyDocument:identity}};
    file('parent',{Resources:{C,Policy:policy}});
    const {result}=await exec([stack('demo','parent')]);
    const child=result.steps[0].stacks.find(s=>s.stack==='demo/C');
    assert.equal(child.verdict,'PASS',JSON.stringify(child));
    assert.ok(child.findings.some(f=>f.action==='logs:CreateLogGroup'&&f.decision==='allowed'));
  }
});

// @verifies DI-034-01
test('recognize an existing managed policy attached from the execution role side',async t=>{
  const arn='arn:aws:iam::123456789012:policy/ChildAccess';
  const policy=Statement=>({Type:'AWS::IAM::ManagedPolicy',Properties:{ManagedPolicyName:'ChildAccess',PolicyDocument:{Statement}}});
  const {file,exec}=setup(t,{
    DescribeType:nestedSchemas,
    SimulateCustomPolicy:r=>recorded(r,r.ContextEntries&&r.PolicyInputList.some(p=>p.includes('"Deny"'))?'explicitDeny':'allowed'),
    DescribeStacks:{Stacks:[{StackId:'arn:aws:cloudformation:us-east-1:123456789012:stack/demo/id'}]},
    GetTemplate:{TemplateBody:{Resources:{Access:policy(identity.Statement)}}},
    ListStackResources:{StackResourceSummaries:[{LogicalResourceId:'Access',ResourceType:'AWS::IAM::ManagedPolicy',PhysicalResourceId:arn}]},
    ListAttachedRolePolicies:({RoleName})=>({AttachedPolicies:RoleName==='CfnDeployChild'?[{PolicyArn:arn}]:[]}),
    GetPolicy:{Policy:{DefaultVersionId:'v1'}},GetPolicyVersion:{PolicyVersion:{Document:identity}}
  });
  const C=nested('child');
  C.Properties.RoleARN=role+'Child';
  file('parent',{Resources:{C,Access:policy([{Effect:'Deny',Action:'logs:*',Resource:'*'}])}});
  file('child',{Resources:{Log:logs('foo')}});
  const {result}=await exec([stack('demo','parent')]);
  const child=result.steps[0].stacks.find(s=>s.stack==='demo/C');
  assert.ok(child.findings.some(f=>f.severity==='warning'&&f.message.includes('Execution role changes')),JSON.stringify(child));
});

// @verifies DI-085-01 FR-011-01
test('match changes and findings across direct, child, grandchild and sibling output references',async t=>{
  const {file,exec,responses}=planned(t,'root/Base root/Sink root/Source root/A/Base root/A/Source root/B/Sink root/B/Leaf/Sink',{DescribeType:({TypeName})=>({Schema:TypeName===nestedType?
    handlers('cloudformation','Stack'):{...schema,createOnlyProperties:['/properties/LogGroupName','/properties/Key']}})});
  const param={Parameters:{P:{Type:'String'}}};
  const source={Ref:'Source'},ref={Ref:'P'},attr=name=>({'Fn::GetAtt':['Source',name]});
  const scenarios=[
    ['unchanged',logs('a'),logs('a')],['rename',logs('a'),logs('b')],
    ['update',logs('a'),{Type:type,Properties:{LogGroupName:'a',RetentionInDays:3}}],
    ['generated',{Type:type},{Type:type,Properties:{Key:'b'}}],
    ['unknown',logs('a'),logs(attrFrom('Base'))],
    ['transitive',logs({Ref:'Base'}),logs({Ref:'Base'})],
  ];
  function attrFrom(id){return {'Fn::GetAtt':[id,'Unknown']};}
  const url={Type:'AWS::Lambda::Url',Properties:{Key:'a'}};
  for(const props of [{},{AuthType:'NONE'},{Key:'b'}])
    scenarios.push(['URL'+JSON.stringify(props),url,{...url,Properties:{...url.Properties,...props}}]);
  const failures=[];
  for(const [mode,old,fresh] of scenarios)
  for(const value of (mode.startsWith('URL')?[attr('FunctionUrl')]:[source,attr('Arn'),attr('Name'),
    {'Fn::Sub':'prefix-${Source}'},{'Fn::Select':[0,{'Fn::Split':['/',source]}]},attr('Unknown')]))
  for(const fixed of [false,true])for(const deny of [false,true]){
    const sink=v=>({Type:type,Properties:fixed?{LogGroupName:{'Fn::Sub':['sink-${V}',{V:v}]}}:{LogGroupName:"sink-fixed",RetentionInDays:v}});
    responses.SimulateCustomPolicy=input=>recorded(input,deny && input.ContextEntries && input.ActionNames.some(a=>a.startsWith('logs:'))?'explicitDeny':'allowed');
    file('leaf',{...param,Resources:{Sink:sink(ref)}});
    file('middle',{...param,Resources:{Leaf:nested('leaf',{P:ref})}});
    const results=[];
    for(const path of ['direct','child','grand','sibling']){
      for(const [key,Source] of [['old',old],['new',fresh]]){
        const base={Source,Base:logs(mode==='transitive' && key==='new'?'second':'first')};
        if(path==='sibling')file('provider'+key,{Resources:base,Outputs:{V:{Value:value}}});
        file(key,{Resources:path==='sibling'?{A:nested('provider'+key),B:nested('leaf',{P:get('A','V')})}:
          {...base,...(path==='direct'?{Sink:sink(value)}:{B:nested(path==='grand'?'middle':'leaf',{P:value})})}});
      }
      const {result}=await exec(...['old','new','new'].map(key=>[stack('root',key)]));
      results.push(result.steps.slice(1).map(step=>{
        const row=step.stacks.find(r=>r.changes.some(c=>c.logicalId==='Sink'));
        return [row.changes.find(c=>c.logicalId==='Sink').change,row.findings.filter(f=>f.logicalId==="Sink" && f.severity!=="none").map(f=>f.severity).sort()];
      }));
    }
    if(mode==="rename" && value===source){
      assert.equal(results[0][0][0],fixed?"replace":"update");
      assert.equal(results[0][0][1].length>0,deny);
    }
    if(results.some(r=>JSON.stringify(r)!==JSON.stringify(results[0])||r[1][0]!=='none'))
      failures.push({mode,value,fixed,deny,results});
  }
  assert.equal(failures.length,0,JSON.stringify(failures.map(({mode,value,fixed})=>[mode,value,fixed])));
});

// @verifies DI-082-01
test('detect name and export collisions when reusing a retained child ID',async t=>{
  const {file,exec}=setup(t,{DescribeType:nestedSchemas});
  file('leaf',{Resources:{L:logs('held')},Outputs:{V:{Value:'v',Export:{Name:'Held'}}}});
  file('child',{Resources:{Leaf:nested('leaf')}});
  file('root',{Resources:{C:{...nested('child'),DeletionPolicy:'Retain'}}});
  const add=stack('root','root');
  for(const remove of [stack('root'),{stack:'root',delete:true}]){
    const {result}=await exec([add],[remove],[add]);
    const leaf=result.steps[2].stacks.find(r=>r.stack==='root/C/Leaf');
    assert.equal(leaf.operation,'CREATE');
    for(const name of ['held','Held'])assert.ok(leaf.findings.some(f=>f.severity==='error'&&f.message.includes(name)),JSON.stringify(leaf));
  }
});

// @verifies DI-034-01
test('warn when an unresolved role name could match the child execution role',async t=>{
  const {file,exec}=setup(t,{DescribeType:nestedSchemas,GetParameters:{Parameters:[{Name:'/role',Value:'ignored'}]}});
  file('child',{Resources:{L:logs('child')}});
  for(const Type of ['AWS::IAM::Role','AWS::IAM::Policy','AWS::IAM::RolePolicy','AWS::IAM::ManagedPolicy']){
    const name={Ref:'Recipient'};
    file('root',{Parameters:{Recipient:{Type:'AWS::SSM::Parameter::Value<String>',Default:'/role'}},
      Resources:{C:nested('child'),R:{Type,Properties:Type.endsWith('::Role')||Type.endsWith('::RolePolicy')?{RoleName:name}:{Roles:[name]}}}});
    const {result}=await exec([stack('root','root')]);
    assert.ok(result.steps[0].stacks.find(r=>r.stack==='root/C').findings.some(f=>f.message.includes('Execution role changes')),Type);
  }
});

// @verifies DI-082-01
test('resolve root roles in grandchildren and append generated suffixes after logical IDs',async t=>{
  const {file,exec,calls}=setup(t,{DescribeType:nestedSchemas,GetRole:({RoleName})=>{
    if(RoleName==='CfnDeploy')return {Role:{Arn:role}};
    throw Object.assign(Error('missing'),{name:'NoSuchEntity'});
  }});
  file('leaf',{Resources:{L:{Type:type,Properties:{Role:role.replace('CfnDeploy','Shared')}}}});
  file('child',{Resources:{Leaf:nested('leaf')}});
  file('root',{Resources:{C:nested('child'),R:{Type:'AWS::IAM::Role',Properties:{RoleName:'Shared'}}}});
  const {result}=await exec([stack('root','root')]);
  const leaf=result.steps[0].stacks.find(r=>r.stack==='root/C/Leaf');
  assert.ok(!leaf.findings.some(f=>f.message.includes('Missing role')));
  assert.match(JSON.stringify(calls),/root-C-.*-Leaf-/);
});

// @verifies DI-085-01
test('run resolves a deployed name collision in plan order after reversed reads',async t=>{
  const second=Promise.withResolvers();
  const {file,exec}=setup(t,{
    DescribeStacks:({StackName})=>{
      if(StackName==='new')throw Error('Stack does not exist');
      return {Stacks:[{}]};
    },
    GetTemplate:async({StackName})=>{
      if(StackName==='first')await second.promise;
      else setImmediate(second.resolve);
      return {TemplateBody:{Resources:{Group:logs('shared')}}};
    },
    ListStackResources:{StackResourceSummaries:[{LogicalResourceId:'Group',ResourceType:type,PhysicalResourceId:'shared'}]}
  });
  file('group',{Resources:{Group:logs('shared')}});
  const {result}=await exec(['first','second','new'].map(name=>stack(name,'group')));
  const target=result.steps[0].stacks[2];
  assert.ok(target.findings.some(f=>f.check==='name'&&f.message==='shared already in use by second'),JSON.stringify(target));
});

// @verifies DI-029-01
test('resolve an alias deployment configuration through a local deployment group Ref',async t=>{
  const {file,exec}=setup(t,{DescribeType:({TypeName})=>({Schema:JSON.stringify({handlers:{create:{
    permissions:TypeName==='AWS::Lambda::Alias'?['codedeploy:GetDeploymentConfig']:['codedeploy:CreateDeploymentGroup'],
  }}})})});
  file('alias',{Resources:{
    Alias:{Type:'AWS::Lambda::Alias',Properties:{FunctionName:'demo',Name:'live',FunctionVersion:'1'},
      UpdatePolicy:{CodeDeployLambdaAliasUpdate:{ApplicationName:'app',DeploymentGroupName:{Ref:'Group'}}}},
    Group:{Type:'AWS::CodeDeploy::DeploymentGroup',Properties:{ApplicationName:'app',DeploymentConfigName:'rollout'}},
  }});
  const {result}=await exec([stack('a','alias')]);
  assert.equal(result.steps[0].stacks[0].findings.find(f=>f.action==='codedeploy:GetDeploymentConfig')?.resource,
    'arn:aws:codedeploy:us-east-1:123456789012:deploymentconfig:rollout');
});

// @verifies FR-001-02 DI-077-01
test('a removed resource output and a later independent collision both identify their steps',async t=>{
  const {exec,file}=setup(t,{
    DescribeStacks:({StackName})=>{
      if(StackName==='source')return {Stacks:[{Outputs:[{OutputKey:'Label',OutputValue:'old'}]}]};
      throw Error('Stack does not exist');
    },
    GetTemplate:{TemplateBody:{Resources:{Group:logs('old')},Outputs:{Label:{Value:{Ref:'Group'}}}}},
    ListStackResources:{StackResourceSummaries:[{LogicalResourceId:'Group',PhysicalResourceId:'old',ResourceType:type}]}
  });
  file('sink',{Parameters:{Label:{Type:'String'}},Resources:{Group:logs({Ref:'Label'})}});
  file('collision',{Resources:{G:logs('duplicate')}});
  const out=await exec([stack('source')],[{...stack('sink','sink'),parameters:{Label:{output:'source/Label'}}}],
    [stack('left','collision'),stack('right','collision')]);
  const [remove,reference,conflict]=out.result.steps;
  assert.ok(remove.stacks[0].changes.some(c=>c.logicalId==='Group'&&c.change==='delete'),out.stdout);
  assert.ok(reference.stacks[0].findings.some(f=>f.check==='reference'&&f.causedByStep===1),out.stdout);
  assert.ok(conflict.stacks.every(r=>r.findings.some(f=>f.check==='name'&&f.severity==='error')),out.stdout);
});

// @verifies FR-002-01 FR-004-02 DI-092-01 FR-017-01
test('a required denial names its stack, role and action and missing answers prevent a pass',async t=>{
  const {file,exec,responses}=setup(t);
  file('group',{Resources:{G:logs('new')}});
  for(const decision of ['allowed','explicitDeny',undefined]){
    responses.SimulateCustomPolicy=input=>decision?recorded(input,decision):{EvaluationResults:[]};
    const out=await exec([stack('service','group')]);
    const row=out.result.steps[0].stacks[0];
    assert.deepEqual([row.stack,row.role],['service',role]);
    assert.equal(out.result.verdict,decision==='allowed'?'PASS':'INDETERMINATE',out.stdout);
    if(decision!=='allowed')assert.ok(row.findings.some(f=>f.action==='logs:CreateLogGroup'&&
      f.severity==='warning'&&f.decision===(decision??'NoResult')),out.stdout);
  }
});

// @verifies FR-003-01 DI-024-01 FR-002-03
test('capture inline, default managed versions and boundaries separately per execution role',async t=>{
  const arn=name=>role.replace('CfnDeploy',name);
  const policy=(name,kind)=>role.replace('role/CfnDeploy','policy/'+name+kind);
  const doc=Sid=>({Statement:[{...identity.Statement[0],Sid}]});
  const {file,context,plan,calls}=setup(t,{
    GetRole:({RoleName:n})=>({Role:{Arn:arn(n),PermissionsBoundary:{PermissionsBoundaryArn:policy(n,'Limit')}}}),
    GetRolePolicy:({RoleName:n})=>({PolicyDocument:doc(n)}),
    ListAttachedRolePolicies:({RoleName:n})=>({AttachedPolicies:[{PolicyArn:policy(n,'Grant')}]}),
    GetPolicy:({PolicyArn:p})=>({Policy:{DefaultVersionId:p.endsWith('Limit')?'v3':'v2'}}),
    GetPolicyVersion:({PolicyArn:p,VersionId:v})=>({PolicyVersion:{Document:doc(p+v)}})
  });
  const out=file('snapshot'),names=['Alpha','Beta'];
  assert.deepEqual(await snapshot(plan(names.map(n=>({...stack(n),role:arn(n)}))),{out},context),{exitCode:0});
  for(const [name,limit] of Object.entries({GetRole:2,ListRolePolicies:2,ListAttachedRolePolicies:2,
    GetRolePolicy:2,GetPolicy:4,GetPolicyVersion:4})){
    assert.equal(calls.filter(c=>c.name===name).length,limit,name);
  }
  const env=read(out);
  for(const n of names){
    const r=env.roles[n];
    assert.deepEqual(r.policies,[{name:'grant',document:doc(n)}]);
    assert.deepEqual(r.managed_policy_arns,[policy(n,'Grant')]);
    assert.equal(r.boundary_arn,policy(n,'Limit'));
    for(const [kind,v] of [['Grant','v2'],['Limit','v3']])
      assert.deepEqual(env.managed_policies[policy(n,kind)].document,doc(policy(n,kind)+v));
  }
});

// @verifies FR-005-01 DI-010-01
test('YAML, JSON and CDK synthesis metadata yield the same changes',async t=>{
  const {file,exec}=setup(t);
  const group=logs('events'),changes=[];
  for(const source of ['Resources: {Group: {Type: AWS::Logs::LogGroup, Properties: {LogGroupName: events}}}',
    {Resources:{Group:group}},{Resources:{Group:{...group,Metadata:{'aws:cdk:path':'Service/Group/Resource'}}}}]){
    file('source',source);
    const out=await exec([stack('work','source')]);
    assert.equal(out.exitCode,0,out.stdout);
    changes.push(out.result.steps[0].stacks[0].changes);
  }
  assert.equal(changes[0].length,1);
  assert.deepEqual(changes[0],changes[1]);
  assert.deepEqual(changes[0],changes[2]);
});

// @verifies DI-002-01 DI-024-01 FR-005-03
test('pending change sets are empty at capture and replay while active operations still warn',async t=>{
  const {file,context,plan,exec,calls,responses}=setup(t);
  file('next',{Resources:{Group:logs('new')}});
  const step=[stack('app','next')],args=plan(step),out=file('captured');
  const absent=await exec(step);
  const desc={StackStatus:'REVIEW_IN_PROGRESS'};
  responses.DescribeStacks={Stacks:[desc]};
  calls.length=0;
  const pending=await exec(step);
  assert.deepEqual(await snapshot(args,{out},context),{exitCode:0});
  const replay=await run(args,{snapshot:out},context);
  assert.ok(!calls.some(c=>['GetTemplate','ListStackResources'].includes(c.name)));
  for(const result of [pending,replay]){
    const row=result.result.steps[0].stacks[0];
    assert.equal(row.operation,'CREATE');
    assert.deepEqual(row.changes,absent.result.steps[0].stacks[0].changes);
    assert.equal(result.result.verdict,absent.result.verdict);
    assert.equal(result.result.summary.warning,0);
    assert.match(result.stdout,/info .*empty stack.*change set/i);
  }
  responses.GetTemplate={TemplateBody:{Resources:{}}};
  responses.ListStackResources={};
  for(const status of ['CREATE_IN_PROGRESS','UPDATE_IN_PROGRESS']){
    desc.StackStatus=status;
    const active=await exec(step);
    assert.ok(active.result.steps[0].stacks[0].findings.some(f=>f.severity==='warning'&&f.message.includes(status)));
  }
});

// @verifies DI-024-01 DI-002-01 FR-004-01
test('old snapshots warn once for missing status and at deletion for missing protection',async t=>{
  const {file,context,plan}=setup(t);
  const args=plan([stack('app')],[stack('app')],[{stack:'app',delete:true}]);
  const stored=file('legacy',{region:'us-east-1',account:'123456789012',stacks:{app:{template:{Resources:{}}}}});
  const out=await run(args,{snapshot:stored},context);
  assert.deepEqual(out.result.steps.map(s=>s.stacks[0].findings.filter(f=>f.severity==='warning').map(f=>f.message)),
    [['Snapshot lacks stack status.'],[],['Snapshot lacks termination protection.']]);
});

// @verifies DI-091-01 FR-017-02 DI-092-01
test('lost text on a creation-only path warns even with all permissions',async t=>{
  const template=Path=>({Resources:{R:{Type:'AWS::IAM::Role',Properties:{Path,RoleName:'Runner'}}}});
  const {file,exec}=setup(t,{
    DescribeStacks:{Stacks:[{StackStatus:'CREATE_COMPLETE'}]},
    GetTemplate:{TemplateBody:template('/??/')},ListStackResources:{StackResourceSummaries:[
      {LogicalResourceId:'R',PhysicalResourceId:'Runner',ResourceType:'AWS::IAM::Role'}]},
    DescribeType:{Schema:{createOnlyProperties:['/properties/Path'],handlers:{
      create:{permissions:['iam:CreateRole']},delete:{permissions:['iam:DeleteRole']},update:{permissions:['iam:UpdateRole']}}}}
  });
  file('next',template('/環境/'));
  const out=await exec([stack('app','next')]);
  assert.ok(out.result.steps[0].stacks[0].findings.some(f=>f.logicalId==='R'&&f.severity==='warning'&&
    f.message.includes('replacement')),out.stdout);
});

// @verifies DI-091-01 DI-021-01 DI-077-01
test('consumers see ambiguous deployed text in outputs and exports',async t=>{
  const make=Value=>({Resources:{},Outputs:{Key:{Value,Export:{Name:'Label'}}}});
  const {file,exec}=setup(t,{
    DescribeStacks:({StackName})=>{
      if(StackName==='origin')return {Stacks:[{StackStatus:'CREATE_COMPLETE'}]};
      throw Error('Stack does not exist');
    },GetTemplate:{TemplateBody:make('??')},ListStackResources:{}
  });
  file('origin',make('本番'));
  file('import','Resources: {}\nOutputs: {Result: {Value: !ImportValue Label}}');
  file('param','Parameters: {Input: {Type: String}}\nResources: {}');
  const out=await exec([stack('origin','origin')],[stack('reader','import'),
    {...stack('consumer','param'),parameters:{Input:{output:'origin/Key'}}}]);
  for(const row of out.result.steps[1].stacks)
    assert.ok(row.findings.some(f=>f.check==='reference'&&f.severity==='warning'&&f.causedByStep===1),out.stdout);
});

// @verifies DI-081-01
test('a missing EventBridge role warns for invocation targets requiring it',async t=>{
  const {file,exec}=setup(t);
  for(const [service,required] of [['ecs',true],['states',true],['kinesis',true],['lambda',false],['sqs',false]]){
    file('events',{Resources:{Rule:{Type:'AWS::Events::Rule',Properties:{
      Targets:[{Id:'job',Arn:'arn:aws:'+service+':us-east-1:123456789012:example'}]}}}});
    const out=await exec([stack('work','events')]);
    assert.equal(out.result.steps[0].stacks[0].findings.some(f=>f.severity==='warning'&&
      f.message.includes('job requires RoleArn')),required,out.stdout);
  }
});

// @verifies DI-011-01 DI-091-01
test('mixed deployed membership warns and keeps only observed resources',async t=>{
  const {exec}=setup(t,{DescribeStacks:{Stacks:[{StackStatus:'CREATE_COMPLETE',
    Parameters:[{ParameterKey:'Env',ParameterValue:'本番'}]}]},ListStackResources:{
    StackResourceSummaries:[{LogicalResourceId:'Group',ResourceType:type,PhysicalResourceId:'one'}]},
    GetTemplate:{TemplateBody:{Parameters:{Env:{Type:'String'}},Conditions:{Maybe:{'Fn::Equals':[{Ref:'Env'},'??']}},
      Resources:{Group:{...logs('one'),Condition:'Maybe'},Other:{...logs('two'),Condition:'Maybe'}}}}});
  const out=await exec([stack('app')]);
  assert.deepEqual(out.result.steps[0].stacks[0].changes.map(c=>[c.logicalId,c.change]),[['Group','delete']]);
  assert.ok(out.result.steps[0].stacks[0].findings.some(f=>f.check==='data'&&f.severity==='error'&&f.logicalId==='Group'));
  assert.ok(out.result.steps[0].stacks[0].findings.some(f=>f.severity==='warning'&&f.message.includes('deployed condition: Maybe')),out.stdout);
});

// @verifies DI-045-01 FR-004-02
test('a simulation page without evaluations does not grant permission',async t=>{
  const {runBatch}=batchFixture(t,2,{SimulateCustomPolicy:()=>({})});
  const out=await runBatch();
  assert.equal(out.result.verdict,'INDETERMINATE');
  assert.deepEqual(out.result.steps[0].stacks[0].findings.map(f=>f.decision),['NoResult','NoResult']);
});

// @verifies DI-081-01
test('runtime-only gaps for EventBridge and state machines appear in Unchecked',async t=>{
  const {file,exec}=setup(t);
  file('workflow',{Resources:{
    Workflow:{Type:'AWS::StepFunctions::StateMachine',Properties:{RoleArn:role,DefinitionString:'{}'}},
    Rule:{Type:'AWS::Events::Rule',Properties:{Targets:[{Id:'task',RoleArn:role,
      Arn:'arn:aws:ecs:us-east-1:123456789012:cluster/demo',EcsParameters:{TaskDefinitionArn:'arn:aws:ecs:r:1:task-definition/demo'},
      DeadLetterConfig:{Arn:'arn:aws:sqs:r:1:q'}}]}}
  }});
  const out=await exec([stack('app','workflow')]);
  for(const notice of ['app/Rule: ECS task roles for target task','app/Rule: dead-letter queue policy for target task',
    'app/Workflow: actions inside the state machine'])assert.ok(out.result.unchecked.includes(notice),out.stdout);
});

// @verifies FR-016-02
test('the platform build reads a plan and template from native paths',async t=>{
  const {file,exec}=setup(t);
  file('local template.yaml','Resources:\r\n  Log:\r\n    Type: AWS::Logs::LogGroup\r\n');
  const out=await exec([stack('app','local template.yaml')]);
  assert.equal(out.result.steps[0].stacks[0].changes[0].change,'create',out.stdout);
});

// @verifies DI-091-01 DI-028-01 DI-019-01
test('lossy names use physical IDs and only known equal tags suppress tagging warnings',async t=>{
  for(const [name,physical,value,expected,warn] of [
    ['本番','本番','blue','none',false],['本番','開発','blue','replace',true],
    ['本番','本番','東京','none',true],['本番','本番',undefined,'none',false]
  ]){
    const Type='AWS::CloudWatch::Alarm';
    const make=(AlarmName,Value,AlarmDescription)=>({Resources:{A:{Type,Properties:{
      AlarmName,AlarmDescription,...(Value?{Tags:[{Key:'Team',Value}]}:{})}}}});
    const tag=['cloudwatch:TagResource','cloudwatch:UntagResource'];
    const put={permissions:['cloudwatch:PutMetricAlarm',...tag]};
    const {file,exec}=setup(t,{
      DescribeStacks:{Stacks:[{StackStatus:'CREATE_COMPLETE',Tags:[{Key:'Team',Value:'default'}]}]},
      GetTemplate:{TemplateBody:make('??',value==='東京'?'??':value,value?'??':'fixed')},
      ListStackResources:{StackResourceSummaries:[{LogicalResourceId:'A',ResourceType:Type,PhysicalResourceId:physical}]},
      DescribeType:{Schema:{createOnlyProperties:['/properties/AlarmName'],tagging:{permissions:tag,tagProperty:'/properties/Tags'},
        handlers:{update:put,create:put,delete:{permissions:['cloudwatch:DeleteAlarms']}}}},
      SimulateCustomPolicy:r=>recorded(r,r.ContextEntries&&r.ActionNames.some(a=>tag.includes(a))?'implicitDeny':'allowed')
    });
    file('next',make(name,value,value?'説明':'fixed'));
    const out=await exec([stack('live','next')]);
    const row=out.result.steps[0].stacks[0];
    assert.equal(row.changes[0].change,expected,out.stdout);
    if(!warn)assert.equal(out.result.verdict,'PASS',out.stdout);
    if(!value)assert.deepEqual(out.result.unchecked,[]);
    assert.equal(row.findings.some(f=>tag.includes(f.action)&&f.severity!=='none'),warn,out.stdout);
    assert.ok(!row.findings.some(f=>f.message?.includes('may hide a replacement')),out.stdout);
  }
});

// @verifies DI-027-01 DI-029-01
test('unexpanded SAM resources still check the underlying handler and role',async t=>{
  for(const [kind,setting,action] of [['Function','AutoPublishAliasAllProperties','lambda:CreateFunction'],
    ['StateMachine','AutoPublishAlias','states:CreateStateMachine']]){
    const {file,exec}=setup(t,{DescribeType:{Schema:{handlers:{create:{permissions:[action,'iam:PassRole']}}}}});
    file('sam',{Transform:'AWS::Serverless-2016-10-31',Resources:{
      Native:{Type:kind==='Function'?'AWS::Lambda::Function':'AWS::StepFunctions::StateMachine'},
      Work:{Type:'AWS::Serverless::'+kind,Properties:{[setting]:true}}}});
    const out=await exec([stack('app','sam')]);
    const rows=out.result.steps[0].stacks[0].findings;
    assert.ok(rows.some(r=>r.message?.includes('Unsupported SAM setting')),out.stdout);
    assert.ok(rows.some(r=>r.logicalId==='Work'&&r.action===action),out.stdout);
    assert.ok(rows.some(r=>r.logicalId==='Work'&&r.action==='iam:PassRole'),out.stdout);
  }
});

// @verifies DI-010-01 DI-011-01 DI-091-01
test('deployed non-ASCII conditions preserve the same DB changes as ASCII conditions',async t=>{
  const Type='AWS::RDS::DBInstance';
  const db={Type,Condition:'IsProd',Properties:{DBInstanceIdentifier:'old'}};
  const handlers=Object.fromEntries(['create','update','delete'].map(op=>
    [op,{permissions:['rds:'+({create:'Create',update:'Modify',delete:'Delete'})[op]+'DBInstance']}]));
  for(const [prod,other,stored] of [['prod','test','prod'],['本番','検証','??']]){
    const make=(literal,Resources)=>({Parameters:{Env:{Type:'String'}},
      Conditions:{IsProd:{'Fn::Equals':[{Ref:'Env'},literal]}},Resources});
    const observed={LogicalResourceId:'DB',ResourceType:Type,PhysicalResourceId:'old'};
    const {file,exec,responses}=planned(t,'-app/DB app/DB -app/Marker',{
      DescribeStacks:{Stacks:[{StackStatus:'CREATE_COMPLETE',Parameters:[{ParameterKey:'Env',ParameterValue:prod}]}]},
      ListStackResources:{StackResourceSummaries:[observed]},
      GetTemplate:{TemplateBody:make(stored,{DB:db})},
      DescribeType:{Schema:{createOnlyProperties:['/properties/DBInstanceIdentifier'],handlers}}
    });
    const renamed={...db,Properties:{DBInstanceIdentifier:'new'}};
    for(const [env,literal,resources,expected] of [
      [other,prod,{DB:db},'delete'],[prod,other,{DB:db},'delete'],[prod,prod,{},'delete'],
      [prod,prod,{DB:renamed},'replace'],[prod,prod,{DB:db},'none']
    ]){
      file('next',make(literal,resources));
      const out=await exec([{...stack('app','next'),parameters:{Env:env}}]);
      const row=out.result.steps[0].stacks[0];
      assert.deepEqual(row.changes.map(c=>c.change),[expected],out.stdout);
      assert.equal(out.result.verdict,'PASS',out.stdout);
    }
    const choose={Type,Properties:{DBInstanceIdentifier:{'Fn::If':['IsProd','old','new']}}};
    const witness={...db,Properties:{DBInstanceIdentifier:'marker'}};
    for(const present of [true,false]){
      const resources=present?{DB:choose,Marker:witness}:{DB:choose};
      responses.ListStackResources.StackResourceSummaries=present?
        [observed,{...observed,LogicalResourceId:'Marker',PhysicalResourceId:'marker'}]:[observed];
      responses.GetTemplate.TemplateBody=make(stored,resources);
      file('next',make(prod,resources));
      const out=await exec([{...stack('app','next'),parameters:{Env:other}}]);
      const row=out.result.steps[0].stacks[0];
      assert.equal(row.changes.find(c=>c.logicalId==='DB').change,'replace',out.stdout);
      assert.equal(row.findings.some(f=>f.message.includes('deployed condition: IsProd')),!present&&stored==='??',out.stdout);
      assert.equal(out.result.verdict,!present&&stored==='??'?'INDETERMINATE':'PASS',out.stdout);
    }
  }
});

// @verifies DI-091-01 DI-011-01
test('step two compares the previous template literally even for equal-length non-ASCII operands',async t=>{
  const {file,exec}=setup(t);
  file('next',{Parameters:{Env:{Type:'String'}},Conditions:{Prod:{'Fn::Equals':[{Ref:'Env'},'本番']}},
    Resources:{Group:logs({'Fn::If':['Prod','prod','test']})}});
  const step=[{...stack('app','next'),parameters:{Env:'検証'}}];
  const out=await exec(step,step);
  assert.equal(out.result.verdict,'PASS',out.stdout);
  assert.deepEqual(out.result.steps.map(s=>s.stacks[0].changes[0].change),['create','none']);
});

// @verifies DI-011-01 DI-091-01 DI-013-01
test('ordinary unresolved deployed If conditions rely on expressions and inputs without a text warning',async t=>{
  const {file,plan,context}=setup(t);
  for(const [ssm,explicit,changed,expected] of [
    [false,false,false,'none'],[false,true,false,'update'],[false,false,true,'update'],[true,false,false,'none']
  ]){
    const make=value=>({Parameters:{S:ssm?{Type:'AWS::SSM::Parameter::Value<String>'}:{Type:'String',NoEcho:true}},
      Conditions:{Enabled:ssm?{'Fn::Equals':[{Ref:'S'},'on']}:{'Fn::Not':[{'Fn::Equals':[{Ref:'S'},'']}]}},
      Resources:{Log:{Type:type,Properties:{LogGroupName:'name',RetentionInDays:{'Fn::If':['Enabled',value,14]}}}}});
    const snapshot=file('state',{account:'123456789012',region:'us-east-1',ssm_parameters:['/mode'],
      schemas:{[type]:schema},roles:{CfnDeploy:{arn:role,policies:[{name:'grant',document:identity}],managed_policy_arns:[]}},
      stacks:{demo:{status:'CREATE_COMPLETE',template:make(7),parameters:{S:ssm?'/mode':'****'},ssm_equal:{S:true},
        resources:[{logical_id:'Log',type,physical_id:'name'}]}}});
    file('next',make(changed?30:7));
    const out=await run(plan([{...stack('demo','next'),parameters:explicit?{S:'enabled'}:{}}]),{snapshot},context);
    assert.equal(out.result.steps[0].stacks[0].changes[0].change,expected,out.stdout);
    assert.equal(out.result.verdict,'PASS',out.stdout);
  }
});

// @verifies DI-011-01 DI-091-01
test('collapsed map labels use live membership and ignore deleted or retained resources',async t=>{
  const make=(prd,stg)=>({Parameters:{Env:{Type:'String'}},Mappings:{Stage:{prd:{Label:prd},stg:{Label:stg}}},
    Conditions:{IsProd:{'Fn::Not':[{'Fn::Equals':[{'Fn::FindInMap':['Stage',{Ref:'Env'},'Label']},stg]}]}},
    Resources:{Group:{...logs('group'),Condition:'IsProd'}}});
  const {file,exec,responses}=planned(t,'-app/Group',{GetTemplate:{TemplateBody:make('??','??')}});
  file('next',make('本番','検証'));
  for(const ResourceStatus of ['CREATE_COMPLETE','DELETE_COMPLETE','DELETE_SKIPPED']){
    const live=ResourceStatus==='CREATE_COMPLETE';
    responses.DescribeStacks={Stacks:[{StackStatus:'UPDATE_COMPLETE',Parameters:[{ParameterKey:'Env',ParameterValue:live?'prd':'stg'}]}]};
    responses.ListStackResources={StackResourceSummaries:[{LogicalResourceId:'Group',ResourceType:type,PhysicalResourceId:'group',ResourceStatus}]};
    const out=await exec([{...stack('app','next'),parameters:{Env:live?'stg':'prd'}}]);
    assert.deepEqual(out.result.steps[0].stacks[0].changes.map(c=>c.change),[live?'delete':'create'],out.stdout);
    assert.equal(out.result.verdict,'PASS',out.stdout);
  }
});

// @verifies DI-082-01 DI-091-01 DI-011-01
test('nested condition twins pass parent parameters and compare step two literally',async t=>{
  const {file,exec}=planned(t,'-root/Child/Group',{DescribeType:nestedSchemas});
  const Parameters={Env:{Type:'String'}};
  file('parent',{Parameters,Resources:{Child:nested('child',{Env:{Ref:'Env'}})}});
  const step=Env=>[{...stack('root','parent'),parameters:{Env}}];
  async function twin(prod,other){
    file('child',{Parameters,Conditions:{Prod:{'Fn::Equals':[{Ref:'Env'},prod]}},
      Resources:{Group:{...logs('name'),Condition:'Prod'}}});
    const out=await exec(step(prod),step(other));
    assert.equal(out.result.verdict,'PASS',out.stdout);
    return out.result.steps.map(s=>s.stacks.map(r=>[r.stack,r.verdict,r.changes.map(c=>[c.logicalId,c.change])]));
  }
  const reference=await twin('aa','bb');
  assert.deepEqual(reference.map(rows=>rows.find(([name])=>name==='root/Child')[2]),[[['Group','create']],[['Group','delete']]]);
  assert.deepEqual(await twin('本番','検証'),reference);
});

// @verifies FR-018-01 DI-094-01 DI-092-01
test('data loss declaration schema and consumption agree across steps',async t=>{
  const {file,context,calls}=setup(t,{DescribeType:{Schema:{...schema,
    createOnlyProperties:['/properties/Key'],conditionalCreateOnlyProperties:['/properties/Mode']}}});
  for(const [name,Key,Mode] of [['first',1,1],['second',2,1],['possible',1,2],['third',3,1]])
    file(name,{Resources:{Group:{Type:type,Properties:{Key,Mode}}}});
  const schemaLoss=schemas.Plan.properties.acceptedDataLoss;
  const validator=new Validator(schemaLoss);
  const grant={stack:'app',resource:'Group',change:'replace',reason:'Planned'};
  const deletion={...grant,change:'delete'};
  const cases=[null,{},[null],[{}],[{...grant,extra:true}],[{...grant,change:'update'}]];
  for(const field of schemaLoss.items.required){
    const omitted={...grant};
    delete omitted[field];
    cases.push([omitted]);
    for(const value of ['', '  ',null,1])cases.push([{...grant,[field]:value}]);
    if(field!=='reason')cases.push([{...grant,[field]:'*'}]);
  }
  for(const field of ['stack','resource'])cases.push([{...grant,[field]:'app/*'}]);
  const rows=cases.map(entries=>[entries,['first'],false]);
  rows.push(
    [[],['first','second'],true,'BLOCKED',0,[]],
    [[grant],['first','second','third'],true,'BLOCKED',1,[],2],
    [[grant],['first','possible','third'],true,'BLOCKED',1,[],2],
    [[grant,grant],['first','second','third'],true,'PASS',2,[]],
    [[grant,grant],['first','second','third','first'],true,'BLOCKED',2,[],3],
    [[grant,deletion,grant,grant],['first','second','third'],true,'PASS',2,
      ['app/Group delete — Planned','app/Group replace — Planned']],
    [[deletion],['first','empty','first','empty'],true,'BLOCKED',1,[],2],
    [[deletion,deletion],['first','empty','first','empty'],true,'PASS',2,[]],
    [[{...grant,reason:'*'}],['first','second'],true,'PASS',1,[]]
  );
  for(const [acceptedDataLoss,names,valid,verdict,total,unused,usedStep] of rows){
    const label=JSON.stringify({acceptedDataLoss,names});
    assert.equal(validator.validate(acceptedDataLoss).valid,valid,label);
    const steps=names.map(name=>({stacks:[stack('app',name)]}));
    const out=await run({plan:file('plan',{role,steps,acceptedDataLoss})},{},context);
    if(!valid){
      assert.match(out.result.planErrors[0],/acceptedDataLoss/,label);
      assert.equal(calls.length,0);
      continue;
    }
    assert.equal(out.result.verdict,verdict,label+'\n'+out.stdout);
    assert.equal(out.exitCode,verdict==='PASS'?0:1,label);
    assert.equal(out.result.summary.acceptedDataLoss??0,total,label);
    assert.deepEqual(out.result.unusedDataLoss??[],unused,label);
    if(usedStep){
      const finding=out.result.steps.at(-1).stacks[0].findings.find(f=>f.check==='data');
      assert.equal(finding.severity,'error',label);
      assert.ok(finding.message.includes('used in step '+usedStep+'.'),finding.message);
    }
  }
});

// @verifies FR-018-01 DI-094-01
test('only exact data loss declarations cover definite and possible changes',async t=>{
  const {file,context,responses}=setup(t);
  const grant={stack:'app',resource:'Group',change:'delete',reason:'Remove test data'};
  const execute=(acceptedDataLoss,op=stack('app','next'))=>run({plan:file('plan',{
    role,acceptedDataLoss,steps:[{stacks:[op]}]})},{},context);
  responses.DescribeStacks={Stacks:[{StackStatus:'CREATE_COMPLETE'}]};
  for(const Type of [type,'Example::Store::Entry']){
    const item=name=>({Type,Properties:{Key:name},UpdateReplacePolicy:'Retain'});
    responses.ListStackResources={StackResourceSummaries:[{LogicalResourceId:'Group',ResourceType:Type,PhysicalResourceId:'old'}]};
    responses.GetTemplate={TemplateBody:{Resources:{Group:item('old')}}};
    for(const mode of ['delete','replace','possible']){
      const change=mode==='delete'?'delete':'replace';
      const property=mode==='possible'?'conditionalCreateOnlyProperties':'createOnlyProperties';
      responses.DescribeType={Schema:{...schema,[property]:['/properties/Key']}};
      file('next',{Resources:mode==='delete'?{}:{Group:item('new')}});
      for(const match of ['missing','exact','stack','resource','change']){
        const entry={...grant,change};
        if(match==='stack')entry.stack='other';
        if(match==='resource')entry.resource='Other';
        if(match==='change')entry.change=change==='delete'?'replace':'delete';
        const out=await execute(match==='missing'?undefined:[entry]);
        const row=out.result.steps[0].stacks[0];
        const data=row.findings.filter(f=>f.check==='data');
        const accepted=Type===type&&match==='exact';
        assert.equal(data.length,Type===type?1:0,out.stdout);
        assert.equal(out.result.summary.acceptedDataLoss??0,accepted?1:0);
        assert.equal(out.result.unusedDataLoss?.length??0,!accepted&&match!=='missing'?1:0);
        if(Type!==type)continue;
        assert.equal(data[0].dataChange,change);
        assert.equal(data[0].severity,accepted?'none':mode==='possible'?'warning':'error',out.stdout);
        assert.equal(out.result.verdict,accepted?'PASS':mode==='possible'?'INDETERMINATE':'BLOCKED',out.stdout);
        if(accepted){
          assert.equal(data[0].acceptedReason,grant.reason);
          assert.match(out.stdout,/Remove test data/);
          assert.match(out.stdout,/Accepted data loss: 1/);
        }else assert.match(out.stdout,/acceptedDataLoss: \[.*"resource":"Group"/);
      }
    }
  }
  responses.ListStackResources={StackResourceSummaries:[{LogicalResourceId:'Group',ResourceType:type,PhysicalResourceId:'old'}]};
  for(const DeletionPolicy of ['Retain','RetainExceptOnCreate','Snapshot','Delete']){
    responses.GetTemplate={TemplateBody:{Resources:{Group:{...logs('old'),DeletionPolicy}}}};
    const out=await execute(undefined,{stack:'app',delete:true});
    assert.equal(out.result.verdict,DeletionPolicy.startsWith('Retain')?'PASS':'BLOCKED',out.stdout);
  }
  file('next',{Resources:{}});
  assert.match((await run({},{stack:'app',template:file('next'),role},context)).stdout,/acceptedDataLoss:/);
  responses.SimulateCustomPolicy=input=>recorded(input,'explicitDeny');
  const duplicate=await execute([{...grant,reason:"Earlier reason"},grant]);
  assert.deepEqual(duplicate.result.unusedDataLoss,["app/Group delete — Remove test data"]);
  assert.match(duplicate.stdout,/Earlier reason/);
  assert.equal(duplicate.result.summary.acceptedDataLoss,1);
  const permissions=out=>out.result.steps[0].stacks[0].findings.filter(f=>f.check==='permission');
  const denied=await execute([grant]);
  assert.equal(denied.result.summary.acceptedDataLoss,1);
  assert.notEqual(denied.result.verdict,'PASS');
  assert.ok(permissions(denied).some(f=>f.decision==='explicitDeny'));
  assert.deepEqual(permissions(denied),permissions(await execute(undefined)));
});

// @verifies FR-018-01 DI-094-01
test('nested stack removal require the actual resource path',async t=>{
  const {file,exec,context}=setup(t,{DescribeType:nestedSchemas});
  file('child',{Resources:{Log:logs('old')}});
  file('parent',{Resources:{C:nested('child')}});
  const steps=[[stack('root','parent')],[{stack:'root',delete:true}]];
  const blocked=await exec(...steps);
  assert.equal(blocked.result.verdict,'BLOCKED',blocked.stdout);
  assert.deepEqual(blocked.result.steps[1].stacks.flatMap(r=>r.findings.filter(f=>f.check==='data').map(()=>r.stack)),['root/C']);
  const acceptedDataLoss=[{stack:'root/C',resource:'Log',change:'delete',reason:'Archive complete'}];
  const ok=await run({plan:file('plan',{role,acceptedDataLoss,steps:steps.map(stacks=>({stacks}))})},{},context);
  assert.equal(ok.result.verdict,'PASS',ok.stdout);
  assert.equal(ok.result.summary.acceptedDataLoss,1);
});

// @verifies DI-094-01 FR-018-01
test('unreviewed destructive changes share a stack notice without changing the verdict',async t=>{
  const {file,context,responses}=setup(t);
  const item=(Type,Key='old')=>({Type,Properties:{Key}});
  const Type='Example::Store::Entry';
  const old={A:item(Type),B:item(Type),C:{...item(Type),DeletionPolicy:'Retain'},
    D:{...item(Type),DeletionPolicy:'RetainExceptOnCreate'},E:item('AWS::CloudWatch::Alarm')};
  responses.DescribeStacks={Stacks:[{StackStatus:'CREATE_COMPLETE'}]};
  responses.DescribeType={Schema:{...schema,createOnlyProperties:['/properties/Key']}};
  responses.GetTemplate={TemplateBody:{Resources:old}};
  responses.ListStackResources={StackResourceSummaries:Object.entries(old).map(([LogicalResourceId,r])=>
    ({LogicalResourceId,ResourceType:r.Type,PhysicalResourceId:LogicalResourceId}))};
  const execute=()=>run({},{stack:'app',template:file('next',{Resources:{B:item(Type,'new')}}),role},context);
  const out=await execute();
  assert.equal(out.exitCode,0,out.stdout);
  assert.equal(out.result.verdict,'PASS');
  assert.equal(out.result.summary.error,0);
  assert.equal(out.result.summary.warning,0);
  assert.deepEqual(out.result.unchecked,['app: stored data not reviewed for delete A ('+Type+'), replace B ('+Type+')']);
  assert.equal(out.stdout.split('Unchecked: app: stored data not reviewed').length,2);
  responses.DescribeType={Schema:{...schema,conditionalCreateOnlyProperties:['/properties/Key']}};
  const conditional=await execute();
  assert.equal(conditional.result.verdict,'PASS',conditional.stdout);
  assert.equal(conditional.exitCode,0);
  assert.deepEqual(conditional.result.unchecked,['app: stored data not reviewed for delete A ('+Type+'), possible replace B ('+Type+')']);
});

// @verifies DI-094-01
test('opaque containers report that their contents were not inspected',async()=>{
  const {dataLoss}=await import('../dist/data-loss.js');
  for(const type of ['AWS::CloudFormation::StackSet','AWS::ServiceCatalog::CloudFormationProvisionedProduct']){
    for(const change of ['delete','replace']){
      const findings=[];
      dataLoss([],{summary:{}}).check({stack:'app',findings,changes:[{type,change,handlers:['delete'],logicalId:'Box'}]},1);
      assert.equal(findings[0].severity,'error');
      assert.match(findings[0].message,/Resources inside this container were not inspected/);
    }
  }
});

// @verifies DI-094-01 FR-018-01
test('instance deletions require an exact declaration but AMI replacements do not',async t=>{
  const Type='AWS::EC2::Instance';
  const server=ImageId=>({Type,Properties:{ImageId}});
  const current=server('ami-a');
  const {file,context}=setup(t,{
    DescribeStacks:{Stacks:[{StackStatus:'CREATE_COMPLETE'}]},
    ListStackResources:{StackResourceSummaries:[{LogicalResourceId:'Server',ResourceType:Type,PhysicalResourceId:'i-abc'}]},
    GetTemplate:{TemplateBody:{Resources:{Server:current}}},
    DescribeType:{Schema:{createOnlyProperties:['/properties/ImageId'],handlers:{
      create:{permissions:['ec2:RunInstances']},delete:{permissions:['ec2:TerminateInstances']}}}}
  });
  file('next',{Resources:{Server:server('ami-b')}});
  const execute=(op,change)=>run({plan:file('plan',{role,steps:[{stacks:[op]}],
    acceptedDataLoss:change?[{stack:'app',resource:'Server',change,reason:'Retire host'}]:[]})},{},context);
  const findings=out=>out.result.steps[0].stacks[0].findings.filter(f=>f.check==='data');
  for(const op of [stack('app'),{stack:'app',delete:true}]){
    const blocked=await execute(op);
    assert.equal(blocked.result.verdict,'BLOCKED',blocked.stdout);
    assert.match(findings(blocked)[0].message,/instance store.*EBS volumes.*termination/i);
    const wrong=await execute(op,'replace');
    assert.equal(findings(wrong)[0].severity,'error');
    assert.equal(wrong.result.unusedDataLoss.length,1);
    const accepted=await execute(op,'delete');
    assert.equal(accepted.result.verdict,'PASS',accepted.stdout);
    assert.equal(accepted.result.summary.acceptedDataLoss,1);
  }
  const replaced=await execute(stack('app','next'),'replace');
  assert.equal(replaced.result.steps[0].stacks[0].changes[0].change,'replace');
  assert.deepEqual(findings(replaced),[]);
  assert.equal(replaced.result.unusedDataLoss.length,1);
  assert.deepEqual(replaced.result.unchecked,[]);
  current.DeletionPolicy='Retain';
  const kept=await execute(stack('app'));
  assert.deepEqual(findings(kept),[]);
  assert.equal(kept.result.verdict,'PASS',kept.stdout);
});

// @verifies DI-094-01
test('deleting a parent checks the nested instance under its child path',async t=>{
  const {file,exec}=setup(t,{DescribeType:({TypeName})=>TypeName===nestedType?nestedSchemas({TypeName}):
    {Schema:{handlers:{create:{permissions:['ec2:RunInstances']},delete:{permissions:['ec2:TerminateInstances']}}}}});
  file('child',{Resources:{Server:{Type:'AWS::EC2::Instance',Properties:{ImageId:'ami-a'}}}});
  file('parent',{Resources:{C:nested('child')}});
  const out=await exec([stack('root','parent')],[{stack:'root',delete:true}]);
  const child=out.result.steps[1].stacks.find(row=>row.stack==='root/C');
  assert.ok(child.findings.some(f=>f.check==='data'&&f.logicalId==='Server'&&f.severity==='error'),out.stdout);
});

// @verifies DI-026-02 FR-002-03
test('bound logical requests for one new log group per existing stack',async t=>{
  const measure=process.env.REHEARSAL_TIMING==='1';
  const {context,plan,file,calls}=setup(t,{
    DescribeStacks:{Stacks:[{StackStatus:'CREATE_COMPLETE'}]},
    GetTemplate:{TemplateBody:{Resources:{}}},ListStackResources:{StackResourceSummaries:[]}
  });
  const call=context.connection.call;
  let active=0,waiting=0,first,trace,start;
  if(measure)context.connection.call=async(op,input)=>{
    const begin=performance.now();
    if(!active++)first=begin;
    await new Promise(resolve=>setTimeout(resolve,5));
    const end=performance.now();
    if(!--active)waiting+=end-first;
    trace.push([op,begin-start,end-start]);
    return call(op,input);
  };
  for(const stacks of [1,5,20,40]){
    const args=plan(Array.from({length:stacks},(_,i)=>{
      file('g'+i,{Resources:{Group:logs('log-'+i)}});
      return stack('app'+i,'g'+i);
    }));
    const samples=[];
    const expected={DescribeStacks:stacks,GetTemplate:stacks,ListStackResources:stacks,
      SimulateCustomPolicy:2*stacks,ListExports:1,DescribeType:1,GetRole:1,
      ListRolePolicies:1,ListAttachedRolePolicies:1,GetRolePolicy:1};
    for(let i=measure?-1:0;i<(measure?10:1);i++){
      calls.length=waiting=0;
      trace=[];
      start=performance.now();
      const out=await run(args,{},context);
      const elapsed=performance.now()-start;
      assert.equal(out.result.verdict,'PASS',out.stdout);
      const counts=Object.fromEntries(Object.entries(Object.groupBy(calls,c=>c.name)).map(([k,v])=>[k,v.length]));
      assert.deepEqual(counts,expected);
      if(measure&&i>=0)samples.push({elapsed,nonWaiting:elapsed-waiting,trace});
    }
    if(measure){
      function summary(key){
        const sorted=samples.map(s=>s[key]).sort((a,b)=>a-b);
        return {min:sorted[0],median:(sorted[4]+sorted[5])/2,max:sorted[9]};
      }
      writeFileSync('build/timing-'+stacks+'.json',JSON.stringify({node:process.version,platform:process.platform,
        arch:process.arch,delayMs:5,stacks,counts:expected,elapsed:summary('elapsed'),nonWaiting:summary('nonWaiting'),samples}));
    }
  }
});

// @verifies DI-026-02 FR-002-03
test('share three registry slots across distinct types and batch distinct SSM names',async t=>{
  let active=0,peak=0;
  const {context,file,plan,calls}=setup(t,{
    async DescribeType(){
      peak=Math.max(peak,++active);
      await new Promise(resolve=>setImmediate(resolve));
      active--;
      return {Schema:schema};
    },
    GetParameters:{Parameters:[]}
  });
  const types=['AWS::SNS::Topic','AWS::SQS::Queue','AWS::S3::Bucket',type,'AWS::DynamoDB::Table',type];
  const Parameters=Object.fromEntries(Array.from({length:12},(_,i)=>['Key'+i,
    {Type:'AWS::SSM::Parameter::Value<String>',Default:'/key'+(i%11)}]));
  file('mixed',{Parameters,Resources:Object.fromEntries(types.map((Type,i)=>['Item'+i,{Type}]))});
  const result=await snapshot(plan([stack('mixed','mixed')]),{out:file('snap')},context);
  assert.deepEqual(result,{exitCode:0});
  assert.equal(peak,3);
  const names=calls.filter(c=>c.name==='DescribeType').map(c=>c.input.TypeName);
  assert.deepEqual(names.sort(),[...new Set(types)].sort());
  const batches=calls.filter(c=>c.name==='GetParameters').map(c=>c.input.Names);
  assert.deepEqual(batches.map(b=>b.length).sort((a,b)=>a-b),[1,10]);
  assert.deepEqual(new Set(batches.flat()),new Set(Object.values(Parameters).map(p=>p.Default)));
});

// @verifies DI-094-01
test('describe the actual data loss and only require empty buckets on deletion',async()=>{
  const {dataLoss}=await import('../dist/data-loss.js');
  for(const type of ['AWS::S3::Bucket','AWS::DynamoDB::Table']){
    for(const handlers of [['delete'],['create'],['create','delete']]){
      const change=handlers[0]==='delete'?'delete':'replace';
      const findings=[];
      dataLoss([],{summary:{}}).check({stack:'app',findings,changes:[{type,change,handlers,logicalId:'Storage'}]},1);
      assert.equal(findings[0].severity,"error");
      const {message}=findings[0];
      assert.match(message,change==='delete'?/^Data will be deleted\./:/^Replacement will start with empty storage\./);
      assert.equal(message.includes('Deletion fails unless the resource is empty.'),
        type==='AWS::S3::Bucket'&&handlers.includes('delete'));
    }
  }
});

// @verifies DI-091-01 DI-013-01
test('only text loss affecting the selected immutable value warns about replacement',async t=>{
  const Type='AWS::RDS::DBInstance';
  const db=(index,sep,text)=>({Resources:{DB:{Type,Properties:{
    DBName:{'Fn::Select':[index,{'Fn::Split':[sep,text]}]}
  }}}});
  const {file,exec,responses}=setup(t,{
    DescribeStacks:{Stacks:[{StackStatus:'CREATE_COMPLETE'}]},
    DescribeType:{Schema:{...schema,createOnlyProperties:['/properties/DBName']}},
    ListStackResources:{StackResourceSummaries:[{LogicalResourceId:'DB',ResourceType:Type,PhysicalResourceId:'old'}]}
  });
  for(const [index,sep,text,warn] of [
    [0,'-','x-本番-end',false],[0,'-','x-検証-end',false],
    [1,'-','x-本番-end',true],[0,'、','x、本番、end',true]
  ]){
    responses.GetTemplate={TemplateBody:db(index,sep==='、'?'?':sep,sep==='、'?'x????end':'x-??-end')};
    file('next',db(index,sep,text));
    const out=await exec([stack('live','next')]);
    const row=out.result.steps[0].stacks[0];
    assert.equal(out.exitCode,warn?1:0,out.stdout);
    assert.equal(row.findings.some(f=>f.severity==='warning'),warn,out.stdout);
    if(!warn){
      assert.equal(row.changes[0].change,'none');
      assert.deepEqual(out.result.unchecked??[],[]);
    }
  }
});

// @verifies DI-092-01 FR-017-06
test('parser diagnostics never echo input in run or snapshot output',async t=>{
  const {file,context,plan}=setup(t);
  const marker='HIDDEN_MARKER';
  const safe=(out,source)=>{
    assert.equal(out.exitCode,1);
    assert.ok(!JSON.stringify(out).includes(marker));
    const text=out.stderr??out.stdout;
    assert.ok(text.includes(source+' line '),text);
    if(out.stderr)assert.ok(out.stderr.startsWith(source+' line '),text);
    assert.match(text,/line \d+ column \d+:/);
    assert.doesNotMatch(text,/SHA-256/);
  };
  for(const source of ['steps:\n  '+marker+'\n  invalid: item','steps: *'+marker,'steps: ['+marker]){
    const args={plan:file('invalid',source)};
    const json=file('report');
    safe(await run(args,{json},context),args.plan);
    assert.ok(!readFileSync(json,'utf8').includes(marker));
    safe(await snapshot(args,{out:file('out')},context),args.plan);
  }
  const args=plan([stack('app','broken')]);
  file('broken','Resources: ['+marker);
  safe(await run(args,{json:file('report')},context),'broken');
  const capture=await snapshot(args,{out:file("out")},context);
  assert.ok(!JSON.stringify(capture).includes(marker));
  if(!capture.exitCode)assert.ok(!readFileSync(file("out"),"utf8").includes(marker));
  file('child.yaml','Resources: ['+marker);
  file('broken',{Resources:{Child:nested('child.yaml')}});
  safe(await run(args,{},context),'child.yaml');
  file('broken',{Resources:{}});
  for(const text of ['{\n"key":'+marker+'}','{"'+marker+'":1,}']){
    safe(await run(args,{snapshot:file('state',text)},context),file('state'));
  }
  const fixture=setup(t,{GetRolePolicy:{PolicyDocument:'{"secret":'+marker+'}'}});
  safe(await snapshot(fixture.plan([stack('app')]),{out:file('out')},fixture.context),'policy document of role CfnDeploy');
});

// @verifies DI-092-01 DI-068-01
test('control characters are visible on terminals and preserved in JSON',async t=>{
  const {file,context}=setup(t);
  const injected='  ::a\nFORGED\r\u001b[31m\u009b\u2028\u202e\u2066';
  file('template',{Resources:{[injected]:logs('name')}});
  const args={plan:file('plan',{role,steps:[{stacks:[stack(injected,'template')]}],
    acceptedDataLoss:[{stack:'app',resource:'Log',change:'delete',reason:injected}]})};
  const json=file('result');
  const out=await run(args,{json},context);
  assert.ok(out.stdout.includes('\\u003a:a\\u000aFORGED\\u000d\\u001b[31m\\u009b\\u2028\\u202e\\u2066'),out.stdout);
  assert.doesNotMatch(out.stdout,/^\s*::/m);
  assert.doesNotMatch(out.stdout,/\nFORGED|[\r\u001b\u009b\u2028]/);
  assert.equal(read(json).steps[0].stacks[0].stack,injected);
  assert.equal(read(json).steps[0].stacks[0].changes[0].logicalId,injected);
  assert.ok(read(json).unusedDataLoss[0].endsWith(injected));
});

// @verifies DI-070-01 DI-025-01
test('reports and snapshots are owner-only even on overwrite',async t=>{
  const {file,context,plan}=setup(t);
  for(const command of [run,snapshot]){
    const path=file(command.name);
    for(const existing of [false,true]){
      if(existing)chmodSync(path,0o644);
      const result=await command(plan([stack('demo')]),command===run?{json:path}:{out:path},context);
      assert.equal(result.exitCode,0,result.stderr);
      assert.ok(read(path));
      assert.equal(statSync(path).mode&0o777,0o600);
    }
  }
});

// @verifies DI-034-01
test('only a definite absence of CloudFormation in execution trust blocks a run',async t=>{
  const {responses,exec}=setup(t);
  const statement={Effect:'Allow',Action:'sts:AssumeRole',Principal:{Service:'lambda.amazonaws.com'}};
  for(const [s,blocked] of [[statement,true],[{...statement,Principal:{Service:['lambda.amazonaws.com','cloudformation.amazonaws.com']}},false],
    [{...statement,Principal:{Service:'cloudformation.us-east-1.amazonaws.com'}},false],
    [{...statement,Principal:{Service:'cloudformation.amazonaws.com.cn'}},false],
    [{...statement,Condition:{}},false],[{...statement,Principal:'*'},false],[{...statement,NotPrincipal:{}},false],[{},false]]){
    responses.GetRole={Role:{Arn:role,AssumeRolePolicyDocument:{Statement:[s]}}};
    const out=await exec([stack('demo')]);
    assert.equal(out.result.verdict,blocked?'BLOCKED':'PASS',out.stdout);
  }
});

// @verifies DI-034-01 DI-082-01 FR-002-03
test('execution policies across parent, peer, preceding and nested operations',async t=>{
  const action='logs:CreateLogGroup';
  const allow={Effect:'Allow',Action:action,Resource:'*'};
  const other={Effect:'Allow',Action:['iam:*','cloudformation:*'],Resource:'*'};
  const deny={...allow,Effect:'Deny'};
  const policy=(name,Statement)=>({Type:'AWS::IAM::RolePolicy',Properties:{
    RoleName:'CfnDeploy',PolicyName:name,PolicyDocument:{Statement}}});
  const {file,plan,context,calls}=setup(t,{SimulateCustomPolicy:r=>({
    EvaluationResults:r.ActionNames.map(EvalActionName=>{
      function decide(docs){
        const statements=docs.flatMap(d=>JSON.parse(d).Statement).filter(s=>[s.Action].flat().some(a=>iamPattern(a,EvalActionName)));
        return statements.some(s=>s.Effect==='Deny')?'explicitDeny':statements.length?'allowed':'implicitDeny';
      }
      const answer=decide(r.PolicyInputList);
      return {EvalActionName,EvalDecision:answer==='allowed'&&r.PermissionsBoundaryPolicyInputList?
        decide(r.PermissionsBoundaryPolicyInputList):answer};
    })
  })});
  const log={Log:logs('actual')};
  file('logs',{Resources:log});
  const managed='arn:aws:iam::123456789012:policy/';
  for(const mode of ['parent','peer','preceding','nested'])for(const change of
      ['grant','revoke','move','deny','order','boundary','managed','both denied','widen','narrow','rename']){
    const wide=[{...allow,Action:'*'}];
    const before=change==='narrow'?wide:change==='grant'||change==='both denied'?[other]:[allow,other];
    const after=change==='widen'?wide:['narrow','rename'].includes(change)?[allow,other]:
      change==='deny'?[allow,other,deny]:change==='order'?[other,{...allow,Sid:'New'}]:
      change==='grant'?[allow,other]:[other];
    const old={P1:policy('P1',before)},fresh={P1:policy('P1',after)};
    if(change==='move')fresh.P2=policy('P2',[allow]);
    if(change==='rename')fresh.P1=policy('P2',after);
    const execution={arn:role,policies:[{name:'P1',document:{Statement:before}}],managed_policy_arns:[]};
    if(change==='boundary'||change==='managed'){
      const field=change==='boundary'?'PermissionsBoundary':'ManagedPolicyArns';
      const provider=id=>({Type:'AWS::IAM::Role',Properties:{RoleName:'CfnDeploy',
        [field]:change==='boundary'?managed+id:[managed+id]}});
      delete old.P1;delete fresh.P1;
      old.R=provider('A');fresh.R=provider('B');
      if(change==='boundary')execution.boundary_arn=managed+'A';
      else {execution.managed_policy_arns=[managed+'A'];execution.policies=[{name:'base',document:{Statement:[other]}}];}
    }
    const environment={region:'us-east-1',account:'123456789012',absent_stacks:['peer','root/C'],
      stacks:{root:{status:'CREATE_COMPLETE',template:{Resources:old},resources:Object.entries(old).map(([logical_id,r])=>({
        logical_id,type:r.Type,physical_id:r.Properties.RoleName==='CfnDeploy'&&logical_id==='R'?'CfnDeploy':logical_id}))}},
      roles:{CfnDeploy:execution},managed_policies:{[managed+'A']:{document:identity},[managed+'B']:{document:{Statement:[other]}}},
      schemas:{[type]:schema,[nestedType]:handlers('cloudformation','Stack'),'AWS::IAM::RolePolicy':handlers('iam','RolePolicy'),
        'AWS::IAM::Role':handlers('iam','Role')}};
    const op=stack('root','root'),peer=stack('peer','logs');
    file('root',{Resources:{...fresh,...(mode==='parent'?log:mode==='nested'?{C:nested('logs')}:{})}});
    calls.length=0;
    const args=mode==='preceding'?plan([op],[peer]):plan(mode==='peer'?[op,peer]:[op]);
    const out=await run(args,{snapshot:file('stored',environment)},context);
    const row=out.result.steps.at(-1).stacks.at(-1);
    const finding=row.findings.find(f=>f.action===action);
    const label=mode+' '+change+' '+out.stdout;
    const expected=['order','widen','narrow'].includes(change)?'none':change==='both denied'?'error':
      mode==='preceding'?(['grant','move','rename'].includes(change)?'none':'error'):'warning';
    assert.equal(finding?.severity,expected,label);
    if(expected==='warning')assert.match(finding.message,/Depending on order/,label);
    const questions=calls.filter(c=>c.input.ContextEntries&&c.input.ActionNames.includes(action));
    const limit=mode==='preceding'||change==='order'?1:['move','rename','managed'].includes(change)?4:2;
    assert.ok(questions.length>0&&questions.length<=limit,label);
  }
});

// @verifies DI-034-01
test('generated role names match an execution role only by recorded physical ID',async t=>{
  const {file,context}=setup(t);
  const name='acme-dev-cf-execution',execution=role.replace('CfnDeploy',name);
  const Type='AWS::IAM::Role';
  const make=Path=>({Parameters:{Path:{Type:'AWS::SSM::Parameter::Value<String>',Default:'/path'}},
    Resources:{cf:{Type,Properties:{Path}}}});
  const current=make('/');
  const proposed=make({Ref:'Path'});
  proposed.Resources.Log=logs('demo');
  file('new',proposed);
  const args={plan:file('plan',{role:execution,steps:[{stacks:[stack('acme-dev','new')]}]})};
  for(const physical_id of [undefined,'acme-dev-cf-1234',name]){
    const state={region:'us-east-1',account:'123456789012',ssm_parameters:['/path'],
      roles:{[name]:{arn:execution,policies:[{name:'allow',document:identity}],managed_policy_arns:[]}},
      schemas:{[type]:schema,[Type]:{...handlers('iam','Role'),createOnlyProperties:['/properties/Path']}},
      absent_stacks:physical_id?[]:['acme-dev'],
      stacks:physical_id?{'acme-dev':{status:'CREATE_COMPLETE',template:current,
        resources:[{type:Type,logical_id:'cf',physical_id,arn:role.replace('CfnDeploy',physical_id)}]}}:{}};
    const out=await run(args,{snapshot:file('state',state)},context);
    const findings=out.result.steps[0].stacks[0].findings;
    assert.equal(findings.some(f=>f.message.includes('Execution role changes')),physical_id===name,out.stdout);
    if(physical_id!==name)assert.ok(findings.some(f=>f.action==='logs:CreateLogGroup'&&f.decision==='allowed'),out.stdout);
  }
});

// @verifies DI-092-01 DI-070-01
test('escape workflow commands and preserve device modes',async t=>{
  const {file,context,plan}=setup(t);
  const injected='  ##[error]message';
  const args=plan([stack(injected)]);
  const json=file('result');
  const out=await run(args,{json},context);
  assert.ok(out.stdout.includes('\\u0023#[error]message'),out.stdout);
  assert.equal(read(json).steps[0].stacks[0].stack,injected);
  const mode=statSync('/dev/null').mode;
  assert.equal((await run(args,{json:'/dev/null'},context)).exitCode,0);
  assert.equal(statSync('/dev/null').mode,mode);
});

// @verifies DI-037-01
test('list unreviewed endpoints only for matching execution conditions once per stack',async t=>{
  const {responses,file,exec}=setup(t);
  file('template',{Resources:{A:logs('one'),B:logs('two')}});
  file('second',{Resources:{C:logs('three')}});
  responses.DescribeType={Schema:{primaryIdentifier:['/properties/LogGroupName'],handlers:{create:{permissions:['zeta:Create','alpha:Create','zeta:Update','notifications:Read','iam:GetRole']}}}};
  const grant=identity.Statement[0];
  const restricted={...grant,Condition:{StringEquals:{'AWS:requestedRegion':'us-east-1'}}};
  for(const [source,statement,expected] of [
    ['inline',grant,''],['inline',{...restricted,Action:'other:*'},''],
    ['inline',{...restricted,Action:'alpha:*'},'alpha'],
    ['inline',{...restricted,Effect:'Deny',Action:'zeta:Create'},'zeta'],
    ['boundary',{Effect:'Allow',NotAction:'zeta:*',Resource:'*',Condition:restricted.Condition},'alpha'],
    ['inline',restricted,'alpha, zeta']
  ]){
    const document={Statement:[grant,statement]};
    responses.GetRolePolicy={PolicyDocument:source==='inline'?document:identity};
    const boundary='arn:aws:iam::123456789012:policy/Limit';
    responses.GetRole={Role:{Arn:role,...source==='boundary'?{PermissionsBoundary:{PermissionsBoundaryArn:boundary}}:{}}};
    responses.GetPolicy={Policy:{DefaultVersionId:'v1'}};
    responses.GetPolicyVersion={PolicyVersion:{Document:document}};
    const out=await exec([stack('app','template'),stack('peer','second')]);
    assert.equal(out.result.verdict,'PASS',out.stdout);
    assert.deepEqual(out.result.unchecked,expected?['app','peer'].map(name=>name+': endpoint region not reviewed for '+expected):[],out.stdout);
  }
});

// @verifies DI-014-02
test('a dependency cycle blocks a rehearsal without disclosing property values',async t=>{
  const {file,exec}=setup(t);
  file('cycle',{Resources:{A:{...logs('private-name'),DependsOn:'B'},B:logs({Ref:'A'})}});
  const {result}=await exec([stack('demo','cycle')]);
  assert.equal(result.verdict,'BLOCKED');
  assert.deepEqual(result.steps[0].stacks[0].findings.filter(f=>f.check==='reference').map(f=>f.message),
    ['Circular dependency: A -> B -> A']);
});

// @verifies DI-014-02 DI-082-01
test('check dependencies in the child after expanding the SAM function URL',async t=>{
  const {file,exec}=setup(t,{DescribeType:({TypeName})=>TypeName===nestedType?nestedSchemas({TypeName}):
    {Schema:handlers(TypeName.split('::')[1].toLowerCase(),TypeName.split('::')[2])}});
  file('child',{Transform:'AWS::Serverless-2016-10-31',Resources:{
    Job:{Type:'AWS::Serverless::Function',Properties:{Runtime:'nodejs22.x',InlineCode:'return 1',
      Handler:'index.run',Role:role+'App',FunctionUrlConfig:{AuthType:'AWS_IAM'},
      Environment:{Variables:{URL:{'Fn::GetAtt':['JobUrl','FunctionUrl']}}}}}
  }});
  file('parent',{Resources:{Nested:nested('child'),Job:logs('unrelated')}});
  const {result}=await exec([stack('demo','parent')]);
  const child=result.steps[0].stacks.find(r=>r.stack==='demo/Nested');
  assert.equal(child.verdict,'BLOCKED');
  assert.ok(child.findings.some(f=>f.severity==='error' &&
    /^Circular dependency: (Job -> JobUrl -> Job|JobUrl -> Job -> JobUrl)$/.test(f.message)),JSON.stringify(child.findings));
});

// @verifies DI-100-01
test('count each removal and replacement per step, preserve policies and summarize causes without values',async t=>{
  const Type='AWS::SNS::Subscription';
  const entry=(v,extra={})=>({Type,Properties:{Endpoint:v,Protocol:v,FilterPolicy:v},...extra});
  const {file,context,plan}=setup(t,{DescribeType:()=>({Schema:{...schema,
    createOnlyProperties:['/properties/Endpoint','/properties/Protocol'],
    conditionalCreateOnlyProperties:['/properties/FilterPolicy']}})});
  const resources={Change:entry('a'),Maybe:entry('a'),Gone:entry('a'),
    Keep:entry('a',{DeletionPolicy:'Retain'}),Retain:entry('a',{DeletionPolicy:'RetainExceptOnCreate'})};
  file('one',{Resources:resources});
  const Maybe=entry('a');
  Maybe.Properties.FilterPolicy='changed';
  file('two',{Resources:{Change:entry('private-value'),Maybe}});
  file('three',{Resources:{Change:entry('c'),Maybe}});
  const json=file('result');
  const r=await run(plan(...['one','two','three'].map(k=>[stack('app',k)])),{json},context);
  const data=read(json);
  assert.equal(data.summary.replacements,2,r.stdout);
  assert.equal(data.summary.possibleReplacements,1);
  assert.equal(data.summary.deletions,1);
  assert.equal(data.summary.retained,2);
  assert.equal(data.steps[1].stacks[0].changes.find(c=>c.logicalId==='Maybe').possibleReplacement,true);
  assert.match(r.stdout,/Replacements \(2\): app\/Change \(Endpoint, Protocol, FilterPolicy\), app\/Change/);
  assert.match(r.stdout,/Possible replacements \(1\): app\/Maybe \(FilterPolicy\)\nDeletions \(1\): app\/Gone\nRemoved from stack, retained \(2\): app\/Keep, app\/Retain\nChecked:/);
  assert.doesNotMatch(r.stdout,/private-value/);
  const empty=await run(plan([stack('app')]),{},context);
  assert.equal(empty.exitCode,0);
  assert.doesNotMatch(empty.stdout,/Replacements \(|Possible replacements \(|Deletions \(|Removed from stack/);
  assert.equal(empty.result.summary.replacements,0);
});

// @verifies DI-100-01
test('removal counts preserve verdicts, conditional steps and exit codes',async t=>{
  for(const [decision,verdict] of [['allowed','PASS'],['implicitDeny','INDETERMINATE'],['explicitDeny','BLOCKED']]){
    const {file,plan,context}=setup(t,{SimulateCustomPolicy:r=>recorded(r,
      r.ActionNames.includes('logs:DeleteLogGroup') && r.ContextEntries ? decision : 'allowed')});
    file('start',{Resources:Object.fromEntries(Array.from({length:7},(_,i)=>['Sub'+i,{Type:'AWS::SNS::Subscription'}]))});
    const json=file('counts');
    const out=await run(plan([stack('app','start')],[stack('app'),...(verdict==='BLOCKED'?[{stack:'missing',delete:true}]:[])],[stack('last')]),{json},context);
    const data=read(json);
    assert.equal(data.verdict,verdict,out.stdout);
    assert.equal(out.exitCode,Number(verdict!=='PASS'));
    assert.equal(data.steps[2].verdict,verdict==='PASS'?'PASS':'CONDITIONAL_PASS');
    assert.equal(data.summary.deletions,7);
    assert.match(out.stdout,/Deletions \(7\): app\/Sub0, app\/Sub1, app\/Sub2, app\/Sub3, app\/Sub4, \+2\nChecked: /);
    assert.ok(out.stdout.includes('\n'+verdict+' — errors: '));
  }
});
