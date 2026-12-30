import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {run,snapshot} from '../dist/index.js';
import {checkExternalNames,checkCapabilities} from '../dist/preflight.js';
import {resourceIdentity,unknown} from '../dist/names.js';

const role='arn:aws:iam::123456789012:role/Deploy';
const log=name=>({Type:'AWS::Logs::LogGroup',Properties:{LogGroupName:name}});
const iam={Type:'AWS::IAM::Role',Properties:{RoleName:'Named'}};
const named='CAPABILITY_NAMED_IAM',basic='CAPABILITY_IAM',expand='CAPABILITY_AUTO_EXPAND';
const blank={template:{Resources:{}}};
const expandWarning='CAPABILITY_AUTO_EXPAND is required for direct creation or update and can safely be specified for change sets, where it has no effect.';
function fail(name){throw Object.assign(Error('SECRET_MARK not authorized to perform: logs:DescribeLogGroups on resource: SECRET_MARK'),{name});}
function setup(t,read,existing,prior=[named],list){
  const dir=mkdtempSync(join(tmpdir(),'preflight-'));
  t.after(()=>rmSync(dir,{recursive:true}));
  const file=(name,value)=>{
    const path=join(dir,name);
    if(value)writeFileSync(path,JSON.stringify(value));
    return path;
  };
  const calls=[];
  const context={connection:{region:'us-east-1',async call(op,input){
    calls.push([op,input]);
    switch(op){
      case 'cloudformation:DescribeStacks':
        if(!existing)throw Error('Stack does not exist');
        return {Stacks:[{StackStatus:'CREATE_COMPLETE',Capabilities:prior??undefined,EnableTerminationProtection:false}]};
      case 'cloudformation:GetTemplate':return {TemplateBody:existing};
      case 'cloudformation:ListStackResources':return {StackResourceSummaries:Object.entries(existing.Resources).map(([LogicalResourceId,r])=>({
        LogicalResourceId,ResourceType:r.Type,PhysicalResourceId:r.Properties?.RoleName??r.Properties?.LogGroupName??'GeneratedRole'}))};
      case 'cloudformation:ListExports':return {};
      case 'cloudformation:DescribeType':{
        const primaryIdentifier=['/properties/'+(input.TypeName===iam.Type?'RoleName':'LogGroupName')];
        const handler={permissions:['logs:CreateLogGroup']};
        return {Schema:JSON.stringify({primaryIdentifier,createOnlyProperties:primaryIdentifier,handlers:{create:handler,update:handler,delete:handler}})};
      }
      case 'cloudformation:ListResources':return list(input);
      case 'cloudformation:GetResource':return read(input.Identifier);
      case 'iam:GetRole':return {Role:{Arn:role}};
      case 'iam:ListRolePolicies':return {PolicyNames:['grant']};
      case 'iam:ListAttachedRolePolicies':return {};
      case 'iam:GetRolePolicy':return {PolicyDocument:{Statement:[{Effect:'Allow',Action:'*',Resource:'*'}]}};
      case 'iam:SimulateCustomPolicy':return {EvaluationResults:input.ActionNames.map(EvalActionName=>({EvalActionName,EvalDecision:'allowed'}))};
      default:throw Error(op);
    }
  }}};
  const plan=(Resources,capabilities,override)=>({plan:file('plan',{role,capabilities,stacks:[
    {stack:'App',template:file('app',{Resources}),capabilities:override}]})});
  return {context,file,calls,plan,reads:()=>calls.filter(([op])=>op==='cloudformation:GetResource').map(([,i])=>i.Identifier)};
}
const findings=response=>response.result.steps.flatMap(step=>step.stacks.flatMap(row=>row.findings.filter(f=>f.severity!=='none')));

// @verifies DI-019-01 DI-023-01 DI-024-01 FR-002-03
test('capture only outcomes, group failures and replay without new inventory reads',async t=>{
  const {context,calls,file,plan,reads}=setup(t,id=>{
    if(id==='taken')return {ResourceDescription:{Properties:'SECRET_MARK'}};
    if(id==='empty')return {};
    if(id==='other')throw 'SECRET_MARK';
    fail(id);
  });
  const ids=['taken','ResourceNotFoundException','InvalidRequestException','UnsupportedActionException',
    'AccessDenied','AccessDeniedException','TypeNotFoundException','ThrottlingException','empty','other'];
  const args=plan(Object.fromEntries(ids.map(id=>[id,log(id)])));
  const live=await run(args,{json:file('json')},context);
  assert.equal(live.result?.verdict,'BLOCKED',live.stderr);
  assert.deepEqual(reads(),ids);
  const names=findings(live).filter(f=>f.check==='name');
  assert.equal(names.length,2);
  assert.equal(names[0].logicalId,'taken');
  assert.match(names[0].message,/already exists.*if you own it/);
  assert.equal(names[1].severity,'warning');
  assert.equal(names[1].message,'Could not check for existing resources: '+ids.slice(2).join(', ')+'. Missing actions: logs:DescribeLogGroups.');
  calls.length=0;
  const out=file('snapshot');
  assert.deepEqual(await snapshot(args,{out},context),{exitCode:0});
  assert.deepEqual(reads(),ids);
  assert.ok(calls.every(([op])=>!op.startsWith('iam:Simulate')));
  const text=readFileSync(out,'utf8');
  assert.doesNotMatch(JSON.stringify(live)+text+readFileSync(file('json'),'utf8'),/SECRET_MARK/);
  calls.length=0;
  assert.deepEqual(findings(await run(args,{snapshot:out},context)),findings(live));
  const old=JSON.parse(text);
  delete old.resource_checks;
  const replay=await run(args,{snapshot:file('old',old)},context);
  assert.equal(replay.result.verdict,'INDETERMINATE');
  assert.match(replay.stdout,/Missing actions: unknown/);
  assert.match(replay.stdout,/Refresh the snapshot/);
  assert.ok(calls.every(([op])=>op==='iam:SimulateCustomPolicy'));
});

// @verifies DI-019-01 DI-054-01 FR-002-03
test('updates respect prior acknowledgement, only renames require a read',async t=>{
  const {context,plan,reads}=setup(t,()=>fail('ResourceNotFoundException'),{Resources:{Logs:log('old'),Role:iam}});
  const modified=log('old');
  modified.Properties.RetentionInDays=7;
  const update=await run(plan({Logs:modified,Role:iam}),{},context);
  assert.deepEqual(findings(update),[]);
  assert.deepEqual(reads(),[]);
  await run(plan({Logs:log('new'),Role:iam}),{},context);
  assert.deepEqual(reads(),['new']);
});

// @verifies DI-054-01
test('explicit stack acknowledgements replace plan defaults, including empty lists',async t=>{
  const {context,file,plan,reads}=setup(t,()=>fail('ResourceNotFoundException'));
  const check=async (...args)=>findings(await run(plan(...args),{},context)).filter(f=>f.message.includes('CAPABILITY'));
  assert.deepEqual(await check({Logs:log('new')}),[]);
  assert.equal((await check({Role:iam}))[0].severity,'warning');
  assert.equal((await check({Role:iam},[named],[]))[0].severity,'error');
  assert.equal((await check({Role:iam},[basic]))[0].severity,'error');
  assert.deepEqual(await check({Role:iam},[basic],[named]),[]);
  assert.deepEqual(await check({Role:iam},[named]),[]);
  const template=file('single',{Resources:{Role:iam}});
  assert.deepEqual(findings(await run({},{stack:'App',role,template,capability:[named]},context)),[]);
  const count=reads().length;
  for(const args of [[{},['BAD']],[{},[],['BAD']]]){
    const result=await run(plan(...args),{},context);
    assert.ok(result.exitCode);
  }
  assert.equal(reads().length,count);
});

// @verifies DI-054-01 DI-082-01
test('root checks child IAM, SAM, inline transforms and deleted children once',()=>{
  const proposal=(Resources,Transform)=>({before:blank,next:{template:{Transform}},after:{template:{Resources,Transform}},findings:[]});
  const parent=proposal({});
  const child=proposal({Policy:{Type:'AWS::IAM::Policy'}},'AWS::Serverless-2016-10-31');
  checkCapabilities(parent,[child,{before:blank,after:blank}]);
  assert.deepEqual(parent.findings.map(f=>f.message),['Required capabilities: '+basic+'. Specify them in the plan.',expandWarning]);
  for(const cap of [basic,named]){
    parent.next.capabilities=[cap,expand];
    parent.findings=[];
    checkCapabilities(parent,[child]);
    assert.deepEqual(parent.findings,[]);
  }
  const inline=proposal({Role:iam});
  inline.after.inlineTransform=true;
  parent.next.capabilities=[basic];
  checkCapabilities(parent,[inline], [basic]);
  assert.equal(parent.findings[0].severity,'error');
  assert.equal(parent.findings[0].message,'Required capabilities: '+named+'. Specify them in the plan.');
  assert.equal(parent.findings[1].message,expandWarning);
  checkCapabilities({},[inline]);
});

// @verifies DI-019-01 DI-023-01 FR-002-03
test('Cloud Control uses resolved identifiers and never sends generated suffixes',async()=>{
  const env={region:'ap-northeast-1',partition:'aws',account:'123456789012',stacks:{},schemas:{}};
  const arn=service=>'arn:aws:'+service+':'+env.region+':'+env.account+':';
  const rows=[
    ['Logs::LogGroup','LogGroupName'],['Lambda::Function','FunctionName'],['IAM::Role','RoleName'],
    ['S3::Bucket','BucketName'],['DynamoDB::Table','TableName'],['SNS::Topic','TopicName','TopicArn',arn('sns')+'test'],
    ['SQS::Queue','QueueName','QueueUrl','https://sqs.ap-northeast-1.amazonaws.com/123456789012/test'],
    ['SSM::Parameter','Name'],['CloudWatch::Alarm','AlarmName'],['Events::Rule','Name','Arn',arn('events')+'rule/test'],
    ['ECS::Cluster','ClusterName'],['RDS::DBInstance','DBInstanceIdentifier'],['KMS::Alias','AliasName'],
    ['StepFunctions::StateMachine','StateMachineName','Arn',arn('states')+'stateMachine:test'],
    ['IAM::ManagedPolicy','ManagedPolicyName','PolicyArn','arn:aws:iam::123456789012:policy/sub/test'],
    ['SecretsManager::Secret','Name','Arn',null]
  ];
  const Resources={},identities=new Map(),changes=[],expected=[];
  function add(id,Type,Properties,keys,expectedId,readOnlyProperties=[]){
    const resource=Resources[id]={Type,Properties};
    identities.set(id,resourceIdentity(env,'App',id,resource,['create']));
    changes.push({logicalId:id,change:'create'});
    env.schemas[Type]={primaryIdentifier:keys.map(k=>'/properties/'+k),readOnlyProperties};
    if(expectedId!=null)expected.push({TypeName:Type,Identifier:expectedId});
  }
  for(const [type,key,primary=key,value='test'] of rows)
    add(key+type,'AWS::'+type,{[key]:'test',Path:'/sub/'},[primary],value,primary===key?[]:['/properties/'+primary]);
  add('Auto','AWS::Logs::LogGroup',{},['LogGroupName']);
  add('Empty','Vendor::Type::Single',{Key:''},['Key']);
  add('Object','Vendor::Type::Single',{Key:{}},['Key']);
  add('Single','Vendor::Type::Single',{Key:'x|y'},['Key'],'x|y');
  add('ReadOnly','AWS::SNS::Topic',{TopicName:'own',TopicArn:'ignored'},['TopicArn'],arn('sns')+'own',['/properties/TopicArn']);
  add('Unknown','AWS::S3::Bucket',{BucketName:unknown},['BucketName']);
  add('Wildcard','AWS::S3::Bucket',{BucketName:'*'},['BucketName']);
  add('Composite','Vendor::Type::Pair',{A:1,B:'x'},['B','A'],'x|1');
  add('Escaped','Vendor::Type::Pair',{A:1,B:'x|y'},['B','A'],'{"B":"x|y","A":"1"}');
  add('Partial','Vendor::Type::Pair',{A:1},['B','A']);
  add('Generated','AWS::EC2::SecurityGroup',{GroupName:'test'},['GroupId']);
  const p={after:{template:{Resources},identities},changes,findings:[]};
  const calls=[];
  await checkExternalNames({env},[p,{invalid:true}],new Set(),{},async(op,input)=>{
    if(op==='cloudformation:ListResources')return {ResourceDescriptions:[]};
    calls.push(input);
    if(['Logs::LogGroup','IAM::Role','S3::Bucket','Lambda::Function','DynamoDB::Table'].includes(input.TypeName.slice(5)))
      return {ResourceDescription:{Properties:'SECRET_MARK'}};
    fail('ResourceNotFoundException');
  });
  assert.deepEqual(calls,expected);
  assert.equal(p.findings.length,5);
  assert.ok(p.findings.every(f=>f.severity==='error' && f.message.includes('if you own it')));
  calls.length=0;
  p.findings=[];
  await checkExternalNames({env},[p],new Set(),{},async(op,input)=>{
    if(op==='cloudformation:ListResources')return {ResourceDescriptions:[]};
    calls.push(input);fail('ResourceNotFoundException');
  });
  assert.deepEqual(calls,expected);
  assert.deepEqual(p.findings,[]);
});

// @verifies DI-019-01 FR-002-03
test('ledger resolves simultaneous claims, release and retention before external reads',async t=>{
  const {file,context,reads}=setup(t,()=>fail('ResourceNotFoundException'));
  const stack=(name,resources)=>({stack:name,template:file(name+Object.keys(resources).join(''),{Resources:resources})});
  const old=stack('First',{Free:log('free'),Keep:{...log('keep'),DeletionPolicy:'Retain'}});
  const empty=stack('First',{});
  const reuse=stack('Second',{Free:log('free'),Keep:log('keep')});
  const duplicate=stack('Third',{A:log('duplicate'),B:log('duplicate')});
  const plan=file('ordered',{role,steps:[[old],[empty],[reuse,duplicate]].map(stacks=>({stacks}))});
  const result=await run({plan},{},context);
  assert.deepEqual(reads(),['free','keep']);
  const names=findings(result).filter(f=>f.check==='name');
  assert.equal(names.filter(f=>f.message.includes('duplicate')).length,2);
  assert.equal(names.filter(f=>f.message.includes('keep')).length,1);
  assert.ok(!names.some(f=>f.message.includes('free')));
});

// @verifies DI-054-01 DI-082-01 FR-004-02
test('distinguish all IAM types from references and independent transforms',()=>{
  for(const [type,key] of Object.entries({Group:'GroupName',Role:'RoleName',User:'UserName',
    ManagedPolicy:'ManagedPolicyName',InstanceProfile:'InstanceProfileName',Policy:'',AccessKey:'',UserToGroupAddition:''})){
    for(const custom of [false,true]){
      const resource={Type:'AWS::IAM::'+type,Properties:custom?{[key||'PolicyName']:'test'}:{}};
      const root={before:blank,next:{template:{}},after:{template:{Resources:{R:resource}}},findings:[]};
      checkCapabilities(root,[]);
      assert.deepEqual(root.findings.map(f=>f.message),['Required capabilities: '+(key&&custom?named:basic)+'. Specify them in the plan.']);
    }
  }
  const macro={next:{template:{Transform:'Macro'},capabilities:[named]},after:{template:{Resources:{},Transform:'Macro'}},findings:[]};
  checkCapabilities(macro,[],[named]);
  assert.deepEqual(macro.findings.map(f=>f.message),[expandWarning]);
});

// @verifies DI-019-01 DI-023-01 DI-024-01
test('deduplicate concurrent and recorded reads and distinguish uncertain replacements',async()=>{
  const schema={primaryIdentifier:['/properties/LogGroupName']};
  const env={schemas:{[log().Type]:schema}};
  const changes=[{change:'replace',logicalId:'A'},{change:'create',logicalId:'B'}];
  const p={after:{identities:new Map(),template:{Resources:{A:log('x'),B:log('x')}}},changes,possibleReplacements:new Set(['A']),findings:[]};
  let calls=0;
  const records={};
  const read=async()=>{calls++;return {ResourceDescription:{Identifier:'x'}};};
  for(let i=0;i<2;i++){
    p.findings=[];
    await checkExternalNames({env},[p],new Set(),records,read);
    assert.equal(calls,1);
    assert.deepEqual(p.findings.map(f=>f.severity),['warning','error']);
  }
  p.findings=[];
  await checkExternalNames({env},[p],new Set(),{},async()=>{throw Object.assign(Error('SECRET_MARK'),{name:'AccessDenied'});});
  assert.deepEqual(p.findings.map(f=>f.message),['Could not check for existing resources: A, B. Missing actions: unknown.']);
});

// @verifies DI-019-01 DI-024-01 FR-004-02
test('a denied read alone prevents PASS and an absent name permits it',async t=>{
  for(const [name,verdict] of [['AccessDeniedException','INDETERMINATE'],['ResourceNotFoundException','PASS'],['InvalidRequestException','INDETERMINATE']]){
    const {plan,context}=setup(t,()=>fail(name));
    const result=await run(plan({Logs:log('unreported-value')}),{},context);
    assert.equal(result.result.verdict,verdict);
    assert.doesNotMatch(result.stdout,/unreported-value|SECRET_MARK/);
  }
});

// @verifies DI-019-01 DI-054-01 DI-082-01
test('a child template contributes its own requirements to the root request',async t=>{
  const {file,context,plan}=setup(t,()=>fail('ResourceNotFoundException'));
  file('child',{Transform:'AWS::Serverless-2016-10-31',Resources:{Role:iam}});
  const child={Type:'AWS::CloudFormation::Stack',Properties:{TemplateURL:'child'}};
  const response=await run(plan({Child:child},[basic]),{},context);
  const rows=response.result.steps[0].stacks;
  assert.deepEqual(rows.map(row=>row.findings.filter(f=>f.message.includes('CAPABILITY')).map(f=>f.message)),
    [['Required capabilities: '+named+'. Specify them in the plan.',expandWarning],[]]);
  assert.equal(response.result.verdict,'BLOCKED');
});

// @verifies DI-019-01 DI-023-01
test('an owned name and a retained replacement are resolved without reading the original again',async t=>{
  const previous={...log('old'),UpdateReplacePolicy:'Retain'};
  const {file,context,reads}=setup(t,()=>fail('ResourceNotFoundException'),{Resources:{Logs:previous}});
  const stack=(name,Resources)=>({stack:'App',template:file(name,{Resources})});
  const next={...log('new'),UpdateReplacePolicy:'Retain'};
  const steps=[stack('first',{Logs:next}),stack('second',{Logs:next,Reuse:log('old')})].map(input=>({stacks:[input]}));
  const result=await run({plan:file('plan',{role,steps})},{},context);
  assert.deepEqual(reads(),['new']);
  assert.ok(findings(result).some(f=>f.check==='name' && f.message.includes('old already in use')));
});

// @verifies DI-054-01 DI-082-01 FR-004-02
test('only newly introduced requirements warn when the deployment list is omitted',async t=>{
  const Transform='AWS::Serverless-2016-10-31';
  const existing={Resources:{Role:iam,Logs:log('same')}};
  const updated={Resources:{Role:iam,Logs:log('same')}};
  updated.Resources.Logs.Properties.RetentionInDays=7;
  const sam={...updated,Transform};
  const unnamed={Resources:{Role:{Type:iam.Type},Logs:log('same')}};
  for(const [before,after,prior,list,expected] of [
    [{...existing,Transform},sam,[named],undefined,[]],
    [existing,updated,[],undefined,[]],
    [existing,updated,null,undefined,[]],
    [unnamed,updated,[basic],undefined,[named]],
    [unnamed,updated,[named],undefined,[]],
    [existing,sam,[named],undefined,[expand]],
    [existing,sam,[named,expand],undefined,[]],
    [{...existing,Transform},sam,[named],[named],[expand]],
    [undefined,sam,[],[named],[expand]]
  ]){
    const {file,context}=setup(t,()=>fail('ResourceNotFoundException'),before,prior);
    const plan=file('plan',{role,capabilities:list,stacks:[{stack:'App',template:file('app',after)}]});
    const result=await run({plan},{},context);
    assert.ok(result.result,result.stderr);
    const messages=findings(result).filter(f=>f.message.includes('CAPABILITY'));
    assert.deepEqual(messages.map(f=>[f.severity,f.message.match(/CAPABILITY_\w+/)[0]]),
      expected.map(cap=>['warning',cap]),result.stdout);
    if(!expected.length)assert.equal(result.result.verdict,'PASS',result.stdout);
    if(expected.includes(expand))assert.equal(result.result.verdict,'INDETERMINATE',result.stdout);
  }
});

// @verifies DI-054-01 DI-082-01
test('implicit acknowledgements share one notice across stacks and steps without changing verdicts',async t=>{
  const Resources={Role:iam};
  const {file,context}=setup(t,()=>fail('ResourceNotFoundException'),{Resources},[]);
  const template=file('template',{Resources});
  const app={stack:'app',template},data={stack:'data',template};
  const plan=file('plan',{steps:[{stacks:[data,app]},{stacks:[app]}],role});
  const json=file('out');
  const out=await run({plan},{json},context);
  assert.ok(out.result.notChecked.includes('capabilities'));
  const line='capabilities not declared for app, data; assuming the deployment passes the required acknowledgements';
  assert.deepEqual(out.stdout.split('\n').filter(s=>s.startsWith('Unchecked: capabilities')),['Unchecked: '+line]);
  assert.deepEqual(JSON.parse(readFileSync(json,'utf8')).unchecked,[line]);
  assert.equal(out.result.verdict,'PASS');
  assert.equal(out.result.summary.warning,0);
  assert.equal(out.exitCode,0);
});

// @verifies DI-054-01
test('only implicit, unreported requirements produce a capability notice',async t=>{
  for(const [Resources,list,prior,expected] of [
    [{Role:iam},[named],[],false],[{Role:iam},[],[],false],[{},undefined,[],false],
    [{Role:iam},undefined,[],false],[{Role:iam},undefined,[named],true]
  ]){
    const {plan,context}=setup(t,()=>fail('ResourceNotFoundException'),{Resources:{}},prior);
    const out=await run(plan(Resources,list),{},context);
    assert.equal(out.result.unchecked.some(s=>s.startsWith('capabilities not declared')),expected,out.stdout);
    assert.equal(out.stdout.includes('Unchecked: capabilities'),expected);
  }
});

// @verifies DI-019-01 DI-023-01
test('skip incomplete identities, absent schemas and unknown accounts without guessing a Ref',async()=>{
  const env={account:'unknown',schemas:{
    'AWS::SNS::Topic':{primaryIdentifier:['/properties/TopicArn']}
  }};
  const Resources={Topic:{Type:'AWS::SNS::Topic',Properties:{TopicName:'t'}}};
  const identities=new Map([['Topic',{arn:'arn:aws:sns:us-east-1:unknown:t',ref:'t'}]]);
  const p={after:{template:{Resources},identities},changes:[{logicalId:'Topic',change:'create'}],findings:[]};
  let reads=0;
  const check=()=>checkExternalNames({env},[p],new Set(),{},async()=>{reads++;fail('ResourceNotFoundException');});
  await check();
  env.account='123456789012';
  const schema=env.schemas['AWS::SNS::Topic'];
  schema.primaryIdentifier=['/properties/TopicArn','/properties/TopicName'];
  await check();
  schema.primaryIdentifier=['/properties/Id'];
  await check();
  schema.primaryIdentifier=['/properties/TopicArn'];
  Resources.Topic.Properties={};
  await check();
  delete env.schemas['AWS::SNS::Topic'];
  await check();
  assert.equal(reads,0);
});

// @verifies DI-023-01
test('report actions only from access denials and handle non-Error exceptions',async t=>{
  for(const thrown of [null,Object.assign(Error('action: logs:Unrelated'),{name:'InvalidRequestException'})]){
    const {plan,context}=setup(t,()=>{throw thrown;});
    const out=await run(plan({Logs:log('x')}),{},context);
    assert.equal(out.result?.verdict,'INDETERMINATE',out.stderr);
    assert.match(out.stdout,/Missing actions: unknown/);
    assert.doesNotMatch(out.stdout,/Unrelated/);
  }
});

const secret=Name=>({Type:'AWS::SecretsManager::Secret',Properties:{Name}});
const group=(GroupName,VpcId)=>({Type:'AWS::EC2::SecurityGroup',Properties:{GroupName,VpcId}});
const lb=(Name,type='LoadBalancer')=>({Type:'AWS::ElasticLoadBalancingV2::'+type,Properties:{Name}});
const item=(Properties,Identifier)=>({Properties:JSON.stringify(Properties),Identifier});
const pages=calls=>calls.filter(([op])=>op==='cloudformation:ListResources').map(([,input])=>input);

// @verifies DI-019-01 DI-023-01 DI-024-01 FR-002-03
test('one paginated scan per type across steps, replay only the matching outcomes',async t=>{
  const {file,context,calls,reads}=setup(t,null,undefined,[],({NextToken})=>{
    if(!NextToken)return {ResourceDescriptions:[],NextToken:'page2'};
    return {ResourceDescriptions:[item({Name:'owned',Other:'SECRET_MARK'}),item({Name:'unrelated-SECRET_MARK'})]};
  });
  const stacks=(stack,Resources)=>[{stack,template:file(stack,{Resources})}];
  const plan=file('plan',{role,steps:[
    {stacks:stacks('app',{Key:secret('free'),Auto:secret(),Api:{Type:'AWS::WAFv2::WebACL',Properties:{Name:'acl',Scope:'REGIONAL'}}})},
    {stacks:stacks('data',{Old:secret('owned'),New:secret('other')})}
  ]});
  const result=await run({plan},{},context);
  assert.deepEqual(reads(),[]);
  assert.deepEqual(pages(calls).map(p=>p.NextToken),[undefined,'page2']);
  assert.equal(result.result.verdict,'BLOCKED',result.stdout);
  assert.deepEqual(findings(result).filter(f=>f.check==='name').map(f=>f.logicalId),['Old']);
  const notice='existing names not checked for app/Api (AWS::WAFv2::WebACL), app/Key (AWS::SecretsManager::Secret, pending deletion), data/New (AWS::SecretsManager::Secret, pending deletion)';
  assert.deepEqual(result.result.unchecked,[notice]);
  assert.ok(result.stdout.includes('Unchecked: '+notice));
  calls.length=0;
  const out=file('snapshot');
  assert.deepEqual(await snapshot({plan},{out},context),{exitCode:0});
  assert.equal(pages(calls).length,2);
  const text=readFileSync(out,'utf8');
  assert.doesNotMatch(text+JSON.stringify(result),/SECRET_MARK|page2/);
  assert.equal(Object.keys(JSON.parse(text).resource_checks).length,3);
  calls.length=0;
  const replay=await run({plan},{snapshot:out},context);
  assert.deepEqual(findings(replay),findings(result));
  assert.deepEqual(replay.result.unchecked,[notice]);
  const old=JSON.parse(text);
  delete old.resource_checks;
  const missing=await run({plan},{snapshot:file("old",old)},context);
  assert.equal(missing.result.verdict,"INDETERMINATE");
  assert.match(missing.stdout,/Refresh the snapshot/);
  assert.ok(calls.every(([op])=>op==='iam:SimulateCustomPolicy'));
});

// @verifies DI-019-01 DI-023-01
test('compare only the name portion of complete ARNs, preferring returned names',async t=>{
  const prefix='arn:aws:elasticloadbalancing:us-east-1:123456789012:';
  const {context,plan,calls}=setup(t,null,undefined,[],({TypeName})=>{
    const resources={
      [secret().Type]:[item(undefined,'arn:aws:secretsmanager:us-east-1:123456789012:secret:path/name-ABC123-Ab123c')],
      [lb().Type]:[{Identifier:prefix+'loadbalancer/net/service/abc',Properties:'bad'},item({Name:'other'},prefix+'loadbalancer/app/free/123')],
      [lb(null,'TargetGroup').Type]:[item(undefined,prefix+'targetgroup/service/xyz')]
    };
    return {ResourceDescriptions:resources[TypeName]};
  });
  const result=await run(plan({Key:secret('path/name-ABC123'),LB:lb('service'),Free:lb('free'),TG:lb('service','TargetGroup')}),{},context);
  assert.equal(pages(calls).length,3);
  const names=findings(result).filter(f=>f.check==='name');
  assert.deepEqual(names.map(f=>f.logicalId),['Key','LB','TG']);
  assert.ok(names.every(f=>f.severity==='error'));
  assert.deepEqual(result.result.unchecked,[]);
});

// @verifies DI-019-01
test('scope group names by VPC, resolving unknown scope only for matching names',async t=>{
  for(const [name,vpc,other,expected] of [
    ['ALPHA','vpc-a','vpc-a','BLOCKED'],['Alpha','vpc-a','vpc-b','PASS'],
    ['alpha',undefined,'vpc-b','INDETERMINATE'],['beta',undefined,'vpc-a','PASS'],
    ['alpha','vpc-a',undefined,'INDETERMINATE'],['alpha',undefined,undefined,'INDETERMINATE']
  ]){
    const {context,plan}=setup(t,null,undefined,[],()=>({ResourceDescriptions:[item({GroupName:'alpha',VpcId:other},'sg-1')]}));
    const result=await run(plan({G:group(name,vpc)}),{},context);
    assert.equal(result.result.verdict,expected,result.stdout);
  }
});

// @verifies DI-019-01 DI-023-01 FR-004-02
test('an incomplete list retains definite conflicts and cannot prove absence',async t=>{
  for(const last of [{},{ResourceDescriptions:''},{ResourceDescriptions:[item({Name:''})]},{ResourceDescriptions:[{Identifier:'malformed'}]},null]){
    const {context,plan}=setup(t,null,undefined,[],({NextToken})=>{
      if(!NextToken)return {ResourceDescriptions:[item({Name:'found'})],NextToken:'more'};
      if(last)return last;
      throw Object.assign(Error('SECRET_MARK perform: secretsmanager:ListSecrets'),{name:'AccessDeniedException'});
    });
    const result=await run(plan({A:secret('found'),B:secret('other')}),{},context);
    const names=findings(result).filter(f=>f.check==='name');
    assert.deepEqual(names.map(f=>f.severity),['error','warning']);
    assert.match(names[1].message,/resources: B\./);
    if(!last)assert.match(names[1].message,/secretsmanager:ListSecrets/);
    assert.doesNotMatch(result.stdout,/SECRET_MARK|pending deletion/);
  }
});

// @verifies DI-019-01 DI-023-01 FR-002-03
test('automatic names, ordinary updates and complete identifiers need no listing',async t=>{
  const existing={Resources:{G:group('same','vpc-a')}};
  const {context,plan,calls}=setup(t,null,existing);
  const next=group('same','vpc-a');
  next.Properties.GroupDescription='changed';
  await run(plan({G:next,Auto:secret()}),{},context);
  assert.equal(pages(calls).length,0);
  const explicit=secret('direct');
  const env={schemas:{[explicit.Type]:{primaryIdentifier:['/properties/Name']}}};
  const p={after:{template:{Resources:{R:explicit}},identities:new Map()},changes:[{logicalId:'R',change:'create'}],findings:[]};
  const ops=[];
  await checkExternalNames({env},[p],new Set(),{},async(op)=>{ops.push(op);fail('ResourceNotFoundException');});
  assert.deepEqual(ops,['cloudformation:GetResource']);
});

// @verifies DI-019-01
test('unchecked names exclude references, display labels and database names',async t=>{
  const {plan,context,calls}=setup(t);
  const resource=(type,Properties)=>({Type:'AWS::'+type,Properties});
  const resources={
    Permission:resource('Lambda::Permission',{FunctionName:'target'}),
    Mapping:resource('Lambda::EventSourceMapping',{FunctionName:'target'}),
    Alarm:resource('CloudWatch::Alarm',{MetricName:'Latency'}),
    Topic:resource('SNS::Topic',{DisplayName:'Label'}),
    Database:resource('RDS::DBInstance',{DBName:'app'}),
    Empty:resource('WAFv2::IPSet',{Name:''}),
    Other:resource('Cognito::UserPool',{})
  };
  const noise=await run(plan(resources),{},context);
  assert.doesNotMatch(noise.stdout,/existing names not checked/);
  const result=await run(plan({...resources,
    Addresses:resource('WAFv2::IPSet',{Name:'addresses'}),
    Pool:resource('Cognito::UserPool',{UserPoolName:'pool'}),
    Named:resource('CloudWatch::Alarm',{AlarmName:'alarm'}),
    Foreign:resource('CloudWatch::Alarm',{Name:'ignored'})
  }),{},context);
  const notice='existing names not checked for App/Addresses (AWS::WAFv2::IPSet), App/Named (AWS::CloudWatch::Alarm), App/Pool (AWS::Cognito::UserPool)';
  assert.deepEqual(result.result.unchecked.filter(s=>s.startsWith('existing names')), [notice]);
  assert.ok(result.stdout.includes('Unchecked: '+notice));
  assert.deepEqual(pages(calls),[]);
});

// @verifies DI-019-01 DI-023-01 DI-024-01 FR-002-03
test('read group IDs once across pages and steps, retain matches despite later read failures',async t=>{
  const details=GroupName=>({ResourceDescription:item({GroupName,VpcId:'vpc-a',Description:'SECRET_MARK'})});
  const {context,file,calls,reads}=setup(t,id=>{
    if(id==='sg-a')return details('Existing');
    if(id==='sg-b')fail('AccessDeniedException');
    return details('other');
  },undefined,[],({NextToken})=>NextToken?
    {ResourceDescriptions:[{Identifier:'sg-a'},item({Id:'sg-b'})]}:
    {ResourceDescriptions:[{Identifier:'sg-a'},item({GroupName:'provided',VpcId:'vpc-c'},'sg-c')],NextToken:'next'});
  const plan=file('plan',{role,steps:['existing','free'].map((name,i)=>({stacks:[
    {stack:'Stage'+i,template:file(name,{Resources:{G:group(name,'vpc-a')}})}
  ]}))});
  const json=file('output');
  const live=await run({plan},{json},context);
  assert.deepEqual(reads(),['sg-a','sg-b']);
  assert.deepEqual(live.result.steps.map(s=>s.verdict),['BLOCKED','INDETERMINATE']);
  assert.equal(pages(calls).length,2);
  calls.length=0;
  const out=file('snapshot');
  assert.deepEqual(await snapshot({plan},{out},context),{exitCode:0});
  assert.deepEqual(reads(),['sg-a','sg-b']);
  assert.doesNotMatch(live.stdout+readFileSync(json,'utf8')+readFileSync(out,'utf8'),/SECRET_MARK|sg-a|sg-b|sg-c/);
  calls.length=0;
  const replay=await run({plan},{snapshot:out},context);
  assert.deepEqual(findings(replay),findings(live));
  assert.ok(calls.every(([op])=>op==='iam:SimulateCustomPolicy'));
});

// @verifies DI-019-01 DI-023-01 FR-002-03
test('compare resolved group names only in the same VPC and keep incomplete data uncertain',async t=>{
  for(const [props,expected] of [
    [{GroupName:'Web',VpcId:'vpc-a'},'BLOCKED'],
    [{GroupName:'Web',VpcId:'vpc-b'},'PASS'],
    [{GroupName:'other',VpcId:'vpc-a'},'PASS'],
    [{GroupName:'Web'},'INDETERMINATE'],[{},'INDETERMINATE']
  ]){
    const {context,plan,reads}=setup(t,()=>({ResourceDescription:item(props)}),undefined,[],
      ()=>({ResourceDescriptions:[item({Id:'sg-123'})]}));
    const result=await run(plan({G:group('web','vpc-a')}),{},context);
    assert.equal(result.result.verdict,expected,result.stdout);
    assert.deepEqual(reads(),['sg-123']);
  }
});

// @verifies DI-019-01 DI-023-01 DI-024-01 FR-002-03
test('count all pages before reading group details, cap concurrency at five and skip above 200',async t=>{
  for(const count of [200,201]){
    let active=0,peak=0;
    const {context,plan,file,reads,calls}=setup(t,async id=>{
      peak=Math.max(peak,++active);
      await new Promise(resolve=>setImmediate(resolve));
      active--;
      return {ResourceDescription:item({GroupName:id,VpcId:'vpc-a'})};
    },undefined,[],({NextToken})=>({
      ResourceDescriptions:Array.from({length:NextToken?count-100:100},(_,i)=>({Identifier:'sg-'+(NextToken?100+i:i)})),
      NextToken:NextToken?undefined:'second'
    }));
    const args=plan({G:group('web','vpc-a'),B:group('backend','vpc-a')});
    const live=await run(args,{},context);
    assert.equal(live.result.verdict,'PASS',live.stdout);
    assert.equal(live.exitCode,0);
    assert.equal(pages(calls).length,2);
    assert.equal(peak,count===200?5:0);
    assert.equal(reads().length,count===200?200:0);
    assert.equal(new Set(reads()).size,reads().length);
    if(count===200)assert.deepEqual(live.result.unchecked,[]);
    else {
      const notice='existing names not checked for App/B (AWS::EC2::SecurityGroup, too many to compare), App/G (AWS::EC2::SecurityGroup, too many to compare)';
      assert.deepEqual(live.result.unchecked,[notice]);
      assert.ok(live.stdout.includes('Unchecked: '+notice));
      const out=file('snap');
      assert.deepEqual(await snapshot(args,{out},context),{exitCode:0});
      assert.deepEqual(reads(),[]);
      calls.length=0;
      const replay=await run(args,{snapshot:out},context);
      assert.deepEqual(replay.result.unchecked,[notice]);
      assert.equal(replay.result.verdict,'PASS');
      assert.ok(calls.every(([op])=>op==='iam:SimulateCustomPolicy'));
    }
  }
});

const volume=(Size,other={})=>({Type:'AWS::EC2::Volume',Properties:{Size,...other}});
const allChecks='replacements dataLoss executionPermissions references names capabilities storageDecrease sqsMappingTimeout applicationPermissions drift otherServiceValueRules serviceQuotas organizationPolicies resourcePolicies customResourceLogic'.split(' ');
function scope(response,verdict){
  const {checked,notChecked}=response.result;
  assert.deepEqual([...checked,...notChecked].sort(),[...allChecks].sort());
  assert.equal(response.result.verdict,verdict,response.stdout);
  assert.equal(response.exitCode,verdict==='PASS'?0:1);
  const end=response.stdout.trimEnd().split('\n').slice(-4);
  assert.equal(end[0],'Checked: '+(checked.join(', ')||'none'));
  assert.match(end[1],/^Not checked: /);
  assert.match(end[2],/Other service value rules, service quotas, organization policies .*resource policies, custom resource logic/);
  assert.match(end[3],new RegExp('^'+verdict+' — errors: '));
}

// @verifies DI-095-01 DI-096-01
test('block only definite storage decreases and keep update reads unchanged',async t=>{
  async function update(old,next){
    const a=setup(t,undefined,{Resources:{Disk:old}});
    const response=await run(a.plan({Disk:next}),{},a.context);
    return {...response,ops:a.calls.map(([op])=>op)};
  }
  const shrink=await update(volume(100),volume(50));
  scope(shrink,'BLOCKED');
  assert.match(shrink.stdout,/Disk.Size 100 → 50 GiB/);
  assert.deepEqual(shrink.result.uncheckedChanges,[]);
  const grow=await update(volume(50),volume(100,{Tags:[{Key:'k',Value:'PRIVATE_VALUE'}]}));
  scope(grow,'PASS');
  assert.deepEqual(shrink.ops,grow.ops);
  assert.deepEqual(grow.result.uncheckedChanges,[{step:1,stack:'App',logicalId:'Disk',change:'update',properties:['Tags']}]);
  assert.doesNotMatch(grow.stdout,/PRIVATE_VALUE/);
  assert.ok(grow.result.checked.includes('dataLoss'));
  assert.ok(grow.result.checked.includes('sqsMappingTimeout'));
  scope(await update(volume(50),volume(50)),'PASS');
  const missing=await update(volume(undefined),volume(50));
  scope(missing,'PASS');
  assert.ok(missing.result.notChecked.includes('storageDecrease'));
  assert.match(missing.stdout,/Disk.Size/);
  const delta=await update(volume(100,{LogGroupName:'A'}),volume(50,{LogGroupName:'B'}));
  assert.equal(delta.result.steps[0].stacks[0].changes[0].change,'replace');
  assert.doesNotMatch(delta.stdout,/decreasing storage/);
  assert.deepEqual(delta.result.uncheckedChanges,[{step:1,stack:'App',logicalId:'Disk',change:'replace'}]);
  const unknownSize=await update(volume(100),volume({Ref:'Missing'}));
  assert.ok(unknownSize.result.notChecked.includes('storageDecrease'));
  assert.doesNotMatch(unknownSize.stdout,/decreasing storage/);
  for(const [Type,key,cases] of [
    ['AWS::RDS::DBInstance','AllocatedStorage',[
      [{Engine:'mysql',StorageType:'gp3',MaxAllocatedStorage:1000},true],[{},true],
      [{Engine:'aurora-mysql'},false],[{Engine:'custom-oracle-ee'},false],[{DBClusterIdentifier:'db'},false]]],
    ['AWS::FSx::FileSystem','StorageCapacity',[
      [{FileSystemType:'WINDOWS'},true],[{FileSystemType:'OPENZFS'},true],[{FileSystemType:'ONTAP'},false],
      ...['PERSISTENT_1','PERSISTENT_2','SCRATCH_2','SCRATCH_1'].flatMap(DeploymentType=>
        ['HDD','SSD'].map(StorageType=>[{FileSystemType:'LUSTRE',StorageType,LustreConfiguration:{DeploymentType}},
          DeploymentType.startsWith('PERSISTENT') || DeploymentType==='SCRATCH_2' && StorageType==='SSD']))]]
  ])for(const [props,reject] of cases){
    const disk=value=>({Type,Properties:{...props,[key]:value}});
    const r=await update(disk('100'),disk('90'));
    assert.ok(r.result.checked.includes('storageDecrease'),JSON.stringify(props));
    assert.equal(r.stdout.includes('decreasing storage'),reject,JSON.stringify(props)+r.stdout);
  }
});

const mapping={Type:'AWS::Lambda::EventSourceMapping',Properties:{FunctionName:{Ref:'Fn'},EventSourceArn:{'Fn::GetAtt':['Q','Arn']}}};
function linked(Timeout,VisibilityTimeout){
  return {Fn:{Type:'AWS::Lambda::Function',Properties:{Timeout,Role:role}},
    Q:{Type:'AWS::SQS::Queue',Properties:{VisibilityTimeout}},Map:mapping};
}
// @verifies DI-095-02 DI-096-01
test('use the effective SQS and Lambda timeouts only for mapping operations',async t=>{
  const check=async(resources,existing)=>{
    const a=setup(t,undefined,existing?{Resources:existing}:undefined);
    return run(a.plan(resources),{},a.context);
  };
  for(const [f,q,blocked] of [[31,30,true],[30,30,false],[29,30,false],[31,undefined,true],[undefined,2,true],[undefined,3,false],[undefined,undefined,false]]){
    const r=await check(linked(f,q));
    assert.ok(!r.result.uncheckedChanges.some(c=>c.logicalId==='Q'));
    assert.equal(r.stdout.includes('Lambda rejects'),blocked,r.stdout);
    assert.ok(r.result.checked.includes('sqsMappingTimeout'));
    assert.ok(r.result.notChecked.includes('applicationPermissions'));
  }
  const prior=linked(50,10);
  const {Map,...without}=prior;
  const longer=await check(linked(50,60),without);
  assert.doesNotMatch(longer.stdout,/Lambda rejects/);
  assert.ok(longer.result.checked.includes('sqsMappingTimeout'));
  assert.ok(!longer.result.uncheckedChanges.some(c=>c.logicalId==='Q'));
  for(const input of [linked(60,10),linked(50,5)]){
    const r=await check(input,prior);
    assert.doesNotMatch(r.stdout,/Lambda rejects/);
    assert.equal(r.result.uncheckedChanges.length,1);
  }
  const updated=linked(50,10);
  updated.Map={...Map,Properties:{...Map.Properties,BatchSize:2}};
  assert.match((await check(updated,prior)).stdout,/Fn.Timeout 50s exceeds App\/Q.VisibilityTimeout 10s/);
  for(const props of [{FunctionName:'external'},{EventSourceArn:'arn:aws:sqs:us-east-1:123456789012:external'}]){
    const r=await check({...prior,Map:{...Map,Properties:{...Map.Properties,...props}}});
    assert.ok(r.result.notChecked.includes('sqsMappingTimeout'));
    assert.doesNotMatch(r.stdout,/Lambda rejects/);
  }
  const stream=await check({Map:{...Map,Properties:{EventSourceArn:'arn:aws:kinesis:us-east-1:123:stream/x'}}});
  assert.ok(stream.result.checked.includes('sqsMappingTimeout'));
  const a=setup(t);
  const sam={Transform:'AWS::Serverless-2016-10-31',Resources:{Q:prior.Q,Fn:{Type:'AWS::Serverless::Function',
    Properties:{Timeout:50,Role:role,Runtime:'nodejs24.x',Handler:'index.handler',InlineCode:'x',
      Events:{Records:{Type:'SQS',Properties:{Queue:{'Fn::GetAtt':'Q.Arn'}}}}}}}};
  const r=await run({plan:a.file('p',{role,stacks:[{stack:'App',template:a.file('sam',sam)}]})},{},a.context);
  assert.match(r.stdout,/Lambda rejects/);
});

// @verifies DI-095-01 DI-095-02 DI-096-01
test('unresolved constraints, out-of-scope types and direct references are distinct',async()=>{
  const {checkValues}=await import('../dist/preflight.js');
  function inspect(Resources,prior={},choices={},inventory={}){
    const p={stack:'S',before:{template:{Resources:prior}},after:{template:{Resources}},findings:[],
      changes:Object.entries(Resources).map(([logicalId,r])=>({logicalId,type:r.Type,change:prior[logicalId]?'update':'create',...choices[logicalId]}))};
    const missing=new Set(),unchecked=[];
    checkValues([p],2,{items:new Map(),functions:new Map(),byArn:new Map(),...inventory},missing,unchecked);
    return {missing:[...missing],unchecked,errors:p.findings};
  }
  for(const value of [null,1.5,' 1','0x1','1.5',true,unknown,Number.MAX_SAFE_INTEGER+1]){
    const r=inspect({X:volume(value)},{X:volume(10)});
    assert.deepEqual(r.missing,['storageDecrease'],String(value));
    assert.deepEqual(r.errors,[]);
  }
  const same=inspect({X:volume('10',{A:true})},{X:volume(10,{A:false})});
  assert.deepEqual(same.errors,[]);
  assert.deepEqual(same.unchecked[0].properties,['A']);
  const zero=inspect({X:volume(10,{B:2})},{X:volume(10,{B:2})});
  assert.deepEqual(zero.unchecked,[]);
  for(const props of [{},{FileSystemType:unknown},{FileSystemType:'LUSTRE'},
    {FileSystemType:'LUSTRE',StorageType:unknown,LustreConfiguration:{DeploymentType:'SCRATCH_2'}}]){
    const fs=StorageCapacity=>({Type:'AWS::FSx::FileSystem',Properties:{StorageCapacity,...props}});
    assert.deepEqual(inspect({X:fs(1)},{X:fs(2)}).missing,['storageDecrease']);
  }
  const external={Type:'AWS::Lambda::EventSourceMapping',Properties:{FunctionName:'worker',EventSourceArn:'arn:aws:sqs:us-east-1:123456789012:work'}};
  const fn={stack:'Other',id:'F',resource:linked(40,20).Fn};
  const q={stack:'Other',id:'Queue',resource:linked(40,20).Q};
  const inventory={functions:new Map([['worker',fn]]),byArn:new Map([[external.Properties.EventSourceArn,q]])};
  const compare=possible=>inspect({X:external},{},{X:{possible}},inventory);
  assert.equal(compare().errors.length,1);
  assert.equal(compare([{change:'replace'},{change:'update'}]).errors.length,1);
  assert.deepEqual(compare([{change:'none'},{change:'update'}]).missing,['sqsMappingTimeout']);
  const shorter=inspect({X:external},{},{X:{change:'replace'}},inventory);
  assert.equal(shorter.errors.length,1);
  for(const [f,v] of [[unknown,20],[40,unknown]]){
    fn.resource.Properties.Timeout=f;
    q.resource.Properties.VisibilityTimeout=v;
    assert.deepEqual(compare().missing,['sqsMappingTimeout']);
  }
  q.resource.Type='AWS::Kinesis::Stream';
  assert.deepEqual(compare().missing,[]);
});

// @verifies DI-096-01
test('scope partitions all identifiers, even when the plan cannot be read',async t=>{
  const a=setup(t);
  const early=await run({plan:a.file('invalid',{})},{},a.context);
  scope(early,'BLOCKED');
  assert.deepEqual(early.result.checked,[]);
  const json=a.file('scope');
  const r=await run(a.plan({Role:iam,Pool:{Type:'AWS::Cognito::UserPool',Properties:{UserPoolName:'pool'}}}),{json},a.context);
  assert.deepEqual(JSON.parse(readFileSync(json,'utf8')),r.result);
  for(const id of ['names','drift',...allChecks.slice(-5)])assert.ok(r.result.notChecked.includes(id),id);
  assert.match(r.stdout,/Step 1:[\s\S]*Unchecked: [\s\S]*Unchecked values App: [^\n]+\nChecked: /);
  const old={},fresh={};
  for(let i=0;i<60;i++){
    old['Alarm'+i]={Type:'AWS::CloudWatch::Alarm',Properties:{AlarmDescription:'??',Threshold:1}};
    fresh['Alarm'+i]={Type:'AWS::CloudWatch::Alarm',Properties:{AlarmDescription:'日本',Threshold:i<6?2:1}};
  }
  const b=setup(t,undefined,{Resources:old});
  const grouped=await run(b.plan(fresh),{},b.context);
  assert.equal(grouped.result.unchecked.filter(s=>s.includes('non-ASCII')).length,60);
  assert.equal(grouped.stdout.match(/cannot compare non-ASCII/g).length,1);
  assert.match(grouped.stdout,/Unchecked values App: .*\+1\n/);
  assert.equal(grouped.result.uncheckedChanges.length,6);
});

// @verifies DI-095-01 DI-096-01
test('FSx missing handler permissions keep increases indeterminate and reductions blocked',async t=>{
  const disk=StorageCapacity=>({Type:'AWS::FSx::FileSystem',Properties:{FileSystemType:'WINDOWS',StorageCapacity}});
  const a=setup(t,undefined,{Resources:{Disk:disk(100)}});
  const call=a.context.connection.call;
  a.context.connection.call=(op,input)=>op==='cloudformation:DescribeType'?{Schema:{}}:call(op,input);
  for(const [size,verdict] of [[120,'INDETERMINATE'],[80,'BLOCKED']]){
    const r=await run(a.plan({Disk:disk(size)}),{},a.context);
    scope(r,verdict);
    assert.match(r.stdout,/Missing handler permissions for AWS::FSx::FileSystem update/);
  }
});
