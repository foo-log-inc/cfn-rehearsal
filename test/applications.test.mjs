import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {parse} from 'yaml';
import {Validator} from '@cfworker/json-schema';
import {schemas} from '../dist/generated/index.js';
import {readPlan} from '../dist/plan.js';
import {run,snapshot} from '../dist/index.js';
import {iamPattern} from '../dist/permissions.js';
import {resourceActions} from '../dist/resource-actions.js';

const role='arn:aws:iam::123456789012:role/';
const grant={Effect:'Allow',Action:'*',Resource:'*'};
const trust={Statement:{Effect:'Allow',Principal:{Service:'lambda.amazonaws.com'},Action:'sts:AssumeRole'}};
const deploymentTrust={Statement:{...trust.Statement,Principal:{Service:'cloudformation.amazonaws.com'}}};
const worker={Type:'AWS::Lambda::Function',Properties:{Role:role+'Worker',FunctionName:'worker'}};
const queue={Type:'AWS::SQS::Queue',Properties:{QueueName:'q'}};
const plan=parse(readFileSync('examples/application.yaml','utf8'));
function fixture(t){
  const dir=mkdtempSync(join(tmpdir(),'apps-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const file=(name,value)=>{
    const path=join(dir,name);
    writeFileSync(path,typeof value==='string'?value:JSON.stringify(value));
    return path;
  };
  const calls=[];
  const replies={
    ListResources:()=>({ResourceDescriptions:[]}),
    GetResource:()=>{throw Object.assign(Error(),{name:'ResourceNotFoundException'});},
    DescribeStacks:()=>{throw Error('Stack does not exist')},ListExports:()=>({}),
    DescribeType:({TypeName}={})=>({Schema:{
      primaryIdentifier:[{'AWS::Lambda::Function':'/properties/FunctionName','AWS::SQS::Queue':'/properties/QueueUrl',
        'AWS::S3::Bucket':'/properties/BucketName'}[TypeName]??'/properties/Id'],
      handlers:Object.fromEntries(['create','update','delete'].map(k=>[k,{permissions:['iam:PassRole']}]))}}),
    GetRole:r=>({Role:{Arn:role+r.RoleName,AssumeRolePolicyDocument:r.RoleName==='CfnDeploy'?deploymentTrust:trust}}),
    ListRolePolicies:()=>({PolicyNames:['base']}),ListAttachedRolePolicies:()=>({}),
    GetRolePolicy:()=>({PolicyDocument:{Statement:[grant]}}),
    SimulateCustomPolicy:r=>({EvaluationResults:r.ActionNames.map(EvalActionName=>({EvalActionName,EvalDecision:'allowed'}))})
  };
  const connection={region:'us-east-1',async call(op,r){
    const name=op.split(':')[1];
    calls.push({name,r});
    return replies[name](r);
  }};
  const app={runsAs:'app/Worker',sources:['use']};
  const stack=(stack,template)=>({stack,template});
  const args=(...groups)=>({plan:file('plan',{role:role+'CfnDeploy',apps:[app],steps:groups.map(stacks=>({stacks}))})});
  const exec=(...groups)=>run(args(...groups),{},{connection});
  file('app',{Resources:{Worker:worker}});
  file('data',{Resources:{Q:queue}});
  file('empty',{Resources:{}});
  file('use','// @resource data/Q\n// @actions sqs:ReceiveMessage');
  return {file,calls,replies,connection,app,args,stack,exec};
}
const all=step=>step.stacks.flatMap(s=>s.findings);
const required=step=>all(step).filter(f=>f.action==='sqs:ReceiveMessage'||f.resource==='data/Q');

// @verifies DI-078-01
test('parse adjacent declarations and reject malformed input with locations',t=>{
  const {file,args,stack}=fixture(t);
  const input=args([stack('app','app')]);
  for(const prefix of ['//','#','--',';','*','/*','<!--']){
    const end=prefix==='/*'?' */':prefix==='<!--'?' -->':'';
    file('use','code // @resource ignore\n  '+prefix+' @resource data/Q/path/*'+end+'\n'+prefix+' @actions sqs:SendMessage'+end);
    assert.equal(readPlan(input,{}).apps[0].uses[0].target.path,'path/*');
  }
  for(const bad of ['# @resource Q\n# @actions a:b','# @actions sqs:SendMessage','# @resource data/Q\n\n# @actions a:b','# @resource data/Q\n# @actions sqs:*','# @resource data/Q\n# @actions broken']){
    file('use',bad);
    assert.match(readPlan(input,{}).errors[0],/use:[12]/);
  }
});

// @verifies DI-078-01 DI-079-01 DI-080-01
test('tested example uses stack aliases, target tags and the function role after automatic ordering',async t=>{
  const {connection,calls}=fixture(t);
  assert.ok(new Validator(schemas.Plan).validate(plan).valid);
  const out=await run({plan:'examples/application.yaml'},{},{connection});
  assert.equal(out.exitCode,0,out.stdout??out.stderr);
  assert.deepEqual(out.result.steps.map(s=>s.stacks[0].stack),['sample-data','app']);
  assert.match(out.stdout,/app requires sample-data/);
  const requests=calls.map(c=>c.r).filter(r=>r.ActionNames?.includes('s3:ListBucket'));
  const bucket=requests[0];
  assert.deepEqual(bucket.ResourceArns,['arn:aws:s3:::sample-app-files']);
  assert.ok(bucket.ContextEntries.some(e=>e.ContextKeyName==='aws:PrincipalArn'&&e.ContextKeyValues[0]===role+'Worker'));
  assert.ok(bucket.ContextEntries.some(e=>e.ContextKeyName==='aws:ResourceTag/Project'));
  assert.ok(all(out.result.steps[1]).some(f=>f.resource==='arn:aws:s3:::sample-app-files/*'));
  assert.deepEqual(out.result.unchecked,[]);
});

// @verifies DI-079-01
test('derive output and import edges, group peers and report the actual cycle',t=>{
  const {file,stack}=fixture(t);
  file('out',{Resources:{},Outputs:{X:{Value:'v',Export:{Name:'X'}}}});
  file('in',{Resources:{},Outputs:{Y:{Value:{'Fn::ImportValue':'X'}}}});
  const a=stack('a','out'),b=stack('b','in'),c={...stack('c','empty'),parameters:{Y:{output:'a/X'}}};
  const read=stacks=>readPlan({plan:file('plan',{stacks})},{});
  assert.deepEqual(read([b,c,a]).steps.map(g=>g.map(o=>o.input.stack)),[['a'],['b','c']]);
  assert.match(read([{...a,parameters:{Z:{output:'b/Y'}}},b]).errors[0],/Dependency cycle: a -> b -> a\. Use steps to set the deployment order\./);
  assert.match(read([{stack:'a',delete:true}]).errors[0],/explicit steps/);
});

// @verifies DI-080-01
test('start with the first function change, suppress repeats and track future creation and deletion',async t=>{
  const {exec,stack}=fixture(t);
  const out=await exec([stack('early','empty')],[stack('app','app')],[stack('other','empty')],
    [stack('data','data')],[{stack:'data',delete:true}]);
  const rows=out.result.steps.map(required);
  assert.deepEqual(rows.map(r=>r.length),[0,1,0,1,1]);
  assert.match(rows[1][0].message,/step 4/);
  assert.equal(rows[4][0].causedByStep,5);
  assert.equal(rows[4][0].severity,'error');
});

// @verifies DI-080-01
test('an unchanged runsAs starts on step one and wildcard paths retain uncertainty',async t=>{
  const {file,stack,exec,replies}=fixture(t);
  replies.GetRolePolicy=()=>({PolicyDocument:{Statement:[grant,{Effect:'Deny',Action:'s3:GetObject',Resource:'arn:aws:s3:::b/secret'}]}});
  file('use','# @resource arn:aws:s3:::b/*\n# @actions s3:GetObject');
  const out=await exec([stack('app','app')],[stack('later','empty')]);
  assert.equal(all(out.result.steps[0]).find(f=>f.action==='s3:GetObject').severity,'warning');
  assert.equal(all(out.result.steps[1]).filter(f=>f.action==='s3:GetObject').length,0);
});

// @verifies DI-081-01
test('derive requirements only for the configured features',()=>{
  const check=(Type,Properties)=>resourceActions({Type:'AWS::'+Type,Properties},{partition:'aws',account:'1',region:'r'});
  for(const [type,props,action] of [
    ['Lambda::Function',{VpcConfig:{}},'ec2:CreateNetworkInterface'],
    ['Lambda::Function',{DeadLetterConfig:{TargetArn:'arn:aws:sns:r:1:t'}},'sns:Publish'],
    ...['sqs:ReceiveMessage','kinesis:GetRecords','dynamodb:GetRecords'].map(a=>['Lambda::EventSourceMapping',{EventSourceArn:'arn:aws:'+a.split(':')[0]+':r:1:q'},a]),
    ['StepFunctions::StateMachine',{LoggingConfiguration:{Level:'ALL'}},'logs:CreateLogDelivery'],
    ['ECS::TaskDefinition',{ExecutionRoleArn:'role',ContainerDefinitions:[{Image:'123.dkr.ecr.r.amazonaws.com/app:tag'}]},'ecr:BatchGetImage'],
    ['ECS::TaskDefinition',{ExecutionRoleArn:'role',ContainerDefinitions:[{Secrets:[{ValueFrom:'token'}]}]},'ssm:GetParameters'],
    ['ECS::TaskDefinition',{ExecutionRoleArn:'role',ContainerDefinitions:[{LogConfiguration:{LogDriver:'awslogs'}}]},'logs:PutLogEvents'],
    ['Lambda::EventInvokeConfig',{DestinationConfig:{OnFailure:{Destination:'arn:aws:sqs:r:1:q'}}},'sqs:SendMessage'],
    ['Lambda::Function',{TracingConfig:{Mode:'Active'}},'xray:PutTraceSegments'],
    ['Events::Rule',{Targets:[{RoleArn:'r',Arn:'arn:aws:states:r:1:sm'}]},'states:StartExecution'],
    ['Scheduler::Schedule',{Target:{RoleArn:'r',Arn:'arn:aws:lambda:r:1:fn'}},'lambda:InvokeFunction']
  ]){
    assert.ok(check(type,props).some(u=>u.action===action),action);
    assert.ok(!check(type,{}).some(u=>u.action===action));
  }
});

// @verifies DI-081-01
test('a recorded role with an unreadable policy still exposes a boundary denial',async t=>{
  const {file,connection,args,stack,replies}=fixture(t);
  const roleArn=role+'Worker';
  const config={arn:roleArn,policies:[],managed_policy_arns:['missing'],trust};
  const env={account:'123456789012',region:'us-east-1',absent_stacks:['app','data'],
    roles:{Worker:config,CfnDeploy:{arn:role+'CfnDeploy',policies:[{name:'deploy',document:{Statement:[grant]}}]}},
    schemas:{'AWS::Lambda::Function':replies.DescribeType().Schema,'AWS::SQS::Queue':replies.DescribeType().Schema},
    managed_policies:{boundary:{document:{Statement:[{...grant,Action:'sqs:*'}]}}}};
  const plan=args([stack('app','app'),stack('data','data')]);
  const check=async()=> (await run(plan,{snapshot:file('stored',env)},{connection})).result;
  const missing=await check();
  assert.ok(missing.unchecked.some(k=>k.includes('logs:PutLogEvents')&&k.includes('managed policy')));
  assert.equal(required(missing.steps[0])[0].severity,'warning');
  replies.SimulateCustomPolicy=r=>({EvaluationResults:r.ActionNames.map(EvalActionName=>({EvalActionName,
    EvalDecision:EvalActionName.startsWith('logs:')?'implicitDeny':'allowed'}))});
  config.boundary_arn='boundary';
  const logs=result=>all(result.steps[0]).filter(f=>f.action==='logs:PutLogEvents');
  assert.equal(logs(await check())[0].severity,'warning');
  delete config.boundary_arn;
  config.managed_policy_arns=[];
  config.policies=[{name:'sqs',document:{Statement:[{...grant,Action:'sqs:*'}]}}];
  assert.equal(logs(await check())[0].severity,'warning');
  config.managed_policy_arns=['missing'];
  config.policies=[{name:'deny',document:{Statement:[{...grant,Effect:'Deny'}]}}];
  replies.SimulateCustomPolicy=r=>({EvaluationResults:r.ActionNames.map(EvalActionName=>({EvalActionName,EvalDecision:'explicitDeny'}))});
  const [denied]=logs(await check());
  assert.equal(denied.decision,'explicitDeny');
  assert.equal(denied.severity,'warning');
});

// @verifies DI-081-01
test('SAM policy lookup tries standard paths in order and preserves missing event source permissions',async t=>{
  const {file,connection,calls,replies,stack}=fixture(t);
  const prefix='arn:aws:iam::aws:policy/';
  replies.GetPolicy=({PolicyArn})=>{
    if(PolicyArn===prefix+'job-function/Named'||PolicyArn.endsWith('AWSLambdaBasicExecutionRole'))return {Policy:{DefaultVersionId:'v1'}};
    throw Object.assign(Error(),{name:'NoSuchEntity'});
  };
  replies.GetPolicyVersion=()=>({PolicyVersion:{Document:{Statement:[grant]}}});
  file('sam',{Resources:{Job:{Type:'AWS::Serverless::Function',Properties:{Runtime:'nodejs22.x',Handler:'index.run',
    InlineCode:'return 1',Policies:['Named','Unavailable'],Events:{Queue:{Type:'SQS',Properties:{Queue:'arn:aws:sqs:us-east-1:123456789012:q'}}}}}}});
  const args={plan:file('plan',{role:role+'CfnDeploy',stacks:[stack('app','sam')]})};
  const out=join(file('saved',''));
  assert.equal((await snapshot(args,{out},{connection})).exitCode,0);
  const stored=JSON.parse(readFileSync(out,'utf8'));
  assert.ok(stored.managed_policies[prefix+'job-function/Named']);
  assert.deepEqual(calls.filter(c=>c.name==='GetPolicy'&&c.r.PolicyArn.endsWith('/Named')).map(c=>c.r.PolicyArn),
    ['','service-role/','job-function/'].map(p=>prefix+p+'Named'));
  const result=await run(args,{snapshot:out},{connection});
  assert.equal(required(result.result.steps[0])[0].severity,'warning');
  assert.ok(result.result.unchecked.includes('app/Job: no declared application actions'));
  assert.match(result.stdout,/Unchecked: app\/Job: no declared application actions/);
});

// @verifies DI-081-01
test('unconditional trust failures block, while an unresolved condition only warns',async t=>{
  const {replies,exec,stack}=fixture(t);
  const statement={...trust.Statement,Principal:{Service:'ecs-tasks.amazonaws.com'}};
  replies.GetRole=r=>({Role:{Arn:role+r.RoleName,AssumeRolePolicyDocument:r.RoleName==='CfnDeploy'?deploymentTrust:{Statement:[statement]}}});
  const check=async()=>all((await exec([stack('app','app'),stack('data','data')])).result.steps[0])
    .find(f=>f.message.includes('trust'));
  assert.equal((await check()).severity,'error');
  statement.Principal=trust.Statement.Principal;
  statement.Condition={StringEquals:{'aws:SourceOrgID':'o-example'}};
  assert.equal((await check()).severity,'warning');
});

// @verifies DI-080-01
test('post-step role policies govern unchanged applications',async t=>{
  const {file,exec,stack,app,replies}=fixture(t);
  app.runsAs='app/Local';
  const Local={Type:'AWS::IAM::Role',Properties:{RoleName:'local',AssumeRolePolicyDocument:trust}};
  const Policy={Type:'AWS::IAM::Policy',Properties:{Roles:[{Ref:'Local'}],PolicyName:'worker',PolicyDocument:{Statement:[grant]}}};
  file('allow',{Resources:{Local,Policy}});
  Policy.Properties.PolicyDocument.Statement[0]={...grant,Effect:'Deny'};
  file('deny',{Resources:{Local,Policy}});
  replies.GetRole=({RoleName})=>{
    if(RoleName==='local')throw Object.assign(Error(),{name:'NoSuchEntity'});
    return {Role:{Arn:role+RoleName}};
  };
  replies.SimulateCustomPolicy=r=>({EvaluationResults:r.ActionNames.map(EvalActionName=>({EvalActionName,
    EvalDecision:r.PolicyInputList.some(p=>p.includes('Deny'))?'explicitDeny':'allowed'}))});
  const out=await exec([stack('app','allow'),stack('data','data')],[stack('app','deny')]);
  assert.deepEqual(out.result.steps.map(s=>required(s)[0].decision),['allowed','explicitDeny']);
});

// @verifies DI-080-01
test('a deployed task uses TaskRoleArn from step one even when no step changes it',async t=>{
  const {file,connection,args,app,stack,calls}=fixture(t);
  app.runsAs='app/Task';
  const arn=role+'Task';
  const stored={account:'123456789012',region:'us-east-1',absent_stacks:['data'],
    stacks:{app:{template:{Resources:{Task:{Type:'AWS::ECS::TaskDefinition',Properties:{TaskRoleArn:arn}}}}}},
    roles:{Task:{arn,trust:{Statement:{...trust.Statement,Principal:{Service:'ecs-tasks.amazonaws.com'}}},
      policies:[{name:'a',document:{Statement:[grant]}}]}}};
  const out=await run(args([stack('data','data')]),{snapshot:file('snapshot',stored)},{connection});
  assert.equal(required(out.result.steps[0])[0].decision,'allowed');
  assert.ok(calls.some(c=>c.r.ContextEntries?.some(e=>e.ContextKeyName==='aws:PrincipalArn'&&e.ContextKeyValues[0]===arn)));
});

// @verifies DI-080-01
test('unreadable roles warn without claiming the role is absent',async t=>{
  const {replies,exec,stack}=fixture(t);
  const get=replies.GetRole;
  replies.GetRole=r=>{
    if(r.RoleName==='Worker')throw Object.assign(Error(),{name:'AccessDenied'});
    return get(r);
  };
  const out=await exec([stack('app','app'),stack('data','data')]);
  assert.equal(out.result.verdict,'INDETERMINATE',out.stdout);
  assert.doesNotMatch(out.stdout,/Missing role/);
});

// @verifies DI-080-01
test('a specified path extends the resource ARN without copying parent tags',async t=>{
  const {file,exec,stack,calls}=fixture(t);
  file('use','// @resource data/Files/uploads/*\n// @actions s3:PutObject');
  file('bucket',readFileSync('examples/files.yaml','utf8'));
  await exec([stack('app','app'),stack('data','bucket')]);
  const request=calls.find(c=>c.r.ActionNames?.includes('s3:PutObject')).r;
  assert.deepEqual(request.ResourceArns,['arn:aws:s3:::sample-app-files/uploads/*']);
  assert.ok(!request.ContextEntries.some(e=>e.ContextKeyName.startsWith('aws:ResourceTag/')));
});

// @verifies DI-078-01
test('JSDoc declarations are read and every listed file must declare an action',t=>{
  const {file,args,stack,app}=fixture(t);
  file('use','/** @resource data/Q */\n/** @actions sqs:ReceiveMessage */');
  assert.equal(readPlan(args([stack('app','app')]),{}).apps[0].uses.length,1);
  app.sources.push('blank.ts');
  file('blank.ts','const x=1;');
  assert.match(readPlan(args([stack('app','app')]),{}).errors[0],/blank.ts: no application declarations/);
});

// @verifies DI-080-01
test('removing the application ends checks, but a nonexistent owner is an error',async t=>{
  const {exec,stack}=fixture(t);
  const out=await exec([stack('app','app'),stack('data','data')],[{stack:'app',delete:true},{stack:'data',delete:true}],[stack('other','empty')]);
  for(const step of out.result.steps.slice(1))assert.ok(!all(step).some(f=>/runsAs|missing data/.test(f.message)));
  const absent=await exec([stack('other','empty')]);
  assert.ok(all(absent.result.steps[0]).some(f=>f.severity==='error'&&f.message.includes('Missing runsAs')));
});

// @verifies DI-080-01
test('a later policy change rechecks an unchanged event source, not unrelated steps',async t=>{
  const {file,stack,exec,replies}=fixture(t);
  const Local={Type:'AWS::IAM::Role',Properties:{RoleName:'local',AssumeRolePolicyDocument:trust,
    Policies:[{PolicyName:'read',PolicyDocument:{Statement:[grant]}}]}};
  const Worker={...worker,Properties:{...worker.Properties,Role:{'Fn::GetAtt':['Local','Arn']}}};
  const Mapping={Type:'AWS::Lambda::EventSourceMapping',Properties:{EventSourceArn:'arn:aws:sqs:us-east-1:123456789012:events',FunctionName:'worker'}};
  file('first',{Resources:{Local,Worker,Mapping}});
  Local.Properties.Policies[0].PolicyDocument.Statement=[{...grant,Effect:'Deny'}];
  file('second',{Resources:{Local,Worker,Mapping}});
  file('third',{Resources:{Local,Worker:worker,Mapping}});
  replies.GetRole=({RoleName})=>{
    if(RoleName==='local')throw Object.assign(Error(),{name:'NoSuchEntity'});
    return {Role:{Arn:role+RoleName}};
  };
  replies.SimulateCustomPolicy=r=>({EvaluationResults:r.ActionNames.map(EvalActionName=>({EvalActionName,
    EvalDecision:r.PolicyInputList.some(p=>p.includes('Deny'))?'explicitDeny':'allowed'}))});
  const out=await exec([stack('app','first'),stack('data','data')],[stack('other','empty')],[stack('app','second')],[stack('app','third')]);
  const rows=out.result.steps.map(s=>all(s).filter(f=>f.logicalId==='Mapping'&&f.action==='sqs:ReceiveMessage'));
  assert.deepEqual(rows.map(r=>r[0]?.decision),['allowed',undefined,'explicitDeny','allowed']);
});

// @verifies DI-081-01
test('unchanged deployed service roles do not block an unrelated deployment',async t=>{
  const {file,connection,stack}=fixture(t);
  const stored={account:'123456789012',region:'us-east-1',absent_stacks:['other'],
    stacks:{app:{template:{Resources:{Worker:worker}}}},roles:{
      Worker:{arn:role+'Worker',trust:{Statement:[]},policies:[]},
      CfnDeploy:{arn:role+'CfnDeploy',policies:[{name:'allow',document:{Statement:[grant]}}]}}};
  const out=await run({plan:file('plan',{role:role+'CfnDeploy',stacks:[stack('other','empty')]})},{snapshot:file('snapshot',stored)},{connection});
  assert.equal(out.result.verdict,'PASS',out.stdout);
});

// @verifies DI-081-01
test('check both invocation destinations and mapping failure destinations',()=>{
  const DestinationConfig={OnSuccess:{Destination:'arn:aws:sns:r:1:ok'},OnFailure:{Destination:'arn:aws:sqs:r:1:bad'}};
  for(const kind of ['EventInvokeConfig','EventSourceMapping']){
    const uses=resourceActions({Type:'AWS::Lambda::'+kind,Properties:{DestinationConfig,EventSourceArn:'arn:aws:sqs:r:1:q'}},{});
    assert.ok(uses.some(u=>u.action==='sqs:SendMessage'));
    assert.equal(uses.some(u=>u.action==='sns:Publish'),kind==='EventInvokeConfig');
  }
});

// @verifies DI-081-01
test('known unsupported targets are listed, unknown target types warn',async t=>{
  const {file,exec,stack}=fixture(t);
  for(const value of ['arn:aws:batch:r:1:queue',{'Fn::GetAtt':['Worker','Unknown']}]){
    file('rule',{Resources:{Worker:worker,Rule:{Type:'AWS::Events::Rule',Properties:{Targets:[{Arn:value,RoleArn:role+'Worker'}]}}}});
    const out=await exec([stack('app','rule'),stack('data','data')]);
    if(typeof value==='string'){
      assert.ok(out.result.unchecked.some(v=>v.includes('Unsupported EventBridge target')));
      assert.equal(out.result.verdict,'PASS',out.stdout);
    }else assert.ok(all(out.result.steps[0]).some(f=>f.severity==='warning'&&f.message.includes('EventBridge target')));
  }
  const inspect=(Type,Properties)=>resourceActions({Type:'AWS::'+Type,Properties},{});
  for(const [type,props] of [
    ['Scheduler::Schedule',{Target:{Arn:'arn:aws:scheduler:::aws-sdk:s3:getObject'}}],
    ['Lambda::EventSourceMapping',{EventSourceArn:'arn:aws:kafka:r:1:cluster/demo'}]
  ])assert.ok(inspect(type,props).some(u=>u.notice&&!u.unresolved));
  for(const [type,props] of [
    ['Lambda::EventSourceMapping',{EventSourceArn:'\0*'}],
    ['Lambda::EventInvokeConfig',{DestinationConfig:{OnSuccess:{Destination:'\0*'}}}],
    ['ECS::TaskDefinition',{ExecutionRoleArn:role+'Worker',ContainerDefinitions:[{Image:'\0*'}]}]
  ])assert.ok(inspect(type,props).some(u=>u.unresolved));
});

// @verifies DI-081-01
test('limit logging, stream and EC2 task permissions to the needed operations',async t=>{
  const inspect=(Type,Properties)=>resourceActions({Type:'AWS::'+Type,Properties},{}).map(u=>u.action);
  const logs=inspect('StepFunctions::StateMachine',{LoggingConfiguration:{Level:'ALL'}});
  assert.equal(logs.length,8);
  assert.ok(!logs.some(a=>/CreateLogStream|PutLogEvents/.test(a)));
  for(const svc of ['dynamodb','kinesis'])assert.ok(!inspect('Lambda::EventSourceMapping',{EventSourceArn:'arn:aws:'+svc+':r:1:stream/x'}).includes(svc+':ListStreams'));
  const containers=[{Image:'123.dkr.ecr.r.amazonaws.com/image',LogConfiguration:{LogDriver:'awslogs'},Secrets:[{ValueFrom:'secret'}]}];
  assert.deepEqual(inspect('ECS::TaskDefinition',{ContainerDefinitions:containers}),['ssm:GetParameters']);
  assert.ok(inspect('ECS::TaskDefinition',{ContainerDefinitions:containers,RequiresCompatibilities:['FARGATE']}).includes('ecr:BatchGetImage'));
  const {file,exec,stack}=fixture(t);
  file('logs',{Resources:{Worker:worker,Group:{Type:'AWS::Logs::LogGroup',Properties:{LogGroupName:'/aws/lambda/worker'}}}});
  const findings=all((await exec([stack('app','logs'),stack('data','data')])).result.steps[0]);
  assert.ok(!findings.some(f=>f.logicalId==='Worker'&&f.action==='logs:CreateLogGroup'));
  assert.ok(findings.some(f=>f.action==='logs:PutLogEvents'));
});

// @verifies DI-081-01
test('evaluate service-specific source ARNs and regional Step Functions principals',async t=>{
  const {file,replies,connection}=fixture(t);
  const account='123456789012',prefix='arn:aws:',region='us-east-1';
  const arn=role+'Worker';
  for(const [Type,Properties,Service,source] of [
    ['Lambda::Function',worker.Properties,'lambda.amazonaws.com',prefix+'lambda:'+region+':'+account+':function:work*'],
    ['Scheduler::Schedule',{Name:'test',GroupName:'team',Target:{RoleArn:arn,Arn:'arn:aws:sqs:r:1:q'}},'scheduler.amazonaws.com',prefix+'scheduler:'+region+':'+account+':schedule-group/team'],
    ['ECS::TaskDefinition',{TaskRoleArn:arn},'ecs-tasks.amazonaws.com',prefix+'ecs:'+region+':'+account+':*'],
    ['StepFunctions::StateMachine',{StateMachineName:'sm',RoleArn:arn},'states.us-east-1.amazonaws.com',prefix+'states:'+region+':'+account+':stateMachine:sm']
  ]){
    file('source',{Resources:{Work:{Type:'AWS::'+Type,Properties}}});
    const args={plan:file('plan',{role:role+'CfnDeploy',stacks:[{stack:'app',template:'source'}]})};
    const check=async (id,pattern,principal=Service)=>{
      const statement={...trust.Statement,Principal:{Service:principal},Condition:{StringEquals:{'aws:SourceAccount':id},ArnLike:{'aws:SourceArn':pattern}}};
      replies.GetRole=r=>({Role:{Arn:role+r.RoleName,AssumeRolePolicyDocument:r.RoleName==='CfnDeploy'?deploymentTrust:{Statement:statement}}});
      const out=await run(args,{},{connection});
      return all(out.result.steps[0]).find(f=>f.message.includes('trust'))?.severity;
    };
    assert.equal(await check(account,source),undefined,Type);
    assert.equal(await check('000000000000',source),'error',Type);
    assert.equal(await check(account,'arn:aws:wrong:*'),'warning',Type);
    if(Type==='Lambda::Function')assert.equal(await check(account,source,'lambda.us-east-1.amazonaws.com'),'error');
  }
});

// @verifies DI-081-01
test('resolve qualified names, partial ARNs and alias or version references to the function role',async t=>{
  const {file,exec,stack}=fixture(t);
  const partial='123456789012:function:worker';
  const Version={Type:'AWS::Lambda::Version',Properties:{FunctionName:{Ref:'Worker'}}};
  const Alias={Type:'AWS::Lambda::Alias',Properties:{Name:'live',FunctionName:{Ref:'Worker'},FunctionVersion:'1'}};
  for(const FunctionName of ['worker:3',partial,partial+':live','arn:aws:lambda:us-east-1:'+partial+':1',{Ref:'Version'},{Ref:'Alias'}]){
    const Mapping={Type:'AWS::Lambda::EventSourceMapping',Properties:{FunctionName,EventSourceArn:'arn:aws:sqs:r:1:q'}};
    const Invoke={Type:'AWS::Lambda::EventInvokeConfig',Properties:{FunctionName,DestinationConfig:{OnSuccess:{Destination:'arn:aws:sns:r:1:t'}}}};
    file('qualified',{Resources:{Worker:worker,Version,Alias,Mapping,Invoke}});
    const out=await exec([stack('app','qualified'),stack('data','data')]);
    for(const id of ['Mapping','Invoke'])assert.ok(all(out.result.steps[0]).some(f=>
      f.logicalId===id&&f.decision==='allowed'&&f.message.includes(role+'Worker')),JSON.stringify(FunctionName)+out.stdout);
  }
});

// @verifies DI-078-01
test('S3 object and multipart actions use object scope except bucket actions',async t=>{
  const {file,exec,stack}=fixture(t);
  const actions=['GetObjectAttributes','RestoreObject','PutObjectRetention','PutObjectLegalHold','GetObjectVersionTagging','ListMultipartUploadParts','ListBucketMultipartUploads'];
  file('use','# @resource data/Files\n# @actions '+actions.map(a=>'s3:'+a).join(', '));
  file('bucket',readFileSync('examples/files.yaml','utf8'));
  const out=await exec([stack('app','app'),stack('data','bucket')]);
  for(const a of actions)assert.equal(all(out.result.steps[0]).find(f=>f.action==='s3:'+a).resource,
    'arn:aws:s3:::sample-app-files'+(a.includes('Bucket')?'':'/*'));
});

// @verifies DI-081-01
test('propagate transient role lookup errors and execution policy access failures',async t=>{
  const {replies,exec,stack}=fixture(t);
  const get=replies.GetRole;
  for(const name of ['Throttling','ExpiredToken','AccessDenied']){
    replies.GetRole=r=>{
      if(name!=='AccessDenied'&&r.RoleName==='Worker')throw Object.assign(Error(name),{name});
      const result=get(r);
      if(r.RoleName==='CfnDeploy'&&name==='AccessDenied')
        result.Role.PermissionsBoundary={PermissionsBoundaryArn:'arn:aws:iam::123456789012:policy/b'};
      return result;
    };
    replies.GetPolicy=()=>{throw Object.assign(Error(name),{name})};
    const out=await exec([stack('app','app'),stack('data','data')]);
    assert.equal(out.exitCode,1);
    assert.match(out.stderr,new RegExp(name));
  }
});

// @verifies DI-081-01
test('optional Lambda denials explain missing logs and traces',async t=>{
  const {file,exec,stack,replies}=fixture(t);
  file('trace',{Resources:{Worker:{...worker,Properties:{...worker.Properties,TracingConfig:{Mode:'Active'},LoggingConfig:{LogGroup:'named'}}}}});
  replies.SimulateCustomPolicy=r=>({EvaluationResults:r.ActionNames.map(EvalActionName=>({EvalActionName,
    EvalDecision:/^(logs|xray):/.test(EvalActionName)?'explicitDeny':'allowed'}))});
  const out=await exec([stack('app','trace'),stack('data','data')]);
  assert.notEqual(out.result.verdict,'BLOCKED');
  for(const [action,expected] of [['logs:CreateLogGroup',/still run.*logs/],['logs:PutLogEvents',/still run.*logs/],['xray:PutTraceSegments',/still run.*traces/]]){
    const finding=all(out.result.steps[0]).find(f=>f.action===action);
    assert.equal(finding.severity,'warning');
    assert.match(finding.message,expected);
  }
});

async function machineTrust(t,op,name,pattern){
  const {file,replies,connection}=fixture(t);
  const Properties={RoleArn:role+'Worker',StateMachineName:name};
  file('machine',{Resources:{Machine:{Type:'AWS::StepFunctions::StateMachine',Properties}}});
  const statement={...trust.Statement,Principal:{Service:'states.amazonaws.com'},
    Condition:{[op]:{'aws:SourceArn':'arn:aws:states:us-east-1:123456789012:stateMachine:'+pattern}}};
  replies.GetRole=r=>({Role:{Arn:role+r.RoleName,AssumeRolePolicyDocument:r.RoleName==='CfnDeploy'?deploymentTrust:{Statement:statement}}});
  const out=await run({plan:file('plan',{role:role+'CfnDeploy',stacks:[{stack:'app',template:'machine'}]})},{},{connection});
  return all(out.result.steps[0]).find(f=>f.message.includes('trust'))?.severity;
}

// @verifies DI-081-01
test('a source pattern can cover an automatically named state machine',async t=>{
  assert.equal(await machineTrust(t,'ArnLike',undefined,'*'),undefined);
  assert.equal(await machineTrust(t,'ArnLike',undefined,'fixed'),'warning');
});

// @verifies DI-081-01
test('StringEquals compares a source ARN literally',async t=>{
  assert.equal(await machineTrust(t,'StringEquals','demo','*'),'warning');
  assert.equal(await machineTrust(t,'StringEquals','demo','demo'),undefined);
  for(const op of ['ArnEquals','StringLike'])assert.equal(await machineTrust(t,op,'demo','*'),undefined);
});

// @verifies DI-081-01
test('ignore EventBridge targets without a target or rule role',()=>{
  const Properties={Targets:[{Arn:'\0*'}]};
  assert.deepEqual(resourceActions({Type:'AWS::Events::Rule',Properties},{}),[]);
});

// @verifies DI-081-01
test('recognize ECR before checking unresolved image components and skip EC2 without an execution role',()=>{
  const inspect=(Image,ExecutionRoleArn)=>resourceActions({Type:'AWS::ECS::TaskDefinition',
    Properties:{ExecutionRoleArn,ContainerDefinitions:[{Image}]}},{partition:'aws'});
  for(const repo of ['app','\0*']){
    const uses=inspect('123.dkr.ecr.r.amazonaws.com/'+repo+':\0*',role+'Worker');
    assert.equal(uses.find(u=>u.action==='ecr:BatchGetImage')?.arn,'arn:aws:ecr:r:123:repository/'+repo);
    assert.ok(!uses.some(u=>u.notice));
  }
  assert.ok(inspect('\0*',role+'Worker').some(u=>u.unresolved));
  assert.deepEqual(inspect('\0*'),[]);
});

// @verifies DI-081-01
test('empty Lambda subnet IDs disable VPC operations',()=>{
  const Properties={VpcConfig:{SubnetIds:[]}};
  assert.ok(!resourceActions({Type:'AWS::Lambda::Function',Properties},{}).some(u=>u.action?.startsWith('ec2:')));
});

// @verifies DI-078-01
test('read declarations anywhere on a line and ignore unrelated Java annotations',t=>{
  const {file,stack,args}=fixture(t);
  const pairs=['///','##','"""',"'''",'/*\n','call(); //','{/*','<!--'].map((prefix,i)=>{
    const end=['','','"""',"'''",' */','',' */}',' -->'][i];
    return prefix+' @resource data/Q'+end+'\n'+prefix.trim()+' @actions sqs:SendMessage'+end;
  });
  file('use',['@action setName: (n) => {}','@action type: string','@Resource','@Action','@Resource private DataSource x;','@Resource(name="jdbc/x")',...pairs].join('\n'));
  assert.equal(readPlan(args([stack('app','app')]),{}).apps[0].uses.length,pairs.length);
});

// @verifies DI-078-01
test('report malformed marks, trailing text and empty actions alongside a valid declaration',t=>{
  const {file,stack,args}=fixture(t);
  const pair='@resource data/Q\n@actions sqs:SendMessage';
  for(const [input,n] of [
    ['@resource Q\n@actions SendMessage',3],['@resource\n@actions',3],['@Resource data/Q',3],['@resources data/Q',3],['@resource: data/Q',3],['@resource data/Q trailing',3],
    ['@resource data/Q',3],['@resource Q\n@actions s3:GetObject',3],['@actions s3:GetObject',3],['@actions s3:*',3],
    ...['@action a:b','@actions: a:b','@actions a:b,','@actions a:b,,c:d','@actions a:b text'].map(a=>['@resource data/Q\n'+a,4])
  ]){
    file('use',pair+'\n'+input);
    assert.match(readPlan(args([stack('app','app')]),{}).errors[0],new RegExp('use:'+n+':'),input);
  }
});

// @verifies DI-081-01
test('do not simulate inline policies without a Statement',async t=>{
  const {stack,exec,replies,calls}=fixture(t);
  replies.GetRolePolicy=r=>({PolicyDocument:r.RoleName==='Worker'?{SQSSendMessagePolicy:{QueueName:'q'}}:{Statement:[grant]}});
  const out=await exec([stack('app','app'),stack('data','data')]);
  assert.ok(required(out.result.steps[0]).some(f=>f.severity==='warning'&&f.message.includes('Invalid inline')));
  assert.ok(!calls.some(c=>JSON.stringify(c.r.PolicyInputList??[]).includes('SQSSendMessagePolicy')));
});

const inspectService=(Type,Properties)=>resourceActions({Type:'AWS::'+Type,Properties},{partition:'aws',region:'r',account:'1'});
const taskUses=container=>inspectService('ECS::TaskDefinition',{ExecutionRoleArn:'role',ContainerDefinitions:[container]});
// @verifies DI-081-01
test('S3 destinations require bucket listing and object writes',()=>{
  const uses=inspectService('Lambda::EventInvokeConfig',{DestinationConfig:{OnFailure:{Destination:'arn:aws:s3:::bucket'}}});
  assert.deepEqual(uses.map(u=>[u.action,u.arn]),[['s3:ListBucket','arn:aws:s3:::bucket'],['s3:PutObject','arn:aws:s3:::bucket/*']]);
});
// @verifies DI-081-01
test('only Scheduler uses the role to send to a dead-letter queue',()=>{
  const target={RoleArn:'role',Arn:'arn:aws:lambda:r:1:fn',DeadLetterConfig:{Arn:'arn:aws:sqs:r:1:dlq'}};
  const dlq=u=>u.action==='sqs:SendMessage'&&u.arn===target.DeadLetterConfig.Arn;
  assert.ok(inspectService('Scheduler::Schedule',{Target:target}).some(dlq));
  assert.ok(!inspectService('Events::Rule',{Targets:[target]}).some(dlq));
});
// @verifies DI-081-01
test('ECS only creates a configured log group if it is not already known',async t=>{
  const {file,stack,exec}=fixture(t);
  const log={LogDriver:'awslogs',Options:{'awslogs-group':'demo','awslogs-create-group':'true'}};
  const container={LogConfiguration:log};
  assert.equal(taskUses(container).find(u=>u.action==='logs:CreateLogGroup').arn,'arn:aws:logs:r:1:log-group:demo');
  file('logs',{Resources:{Worker:worker,Group:{Type:'AWS::Logs::LogGroup',Properties:{LogGroupName:'demo'}},
    Job:{Type:'AWS::ECS::TaskDefinition',Properties:{ExecutionRoleArn:role+'Worker',ContainerDefinitions:[container]}}}});
  const findings=all((await exec([stack('app','logs'),stack('data','data')])).result.steps[0]).filter(f=>f.logicalId==='Job');
  assert.ok(findings.some(f=>f.action==='logs:PutLogEvents'));
  assert.ok(!findings.some(f=>f.action==='logs:CreateLogGroup'));
});
// @verifies DI-081-01
test('ECS reads repository credentials and the environment file and bucket',()=>{
  const secret='arn:aws:secretsmanager:r:1:secret:key',bucket='arn:aws:s3:::b';
  const uses=taskUses({RepositoryCredentials:{CredentialsParameter:secret},EnvironmentFiles:[{Type:'s3',Value:bucket+'/env/app'}]});
  for(const [action,arn] of [['secretsmanager:GetSecretValue',secret],['s3:GetObject',bucket+'/env/app'],['s3:GetBucketLocation',bucket]])
    assert.ok(uses.some(u=>u.action===action&&u.arn===arn));
});
// @verifies DI-081-01
test('ECS does not require checking layer availability',()=>{
  const uses=taskUses({Image:'123.dkr.ecr.r.amazonaws.com/app:tag'});
  assert.ok(!uses.some(u=>u.action==='ecr:BatchCheckLayerAvailability'));
});
// @verifies DI-081-01
test('Lambda file systems are listed once without simulating mounts',async t=>{
  const {file,exec,stack,calls}=fixture(t);
  for(const Arn of ['arn:aws:elasticfilesystem:r:1:access-point/fsap-1','arn:aws:s3files:r:1:access-point/ap',{'Fn::GetAtt':['Data','Unknown']}]){
    file('mount',{Resources:{Data:{...queue,Properties:{QueueName:'mnt'}},Worker:{...worker,Properties:{...worker.Properties,FileSystemConfigs:[{Arn},{Arn}]}}}});
    const out=await exec([stack('app','mount'),stack('data','data')]);
    assert.equal(out.result.verdict,'PASS',out.stdout);
    assert.deepEqual(out.result.unchecked,['app/Worker: Lambda file system access']);
  }
  assert.ok(!calls.some(c=>c.r.ActionNames?.includes('elasticfilesystem:ClientMount')));
});
// @verifies DI-081-01
test('Step Functions tracing requires four optional X-Ray actions',()=>{
  const uses=inspectService('StepFunctions::StateMachine',{TracingConfiguration:{Enabled:true}}).filter(u=>u.optional);
  assert.deepEqual(uses.map(u=>u.action),['xray:PutTraceSegments','xray:PutTelemetryRecords','xray:GetSamplingRules','xray:GetSamplingTargets']);
});
// @verifies DI-081-01
test('Kinesis only subscribes on the consumer ARN',()=>{
  const stream='arn:aws:kinesis:r:1:stream/demo',consumer=stream+'/consumer/name:123';
  const uses=inspectService('Lambda::EventSourceMapping',{EventSourceArn:consumer});
  assert.ok(uses.some(u=>u.action==='kinesis:SubscribeToShard'));
  for(const u of uses)assert.equal(u.arn,u.action==='kinesis:SubscribeToShard'?consumer:stream);
});
// @verifies DI-081-01
test('ignore conditions for another principal or action',async t=>{
  const {replies,exec,stack}=fixture(t);
  const Condition={StringEquals:{'sts:ExternalId':'other'}};
  const Statement=[{...trust.Statement,Principal:{AWS:'arn:aws:iam::111111111111:root'},Condition},
    {...trust.Statement,Action:'sts:TagSession',Condition},trust.Statement];
  replies.GetRole=r=>({Role:{Arn:role+r.RoleName,AssumeRolePolicyDocument:r.RoleName==='CfnDeploy'?deploymentTrust:{Statement}}});
  const out=await exec([stack('app','app'),stack('data','data')]);
  assert.ok(!all(out.result.steps[0]).some(f=>f.message.includes('trust')));
});
// @verifies DI-079-01
test('match export and import names containing the same pseudo parameter',t=>{
  const {file,stack}=fixture(t);
  const name={'Fn::Sub':'${AWS::Region}-x'};
  file('out',{Resources:{},Outputs:{X:{Value:'v',Export:{Name:name}}}});
  file('in',{Resources:{},Outputs:{Y:{Value:{'Fn::ImportValue':name}}}});
  const result=readPlan({plan:file('plan',{stacks:[stack('b','in'),stack('a','out')]})},{});
  assert.deepEqual(result.steps.map(g=>g.map(o=>o.input.stack)),[['a'],['b']]);
});
// @verifies DI-079-01
test('a parameter referring to the same stack output is not a dependency',t=>{
  const {file,stack}=fixture(t);
  const stacks=[{...stack('s','empty'),parameters:{Y:{output:'s/X'}}}];
  const result=readPlan({plan:file('plan',{stacks})},{});
  assert.deepEqual(result.errors,[]);
  assert.deepEqual(result.dependencies,[]);
});
// @verifies DI-001-01
test('reject unknown plan keys before reading application sources',t=>{
  const {file,stack}=fixture(t);
  const bad={stacks:[stack('s','empty')],app:[]};
  assert.ok(!new Validator(schemas.Plan).validate(bad).valid);
  assert.match(readPlan({plan:file('plan',bad)},{}).errors[0],/Unknown plan key: app/);
});
// @verifies DI-081-01
test('report trust failure only on the function owning the mapping role',async t=>{
  const {file,stack,exec,replies}=fixture(t);
  const Mapping={Type:'AWS::Lambda::EventSourceMapping',Properties:{FunctionName:'worker',EventSourceArn:'arn:aws:sqs:r:1:queue'}};
  file('mapped',{Resources:{Worker:worker,Mapping}});
  replies.GetRole=r=>({Role:{Arn:role+r.RoleName,AssumeRolePolicyDocument:r.RoleName==='CfnDeploy'?deploymentTrust:{Statement:[]}}});
  const out=await exec([stack('app','mapped'),stack('data','data')]);
  assert.deepEqual(all(out.result.steps[0]).filter(f=>f.message.includes('trust')).map(f=>f.logicalId),['Worker']);
});

// @verifies DI-081-01
test('ECS secret references preserve role grants, selectors and distinct generated identities',async t=>{
  const {file,stack,connection,replies}=fixture(t);
  const Secret={Type:'AWS::SecretsManager::Secret'};
  const Role={Type:'AWS::IAM::Role',Properties:{RoleName:'local',
    AssumeRolePolicyDocument:{Statement:{...trust.Statement,Principal:{Service:'ecs-tasks.amazonaws.com'}}},
    Policies:[{PolicyName:'secret',PolicyDocument:{Statement:[{...grant,Action:'secretsmanager:GetSecretValue',Resource:{Ref:'First'}}]}}]}};
  const get=replies.GetRole;
  replies.GetRole=r=>{
    if(r.RoleName==='local')throw Object.assign(Error(),{name:'NoSuchEntity'});
    return get(r);
  };
  replies.SimulateCustomPolicy=r=>({EvaluationResults:r.ActionNames.map(EvalActionName=>({EvalActionName,
    EvalDecision:EvalActionName!=='secretsmanager:GetSecretValue'||r.PolicyInputList.some(doc=>
      JSON.parse(doc).Statement.some(s=>iamPattern(s.Resource,r.ResourceArns[0])))?'allowed':'implicitDeny'}))});
  for(const source of ['plain','selector','credentials','named','prefix'])for(const id of ['First','Second']){
    const ref={Ref:id};
    const container=source==='credentials'?{RepositoryCredentials:{CredentialsParameter:ref}}:
      {Secrets:[{ValueFrom:source!=='selector'?ref:{'Fn::Join':['',[ref,':password::']]}}]};
    const Job={Type:'AWS::ECS::TaskDefinition',Properties:{ExecutionRoleArn:{'Fn::GetAtt':['Role','Arn']},ContainerDefinitions:[container]}};
    file('ecs',{Resources:{First:source==='prefix'?{...Secret,Properties:{Name:'db'}}:source==='named'?{...Secret,Properties:{Name:'app-first'}}:Secret,Second:source==='prefix'?{...Secret,Properties:{Name:'db-prod'}}:Secret,Role,Job}});
    const out=await run({plan:file('plan',{capabilities:['CAPABILITY_NAMED_IAM'],role:role+'CfnDeploy',stacks:[stack('app','ecs')]})},{},{connection});
    const rows=all(out.result.steps[0]).filter(f=>f.logicalId==='Job');
    assert.ok(!rows.some(f=>f.action==='ssm:GetParameters'),out.stdout);
    const access=rows.find(f=>f.action==='secretsmanager:GetSecretValue');
    assert.equal(access?.resource,'arn:aws:secretsmanager:us-east-1:123456789012:secret:'+(source==='prefix'?(id==='First'?'db':'db-prod'):source==='named'&&id==='First'?'app-first':id)+'-*');
    assert.equal(access?.severity,id==='First'?'none':'warning',source+id+out.stdout);
    assert.equal(out.result.verdict,id==='First'?'PASS':'INDETERMINATE',out.stdout);
  }
});

// @verifies DI-029-01
test('unnamed secrets use the logical ID rather than the stack name for CreateSecret',async t=>{
  const {file,stack,connection,replies}=fixture(t);
  const action='secretsmanager:CreateSecret',base='arn:aws:secretsmanager:us-east-1:123456789012:secret:';
  file('secret',{Resources:{Credentials:{Type:'AWS::SecretsManager::Secret'}}});
  const args={plan:file('plan',{role:role+'CfnDeploy',stacks:[stack('app','secret')]})};
  replies.DescribeType=()=>({Schema:{handlers:{create:{permissions:[action]}}}});
  replies.SimulateCustomPolicy=r=>({EvaluationResults:r.ActionNames.map(EvalActionName=>({EvalActionName,
    EvalDecision:JSON.parse(r.PolicyInputList[0]).Statement.some(s=>iamPattern(s.Resource,r.ResourceArns[0]))?'allowed':'implicitDeny'}))});
  for(const [prefix,verdict] of [['app','INDETERMINATE'],['Credentials','PASS']]){
    replies.GetRolePolicy=()=>({PolicyDocument:{Statement:[{...grant,Action:action,Resource:base+prefix+'-*'}]}});
    const out=await run(args,{},{connection});
    assert.equal(out.result.verdict,verdict,out.stdout);
    assert.equal(all(out.result.steps[0]).find(f=>f.action===action)?.resource,base+'Credentials-*');
  }
});

// @verifies DI-081-01
test('a matching explicit trust denial overrides an allow',async t=>{
  const {replies,exec,stack}=fixture(t);
  const Statement=[trust.Statement,{...trust.Statement,Effect:'Deny'}];
  replies.GetRole=r=>({Role:{Arn:role+r.RoleName,AssumeRolePolicyDocument:r.RoleName==='CfnDeploy'?deploymentTrust:{Statement}}});
  const out=await exec([stack('app','app'),stack('data','data')]);
  assert.ok(all(out.result.steps[0]).some(f=>f.severity==='error'&&f.message.includes('trust')),out.stdout);
});

// @verifies DI-078-01 FR-016-02
test('LF and CRLF plans, templates and application sources yield the same rehearsal',async t=>{
  const {file,connection,app,stack}=fixture(t);
  const plan={role:role+'CfnDeploy',apps:[app],stacks:[stack('data','data'),stack('app','app')]};
  async function rehearse(eol){
    const write=(name,body)=>file(name,body.split('\n').join(eol));
    const args={plan:write('plan',JSON.stringify(plan,null,2))};
    write('app',JSON.stringify({Resources:{Worker:worker}},null,2));
    write('data','Resources:\n  Q:\n    Type: AWS::SQS::Queue\n    Properties:\n      QueueName: q\n');
    write('use','// @resource data/Q\n// @actions sqs:ReceiveMessage\n');
    const uses=readPlan(args,{}).apps[0].uses;
    const {result}=await run(args,{},{connection});
    const stacks=result.steps.flatMap(step=>step.stacks);
    return {uses,changes:stacks.flatMap(s=>s.changes),verdict:result.verdict,
      decisions:result.steps.flatMap(required).map(f=>f.decision)};
  }
  const lf=await rehearse('\n');
  assert.deepEqual(lf.changes.map(c=>[c.logicalId,c.change]),[['Q','create'],['Worker','create']]);
  assert.equal(lf.verdict,'PASS');
  assert.deepEqual(lf.decisions,['allowed']);
  assert.equal(lf.uses.length,1);
  assert.equal(lf.uses[0].target.stack,'data');
  assert.equal(lf.uses[0].target.id,'Q');
  assert.deepEqual(lf.uses[0].actions,['sqs:ReceiveMessage']);
  assert.deepEqual(await rehearse('\r\n'),lf);
});

// @verifies DI-098-01
test('external runsAs roles share policy reads and produce the same finding on replay',async t=>{
  for(const mode of ['allowed','explicitDeny','NoSuchEntity','AccessDenied','otherAccount','path']){
    const {app,file,args,stack,replies,calls,connection}=fixture(t);
    const arn=mode==='otherAccount'?role.replace('123456789012','210987654321')+'Foreign':role+(mode==='path'?'team/':'')+'Worker';
    app.runsAs=arn;
    const get=replies.GetRole;
    replies.GetRole=input=>{
      if(input.RoleName!=='Worker')return get(input);
      if(['NoSuchEntity','AccessDenied'].includes(mode))throw Object.assign(Error(mode),{name:mode});
      return {Role:{Arn:arn,AssumeRolePolicyDocument:trust}};
    };
    replies.SimulateCustomPolicy=r=>({EvaluationResults:r.ActionNames.map(EvalActionName=>({EvalActionName,
      EvalDecision:EvalActionName==='sqs:ReceiveMessage'&&mode==='explicitDeny'?mode:'allowed'}))});
    const plan=args([stack('app',mode==='allowed'?'app':'empty'),stack('data','data')]);
    const out=file('state','');
    const live=await run(plan,{}, {connection});
    assert.equal(live.result.planErrors.length,0);
    assert.equal(required(live.result.steps[0])[0].severity,
      ['allowed','path'].includes(mode)?'none':mode==='explicitDeny'?'error':'warning',mode+live.stdout);
    assert.equal(calls.filter(c=>c.name==='GetRole'&&c.r.RoleName!=='CfnDeploy').length,mode==='otherAccount'?0:1);
    assert.ok(live.result.checked.includes('applicationPermissions'));
    assert.equal((await snapshot(plan,{out},{connection})).exitCode,0);
    calls.length=0;
    const replay=await run(plan,{snapshot:out},{connection});
    assert.deepEqual(required(replay.result.steps[0]),required(live.result.steps[0]));
    assert.ok(!calls.some(c=>c.name==='GetRole'));
  }
  const {app,args,stack}=fixture(t);
  app.runsAs='arn:aws:iam::123456789012:user/notRole';
  assert.match(readPlan(args([stack('app','empty')]),{}).errors[0],/IAM role ARN/);
});
