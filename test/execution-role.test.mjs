import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {parse,parseAllDocuments} from 'yaml';
import {run} from '../dist/index.js';
import {executionFindings,roleStates,stepPermissions} from '../dist/execution-role.js';

const arn='arn:aws:iam::123456789012:role/';
const role=arn+'Exec';
const allow={Effect:'Allow',Action:'*',Resource:'*'};
const other={...allow,Action:['iam:UpdateRole','cloudformation:*']};
const trust=Service=>({Statement:[{Effect:'Allow',Principal:{Service},Action:'sts:AssumeRole'}]});
const yes=trust('cloudformation.amazonaws.com'),no=trust('lambda.amazonaws.com');
const doc=(...Statement)=>({Statement});
const roleType='AWS::IAM::Role',policyType='AWS::IAM::ManagedPolicy',nestedType='AWS::CloudFormation::Stack';
const child=TemplateURL=>({Type:nestedType,Properties:{TemplateURL}});
const handler=action=>({permissions:[action]});
const schemas={
  [roleType]:{createOnlyProperties:['/properties/RoleName'],handlers:{update:handler('iam:UpdateRole')}},
  [policyType]:{handlers:{create:handler('iam:AttachRolePolicy'),delete:handler('iam:DetachRolePolicy')}},
  [nestedType]:{handlers:{create:handler('cloudformation:CreateStack'),update:handler('cloudformation:UpdateStack')}}
};
const stack=Resources=>({template:{Resources},status:'CREATE_COMPLETE',
  resources:Object.entries(Resources).map(([logical_id,r])=>({logical_id,type:r.Type,
    physical_id:r.Properties.RoleName??logical_id}))});
const attach=name=>({Type:policyType,Properties:{ManagedPolicyName:name,Roles:['Plain','Path'],PolicyDocument:doc(allow)}});

// @verifies DI-034-01 DI-082-01
test('generate execution identity transitions and target ARNs from the role selection table',async t=>{
  const design=parseAllDocuments(readFileSync('spec/design.yaml','utf8')).find(d=>d.get('id')==='DI-034');
  const table=parse(design.get('statement').split('```yaml\n')[1].split('```')[0]);
  const dir=mkdtempSync(join(tmpdir(),'role-'));
  t.after(()=>rmSync(dir,{recursive:true}));
  function file(name,data){
    const path=join(dir,name);
    writeFileSync(path,JSON.stringify(data));
    return path;
  }
  let count=0;
  const cases=parse(`
directions: [gain, loss, same, move, deny, unknown]
# Each pair gives the previous-step and same-step results for the consumer.
# For deletion and replacement, loss denotes disappearance of the original ARN.
policy: [[allow, warn], [deny, warn], [allow, allow], [allow, warn], [deny, warn], [unknown, warn]]
boundary: [[allow, warn], [deny, warn], [allow, allow], [allow, allow], [deny, warn], [unknown, warn]]
trust: [[none, error], [error, warn], [none, none], single, [none, none], [none, none]]
delete: [identity, [missing, warn], identity, identity, identity, identity]
replace: [identity, [missing, warn], identity, identity, identity, identity]
`);
  for(const relation of table.relations)for(const subject of ['policy','boundary','trust','delete','replace'])
    for(const [i,direction] of cases.directions.entries()){
      const cell=cases[subject][i];
      if(typeof cell==='string')continue;
      const preceding=relation==='previous',expected=cell[preceding?0:1];
      const label=[relation,subject,direction].join(' ');
      const A=arn.replace('role/','policy/A'),B=A.slice(0,-1)+'B';
      const before=direction==='gain'?doc(other):doc(allow);
      const after={gain:doc(allow),loss:doc(other),same:doc({...allow,Sid:'new'}),move:doc(allow),
        deny:doc(allow,{...allow,Effect:'Deny'}),unknown:doc({...allow,Condition:{StringEquals:{'aws:PrincipalTag/team':'x'}}})}[direction];
      const trustBefore=subject==='trust'&&direction==='gain'?no:yes;
      const trustAfter=subject!=='trust'?yes:({gain:yes,loss:no,same:yes,
        deny:doc(...yes.Statement,{...no.Statement[0],Effect:'Deny'}),unknown:trust('*')})[direction];
      function definition(fresh){
        const PolicyName=fresh&&subject==='policy'&&direction==='move'?'New':'Base';
        return {Type:roleType,Properties:{RoleName:fresh&&subject==='replace'?'Replacement':'Exec',
          AssumeRolePolicyDocument:fresh?trustAfter:trustBefore,
          ...(subject==='boundary'?{PermissionsBoundary:fresh&&direction!=='same'?B:A}:{}),
          Policies:[{PolicyName,PolicyDocument:subject==='policy'?(fresh?after:before):doc(allow)}]}};
      }
      const old={R:definition(false)},next=subject==='delete'?{}:{R:definition(true)};
      const exec={arn:role,trust:trustBefore,managed_policy_arns:[],boundary_arn:old.R.Properties.PermissionsBoundary,
        policies:[{name:'Base',document:old.R.Properties.Policies[0].PolicyDocument}]};
      const stacks={},roots=[],uses=[];
      function add(name,changing,using,children={}){
        const prior={...changing?old:{},...using?{Removed:attach('Old')}:{},...children};
        stacks[name]=stack(prior);
        const template=file(name.replace('/','-'),{Resources:{...changing?next:{},...using?{Added:attach('New')}:{},...children}});
        if(!name.includes('/'))roots.push({stack:name,template});
        if(using)uses.push(name);
      }
      if(relation==='child'){
        add('root/C',true,false);add('root/S',false,true);
        add('root',false,true,{C:child('root-C'),S:child('root-S')});
      }else if(relation==='parent'){
        add('root/C',false,true);add('root',true,false,{C:child('root-C')});
      }else{
        add('root',true,relation==='self');
        if(relation!=='self')add('peer',false,true);
      }
      const environment={region:'us-east-1',account:'123456789012',stacks,schemas,
        roles:{Exec:exec,Path:{policies:[],managed_policy_arns:[],arn:arn+'team/Path'},Plain:{policies:[],managed_policy_arns:[],arn:arn+'Plain'}},
        managed_policies:{[A]:{document:before},[B]:{document:after}}};
      if(preceding){
        roots[0].role=arn+'Admin';
        environment.roles.Admin={...identity([inline(doc(allow))]),arn:roots[0].role,trust:yes};
      }
      const steps=preceding?roots.map(op=>({stacks:[op]})):[{stacks:roots}];
      const requests=[];
      const out=await run({plan:file('plan',{role,steps})},{snapshot:file('env',environment)},
        {connection:{region:'us-east-1',async call(op,r){
          assert.equal(op.split(':')[1],'SimulateCustomPolicy');
          requests.push(r);
          return {EvaluationResults:r.ActionNames.map(EvalActionName=>{
            const decisions=[r.PolicyInputList,r.PermissionsBoundaryPolicyInputList].filter(Boolean).map(list=>{
              const matches=list.flatMap(p=>JSON.parse(p).Statement).filter(s=>s.Action==='*');
              return matches.some(s=>s.Effect==='Deny')?'explicitDeny':matches.length?'allowed':'implicitDeny';
            });
            return {EvalActionName,EvalDecision:decisions.find(d=>d!=='allowed')??'allowed'};
          })};
        }}});
      const message=label+' '+(out.stdout??out.stderr);
      for(const name of uses){
        const row=out.result?.steps.at(-1).stacks.find(s=>s.stack===name);
        assert.ok(row,message);
        const findings=row.findings.filter(f=>f.check==='permission');
        if(preceding&&subject==='trust'&&direction==='gain'){
          assert.equal(row.verdict,'PASS',message);
          assert.equal(out.result.verdict,'PASS',message);
        }
        if(subject==='trust'){
          const trustRows=findings.filter(f=>/trust/.test(f.message));
          assert.deepEqual(trustRows.map(f=>f.severity),expected==='none'?[]:[expected==='warn'?'warning':'error'],message);
        }
        if(['delete','replace'].includes(subject)){
          assert.ok(findings.some(f=>f.severity==='warning'&&f.message.includes(preceding?'unavailable':'same operation')),message);
          continue;
        }
        for(const action of ['iam:AttachRolePolicy','iam:DetachRolePolicy']){
          const rows=findings.filter(f=>f.action===action);
          assert.deepEqual(rows.map(f=>f.resource).sort(),[arn+'Plain',arn+'team/Path'],message);
          for(const f of rows)assert.equal(f.severity,subject==='trust'||expected==='allow'?'none':expected==='deny'?'error':'warning',message);
          const checks=requests.filter(r=>r.ContextEntries&&r.ActionNames.includes(action));
          assert.ok(checks.length>0,message);
          for(const r of checks)assert.ok([arn+'Plain',arn+'team/Path'].includes(r.ResourceArns[0]),message);
          if(direction==='same')assert.ok(checks.length<=2,message);
        }
      }
      count++;
    }
  assert.equal(count,95);
});

// @verifies DI-034-01
test('require definite principal absence and an exact ARN before reporting missing trust',()=>{
  const check=trust=>executionFindings({roles:{Exec:{arn:role,trust}}},role);
  const statement=no.Statement[0];
  for(const delta of [{Principal:{}},{Action:[1]},{Principal:{Unsupported:'value'}},{Effect:'Other'},
    {Principal:{Service:[]}},{Principal:{Service:[1]}},{Principal:{Service:''}},{Principal:{Service:'\0*'}},
    {NotAction:'sts:AssumeRole'},{NotPrincipal:{}},{Action:undefined},{Condition:{}},{Principal:{Service:'?'}}])
    assert.deepEqual(check(doc({...statement,...delta})),[],JSON.stringify(delta));
  assert.equal(check(doc({...statement,Principal:{AWS:'account',Service:['lambda.amazonaws.com']}}))[0].severity,'error');
  assert.deepEqual(executionFindings({roles:{Exec:{arn:arn+'old/Exec',trust:no}}},role),[]);
  assert.deepEqual(executionFindings({roles:{}},undefined),[]);
});

const boundary=arn.replace('role/','policy/')+'Limit';
const inline=(document,name='Base')=>({name,document});
const identity=(policies,boundary_arn)=>({arn:role,policies,boundary_arn,managed_policy_arns:[]});
function proposal(type,prior,next,name='Exec',resourceArn=role){
  const side=Properties=>({imports:[],exports:{},template:{Resources:Properties?{R:{Type:type,Properties}}:{}},
    identities:new Map(Properties?[['R',{arn:resourceArn,name}]]:[])});
  const change=prior?'update':'create';
  return {stack:'producer',before:side(prior),after:side(next),
    changes:[{logicalId:'R',type,change,handlers:[change]}],findings:[]};
}
// @verifies DI-034-01
test('ignore retained resources, unrelated operations, and generated names without a physical match',()=>{
  const env={schemas,roles:{Exec:identity([inline(doc(allow))])},managed_policies:{},stacks:{}};
  const state=(p,arn=role)=>roleStates([{proposal:p,row:{role:arn}}],env);
  const update=proposal(roleType,{RoleName:'Exec'},{RoleName:'Exec'});
  assert.equal(state(update,null).size,0);
  const sparse={...env,roles:{Exec:{arn:role}}};
  assert.equal(roleStates([{proposal:update,row:{role}}],sparse).size,0);
  const trustUpdate=proposal(roleType,{RoleName:'Exec'},{RoleName:'Exec',AssumeRolePolicyDocument:no});
  assert.equal(roleStates([{proposal:trustUpdate,row:{role}}],sparse).get(role).inputs.length,1);
  const unrelated={...update,changes:[],invalid:true};
  assert.equal(roleStates([update,unrelated].map(proposal=>({proposal,row:{role}})),env).size,0);
  const idle={proposal:unrelated,get row(){assert.fail('scanned consumers without IAM changes');}};
  assert.equal(roleStates([idle],env).size,0);
  const noProjection={...env,get managed_policies(){assert.fail('copied policies without consumers');}};
  assert.equal(roleStates([{proposal:update,row:{role:arn+'Other'}}],noProjection).size,0);
  assert.equal(state({...update,invalid:true}).get(role),null);
  assert.equal(state({...update,changes:[]}).size,0);
  update.changes[0].handlers=[];
  assert.equal(state(update).size,0);
  assert.equal(state(proposal(roleType,{},{},'\0*\x01')).size,0);
  assert.equal(state(proposal(policyType,{}, {Roles:['\0*\x01']},'New',boundary)).size,0);
  assert.equal(state(proposal('AWS::Other::Resource',{}, {Roles:['Exec']})).size,0);
  assert.equal(state(proposal(roleType,undefined,{RoleName:'\0*'},'\0*')).get(role),null);
  assert.equal(state(proposal(roleType,undefined,{RoleName:'Exec'})).size,0);
  const policy=proposal(policyType,{},{PolicyDocument:doc(other)},'Limit',boundary);
  env.roles.Exec.boundary_arn=boundary;
  assert.equal(state(policy).get(role).inputs.length,2);
  env.roles.Exec.boundary_arn=undefined;
  env.roles.Exec.managed_policy_arns=[boundary];
  assert.equal(state(policy).get(role).inputs.length,2);
});

// @verifies DI-034-01
test('distinguish unavailable identities, omitted properties, missing schemas and stable denials',async()=>{
  const type='AWS::S3::Bucket';
  const before=identity([inline(doc(allow))]);
  const env={roles:{Exec:before},managed_policies:{},region:'us-west-2',partition:'aws',account:'123456789012',
    schemas:{[type]:{handlers:{create:handler('s3:CreateBucket')}}},stacks:{}};
  let decision='allowed';
  const input={env,role,stack:'demo',tags:{},change:{logicalId:'Unit',type,change:'create',handlers:['create']},
    after:{Type:type,Properties:{BucketName:'demo'}},
    simulate:async()=>({EvaluationResults:[{EvalDecision:decision}]})};
  const check=async(identity=before)=> (await stepPermissions({inputs:[{identity:before,managed:{}},{identity,managed:{}}]},input))[0];
  assert.match((await check(identity([]))).message,/Depending on order/);
  assert.equal((await check(identity([inline({})]))).action,undefined);
  decision='NoResult';
  assert.match((await check()).message,/same operation/);
  for(decision of ['implicitDeny','explicitDeny']){
    const row=await check();
    assert.equal(row.decision,decision);
    assert.doesNotMatch(row.message,/Depending on order/);
  }
  env.schemas[type].handlers.create=handler('s3:PutBucketTagging');
  assert.equal((await check()).severity,'none');
  delete env.schemas[type];
  assert.equal((await check()).check,'schema');
});

// @verifies DI-034-01 DI-082-01
test('exercise each ownership route and verify conflicts before a named object can move',async t=>{
  const design=parseAllDocuments(readFileSync('spec/design.yaml','utf8')).find(d=>d.get('id')==='DI-034');
  const table=parse(design.get('statement').split('```yaml\n')[1].split('```')[0]).ownership;
  const dir=mkdtempSync(join(tmpdir(),'transfer-'));
  t.after(()=>rmSync(dir,{recursive:true}));
  function file(name,data){
    const path=join(dir,name);
    writeFileSync(path,JSON.stringify(data));
    return path;
  }
  const inlineType='AWS::IAM::RolePolicy',logType='AWS::Logs::LogGroup';
  const log={Type:logType,Properties:{LogGroupName:'demo'}};
  const roleResource={Type:roleType,Properties:{RoleName:'Exec',AssumeRolePolicyDocument:yes}};
  const policy={Type:policyType,Properties:{ManagedPolicyName:'Limit',PolicyDocument:doc(allow)}};
  const inlineResource={Type:inlineType,Properties:{RoleName:'Exec',PolicyName:'Base',PolicyDocument:doc(allow)}};
  const action='logs:CreateLogGroup';
  const types={...schemas,[logType]:{handlers:{create:handler(action)}},
    [inlineType]:{handlers:{create:handler('iam:PutRolePolicy'),delete:handler('iam:DeleteRolePolicy')}},
    [policyType]:{handlers:{...schemas[policyType].handlers,update:handler('iam:AttachRolePolicy')}}};
  let count=0;
  for(const route of table.routes)for(const [subject,expected] of Object.entries(table.subjects)){
    const source=route==='siblings'?'root/A':'root';
    const target={logical:'root',stack:'peer','parent-child':'root/B',siblings:'root/B'}[route];
    const nodes=new Map();
    for(const name of new Set(['root',source,target]))nodes.set(name,{prior:{},next:{}});
    const from=nodes.get(source),to=nodes.get(target);
    const exec=identity([inline(doc(other),'Stable')]);
    if(subject==='attachment'){
      from.prior.Exec={...roleResource,Properties:{...roleResource.Properties,ManagedPolicyArns:[boundary]}};
      from.next.Exec=roleResource;
      to.prior.Policy=policy;
      to.next.Policy={...policy,Properties:{...policy.Properties,Roles:['Exec']}};
      exec.managed_policy_arns=[boundary];
    }else{
      const item=subject==='role'?roleResource:subject==='inline'?inlineResource:policy;
      from.prior.Old=item;
      to.next.New=item;
      if(subject==='inline')exec.policies.push(inline(doc(allow)));
      if(subject==='attached-policy')exec.managed_policy_arns=[boundary];
      if(subject==='boundary-policy')exec.boundary_arn=boundary;
    }
    to.next.Log=log;
    const stacks={},roots=[];
    for(const name of nodes.keys())if(name.includes('/')){
      const id=name.split('/')[1];
      const parent=nodes.get('root');
      parent.prior[id]=parent.next[id]=child(id);
    }
    for(const [name,{prior,next}] of nodes){
      const path=file(name.split('/').at(-1),{Resources:next});
      if(!name.includes('/'))roots.push({stack:name,template:path});
      stacks[name]=stack(prior);
      for(const r of stacks[name].resources)if(r.type===policyType)r.physical_id=boundary;
    }
    const environment={region:'us-east-1',account:'123456789012',stacks,schemas:types,
      roles:{Exec:exec},managed_policies:{[boundary]:{document:doc(allow)}}};
    const out=await run({plan:file('plan',{role,steps:[{stacks:roots}]})},{snapshot:file('snapshot',environment)},
      {connection:{region:'us-east-1',async call(op,input){
        const grant=input.PolicyInputList.some(p=>JSON.parse(p).Statement.some(s=>s.Action==='*'));
        return {EvaluationResults:input.ActionNames.map(EvalActionName=>({EvalActionName,
          EvalDecision:grant||EvalActionName!==action?'allowed':'implicitDeny'}))};
      }}});
    const label=route+' '+subject+' '+(out.stdout??out.stderr);
    const row=out.result?.steps[0].stacks.find(s=>s.stack===target);
    assert.ok(row,label);
    if(expected==='collision'){
      assert.ok(row.findings.some(f=>f.check==='name'&&f.severity==='error'&&/already in use/.test(f.message)),label);
      assert.equal(out.result.verdict,'BLOCKED',label);
    }else{
      assert.equal(expected,'gap');
      assert.ok(row.findings.some(f=>f.action===action&&f.severity==='warning'&&/Depending on order/.test(f.message)),label);
      assert.equal(out.result.verdict,'INDETERMINATE',label);
    }
    count++;
  }
  assert.equal(count,20);
});

// @verifies DI-034-01
test('separate the managed policy version switch from attachment and detachment',async()=>{
  const deny={...allow,Effect:'Deny'};
  const type='AWS::Logs::LogGroup',action='logs:CreateLogGroup';
  for(const attach of [false,true]){
    const version=attached=>({Roles:attached?['Exec']:[],PolicyDocument:doc(attached?other:deny)});
    const exec=identity([inline(doc(allow))]);
    if(!attach)exec.managed_policy_arns.push(boundary);
    const env={roles:{Exec:exec},managed_policies:{[boundary]:{document:version(!attach).PolicyDocument}},
      schemas:{...schemas,[type]:{handlers:{create:handler(action)}}},stacks:{},region:'us-west-2',partition:'aws',account:'123456789012'};
    const projectPolicy=next=>roleStates([{row:{role},proposal:proposal(policyType,version(!attach),next,'Limit',boundary)}],env).get(role);
    const state=projectPolicy(version(attach));
    assert.equal(state.inputs.length,3);
    const rows=await stepPermissions(state,{env,role,stack:'app',tags:{},
      change:{logicalId:'Logs',type,change:'create',handlers:['create']},after:{Type:type,Properties:{LogGroupName:'demo'}},
      simulate:async r=>({EvaluationResults:[{EvalDecision:r.PolicyInputList.some(p=>p.includes('Deny'))?'explicitDeny':'allowed'}]})});
    assert.equal(rows[0].severity,'warning');
    assert.match(rows[0].message,/Depending on order/);
    assert.equal(projectPolicy({...version(attach),PolicyDocument:version(!attach).PolicyDocument}).inputs.length,2);
    assert.equal(projectPolicy({...version(!attach),PolicyDocument:version(attach).PolicyDocument})?.inputs.length,attach?undefined:2);
  }
});

// @verifies DI-034-01
test('a case-only difference in a policy recipient cannot establish unchanged permissions',()=>{
  const env={schemas,roles:{Exec:identity([inline(doc(allow))])},managed_policies:{},stacks:{}};
  for(const name of ['exec','EXEC','Exec','Another']){
    const props={Roles:[name],PolicyName:'Base',PolicyDocument:doc(allow)};
    const p=proposal('AWS::IAM::Policy',props,{...props,PolicyDocument:doc(other)});
    const state=roleStates([{proposal:p,row:{role}}],env).get(role);
    if(name==='Exec')assert.equal(state.inputs.length,2);
    else if(name==='Another')assert.equal(state,undefined);
    else{
      assert.equal(state,null);
      assert.equal(executionFindings(env,role,state)[0].severity,'warning');
    }
  }
});

// Rehearse through capture. Only the AWS wire responses are fixtures.
const policyArn=name=>arn.replace('role/','policy/')+name;
const grant=doc(allow),block=doc({...allow,Effect:'Deny'}),neutral=doc(other);
const action='logs:CreateLogGroup',logType='AWS::Logs::LogGroup';
const entry=(PolicyName,PolicyDocument)=>({PolicyName,PolicyDocument});
const managedPolicy=(ManagedPolicyName,PolicyDocument,Roles=[])=>({Type:policyType,Properties:{ManagedPolicyName,PolicyDocument,Roles}});
const execution=(props={})=>({Type:roleType,Properties:{RoleName:'Exec',AssumeRolePolicyDocument:yes,...props}});
function rehearse(t){
  const dir=mkdtempSync(join(tmpdir(),'calls-'));
  t.after(()=>rmSync(dir,{recursive:true}));
  const plan=join(dir,'plan');
  writeFileSync(plan,JSON.stringify({role,steps:[{stacks:[{stack:'app',template:'new'}]}]}));
  return async (old,next,options={})=>{
    const log={Log:{Type:logType,Properties:{LogGroupName:'test'}}};
    if(options.nested)writeFileSync(join(dir,'child'),JSON.stringify({Resources:log}));
    writeFileSync(join(dir,'new'),JSON.stringify({Resources:{...next,...options.nested?{C:child('child')}:log}}));
    const props=old.Exec.Properties;
    const inline=props.Policies??[];
    const attached=new Set(props.ManagedPolicyArns);
    const docs=new Map();
    for(const r of Object.values(old))if(r.Type===policyType){
      const id=policyArn(r.Properties.ManagedPolicyName);
      docs.set(id,r.Properties.PolicyDocument);
      if(r.Properties.Roles.includes('Exec'))attached.add(id);
    }
    const calls=[],requests=[];
    const responses={
      DescribeStacks:()=>({Stacks:[{StackId:'arn:aws:cloudformation:us-east-1:123456789012:stack/app/id',StackStatus:'CREATE_COMPLETE'}]}),
      ListExports:()=>({Exports:[]}),GetTemplate:()=>({TemplateBody:{Resources:old}}),
      ListStackResources:()=>({StackResourceSummaries:Object.entries(old).map(([id,r])=>({
        LogicalResourceId:id,ResourceType:r.Type,PhysicalResourceId:r.Type===policyType?
          policyArn(r.Properties.ManagedPolicyName):r.Properties.RoleName??id}))}),
      DescribeType:({TypeName})=>({Schema:TypeName===logType?{handlers:{create:handler(action)}}:
        {handlers:Object.fromEntries(['create','update','delete'].map(h=>[h,handler('iam:UpdateRole')]))}}),
      GetRole:({RoleName})=>{
        if(options.missingRole)throw Object.assign(Error('missing'),{name:'NoSuchEntity'});
        return {Role:{Arn:arn+RoleName,AssumeRolePolicyDocument:props.AssumeRolePolicyDocument,
        PermissionsBoundary:{PermissionsBoundaryArn:props.PermissionsBoundary}}};
      },
      ListRolePolicies:()=>({PolicyNames:inline.map(p=>p.PolicyName)}),
      ListAttachedRolePolicies:()=>({AttachedPolicies:[...attached].map(PolicyArn=>({PolicyArn}))}),
      GetRolePolicy:({PolicyName})=>({PolicyDocument:options.currentInline??inline.find(p=>p.PolicyName===PolicyName).PolicyDocument}),
      GetPolicy:({PolicyArn})=>{
        if(!docs.has(PolicyArn))throw Object.assign(Error('missing'),{name:'NoSuchEntity'});
        return {Policy:{DefaultVersionId:'v1'}};
      },
      GetPolicyVersion:({PolicyArn})=>({PolicyVersion:{Document:options.override??docs.get(PolicyArn)}}),
      SimulateCustomPolicy:r=>({EvaluationResults:r.ActionNames.map(EvalActionName=>{
        if(EvalActionName!==action||!r.ContextEntries)return {EvalActionName,EvalDecision:'allowed'};
        requests.push(r);
        const portions=[r.PolicyInputList,r.PermissionsBoundaryPolicyInputList].filter(Boolean)
          .map(list=>list.flatMap(s=>JSON.parse(s).Statement).filter(s=>s.Action==='*'));
        const EvalDecision=portions.flat().some(s=>s.Effect==='Deny')?'explicitDeny':
          portions.every(part=>part.length)?'allowed':'implicitDeny';
        return {EvalActionName,EvalDecision};
      })})
    };
    const result=await run({plan},{},{connection:{region:'us-east-1',async call(op,input){
      const method=op.split(':')[1];
      calls.push([method,input]);
      return responses[method](input);
    }}});
    assert.ok(result.result,result.stderr);
    const findings=result.result.steps[0].stacks.find(s=>s.stack===(options.nested?'app/C':'app')).findings;
    return {findings,calls,requests,output:result.stdout,level:findings.find(f=>f.action===action)?.severity};
  };
}

// @verifies DI-034-01
test('capture the detached version before attaching a policy or switching a boundary',async t=>{
  const check=rehearse(t);
  for(const boundary of [true,false]){
    const base={Policies:[entry('Stable',grant)]};
    const before={Exec:execution({...base,...boundary?{PermissionsBoundary:policyArn('A')}:{}}),
      A:managedPolicy('A',grant),B:managedPolicy('B',block)};
    const after={...before,Exec:execution({...base,...boundary?{PermissionsBoundary:policyArn('B')}:{}}),
      B:managedPolicy('B',grant,boundary?[]:['Exec'])};
    const result=await check(before,after,{nested:boundary});
    assert.equal(result.level,'warning',result.output);
    assert.ok(result.requests.some(r=>JSON.stringify(r).includes('Deny')));
    assert.ok(!result.calls.some(([method,q])=>method==='GetPolicyVersion'&&q.PolicyArn===policyArn('B')));
    delete before.B.Properties.PolicyDocument;
    const missing=await check(before,after,{nested:boundary});
    assert.ok(missing.findings.some(f=>f.severity==='warning'&&f.logicalId==='Log'),missing.output);
  }
});

// @verifies DI-034-01
test('detaching either declaration removes the shared attachment while unrelated transfers are ignored',async t=>{
  const check=rehearse(t);
  const base={Policies:[entry('Stable',neutral)]};
  const before={Exec:execution({...base,ManagedPolicyArns:[boundary]}),Limit:managedPolicy('Limit',grant,['Exec'])};
  for(const delta of [{Exec:execution(base)},{Limit:managedPolicy('Limit',grant)}]){
    const out=await check(before,{...before,...delta});
    assert.equal(out.level,'warning',out.output);
  }
  const policy=entry('Shared',grant);
  const worker={RoleName:'Worker'};
  const same=await check({...before,Worker:execution({...worker,Policies:[policy]})},
    {...before,Worker:execution(worker),External:{Type:'AWS::IAM::RolePolicy',Properties:{...worker,...policy}}});
  assert.equal(same.level,'none',same.output);
  assert.ok(!same.findings.some(f=>f.severity==='warning'),same.output);
});

// @verifies DI-034-01 FR-002-03
test('simulate 16 distinct inputs but skip every request at 17 or more states',async t=>{
  const check=rehearse(t);
  const base=entry('Stable',grant),before={Exec:execution({Policies:[base]})};
  for(const n of [0,1,2,3,4,5,30]){
    const added=Array.from({length:n},(_,i)=>entry('P'+i,doc({...other,Sid:'S'+i})));
    const out=await check(before,{Exec:execution({Policies:[base,...added]})});
    if(n<=4){
      assert.equal(out.requests.length,2**n,out.output);
      assert.equal(out.level,'none',out.output);
    }else{
      assert.equal(out.calls.filter(([op])=>op==='SimulateCustomPolicy').length,0);
      assert.equal(out.findings.filter(f=>f.severity==='warning').length,1,out.output);
    }
  }
});

// @verifies DI-034-01 FR-002-03
test('compare one to three calls with all intermediate outcomes independently of captured inputs',async t=>{
  const check=rehearse(t);
  const design=parseAllDocuments(readFileSync('spec/design.yaml','utf8')).find(d=>d.get('id')==='DI-034');
  const units=Object.keys(parse(design.get('statement').split('```yaml\n')[1].split('```')[0]).units);
  let count=0;
  for(const initiallyDenied of [false,true])for(let mask=1;mask<2**units.length;mask++){
    const chosen=units.filter((_,i)=>mask&(1<<i));
    if(chosen.length>3)continue;
    const has=name=>chosen.includes(name);
    // A deleted role has no update to its own trust or boundary in the same template.
    if(has('role')&&(has('trust')||has('boundary')))continue;
    const base=[entry('Stable',neutral),entry('Old',grant)];
    const before={Exec:execution({Policies:base,PermissionsBoundary:policyArn('A')}),
      A:managedPolicy('A',grant),B:managedPolicy('B',block),C:managedPolicy('C',block),
      D:managedPolicy('D',initiallyDenied?block:neutral,['Exec'])};
    const after={...before,Exec:execution({
      Policies:[...has('remove')?base.slice(0,1):base,...has('put')?[entry('New',grant)]:[]],
      PermissionsBoundary:policyArn(has('boundary')?'B':'A'),AssumeRolePolicyDocument:has('trust')?no:yes}),
      C:managedPolicy('C',has('version')?grant:block,has('attach')?['Exec']:[]),
      D:managedPolicy('D',initiallyDenied?block:neutral,has('detach')?[]:['Exec'])};
    if(has('role'))delete after.Exec;
    const out=await check(before,after);
    const label=chosen.join(',')+' '+out.output;
    if(has('role')){
      assert.ok(out.findings.some(f=>f.severity==='warning'&&/Execution role changes/.test(f.message)),label);
      assert.equal(out.requests.length,0);
    }else{
      const outcomes=new Set();
      // Evaluate each bit mask directly, without reading the engine state or requests.
      for(let done=0;done<2**chosen.length;done++){
        const applied=name=>has(name)&&Boolean(done&(1<<chosen.indexOf(name)));
        const permitted=!applied('remove')||applied('put')||applied('attach')&&applied('version');
        const denied=initiallyDenied&&!applied('detach')||applied('boundary')||applied('attach')&&!applied('version');
        outcomes.add(permitted&&!denied);
      }
      assert.equal(out.level,outcomes.size>1?'warning':outcomes.has(true)?'none':'error',label);
      assert.equal(out.findings.some(f=>/lose CloudFormation trust/.test(f.message)),has('trust'),label);
      assert.ok(out.requests.length<=2**chosen.length,label);
    }
    count++;
  }
  assert.equal(count,158);
});

// @verifies DI-034-01
test('use captured versions ahead of templates and do not split equivalent statement forms',async t=>{
  const check=rehearse(t);
  const before={Exec:execution({Policies:[entry('Stable',grant)],ManagedPolicyArns:[boundary]}),
    Limit:managedPolicy('Limit',block)};
  const after={...before,Limit:managedPolicy('Limit',grant)};
  const out=await check(before,after,{override:grant});
  assert.equal(out.level,'none',out.output);
  assert.equal(out.requests.length,1);
  const reordered=await check(before,{...before,Exec:execution({ManagedPolicyArns:[boundary],
    Policies:[entry('Stable',doc({Effect:'Allow',Action:['*'],Resource:['*'],Sid:'renamed'}))]})});
  assert.equal(reordered.requests.length,1,reordered.output);
  const empty=await check({Exec:execution()},{Exec:execution({AssumeRolePolicyDocument:no})});
  assert.ok(empty.findings.some(f=>/No identity policies/.test(f.message)),empty.output);
});

// @verifies DI-034-01
test('remove a boundary independently and preserve actual policy values for unchanged declarations',async t=>{
  const check=rehearse(t);
  const base={Policies:[entry('Stable',grant)]};
  const before={Exec:execution({...base,PermissionsBoundary:boundary}),Limit:managedPolicy('Limit',block)};
  const removed=await check(before,{...before,Exec:execution(base)});
  assert.equal(removed.level,'warning',removed.output);
  assert.ok(removed.requests.some(r=>!r.PermissionsBoundaryPolicyInputList));
  const changed={...before,Exec:execution({...before.Exec.Properties,AssumeRolePolicyDocument:no})};
  const missing=await check(before,changed,{missingRole:true});
  assert.ok(missing.findings.some(f=>f.message.includes('Execution role changes')),missing.output);
  const drift=await check(before,changed,{override:grant,currentInline:neutral});
  assert.equal(drift.requests.length,1,drift.output);
  assert.equal(drift.level,'error',drift.output);
});
