import timers from 'node:timers/promises';
import {createHash} from 'node:crypto';
import {resourceIdentity} from '../dist/names.js';
import {resourceActions} from '../dist/resource-actions.js';
import {createServer} from 'node:http';
import {capture,connect} from '../dist/aws.js';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {drift,run} from '../dist/index.js';

const bucket={Type:'AWS::S3::Bucket'};
const role={Type:'AWS::IAM::Role',Properties:{RoleName:'Worker'}};
const doc={Statement:[{Effect:'Allow',Resource:'*',Action:'s3:GetObject'}]};
const policy={Type:'AWS::IAM::Policy',Properties:{PolicyName:'Read',Roles:['Worker'],PolicyDocument:doc}};
const status=(LogicalResourceId,StackResourceDriftStatus='IN_SYNC',Timestamp=20)=>({
  LogicalResourceId,StackResourceDriftStatus,Timestamp
});
function fixture(t,stacks={app:{Bucket:bucket}}){
  const dir=mkdtempSync(join(tmpdir(),'drift-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  function file(name,data){
    const path=join(dir,name);
    writeFileSync(path,typeof data==='string'?data:JSON.stringify(data));
    return path;
  }
  const calls=[];
  const replies={
    DescribeStacks:({StackName:s})=>{
      if(!stacks[s])throw Error('Stack does not exist');
      return {Stacks:[{StackId:'arn:aws:cloudformation:us-east-1:123456789012:stack/'+s+'/id'}]};
    },
    GetTemplate:r=>({TemplateBody:{Resources:stacks[r.StackName]}}),
    ListStackResources:r=>({StackResourceSummaries:Object.entries(stacks[r.StackName]).map(([id,v])=>({
      LogicalResourceId:id,ResourceType:v.Type,PhysicalResourceId:v.Properties?.RoleName??id+'-physical'
    }))}),
    DetectStackDrift:r=>({StackDriftDetectionId:r.StackName}),
    DescribeStackDriftDetectionStatus:()=>({Timestamp:10,DetectionStatus:'DETECTION_COMPLETE'}),
    DescribeStackResourceDrifts:r=>({StackResourceDrifts:Object.keys(stacks[r.StackName]).filter(id=>stacks[r.StackName][id].Type!=='AWS::IAM::Policy').map(id=>status(id))}),
    GetRole:()=>({Role:{Arn:'arn:aws:iam::123456789012:role/Worker'}}),
    ListRolePolicies:()=>({PolicyNames:['Read']}),
    GetRolePolicy:()=>({PolicyDocument:{Statement:{Action:['s3:GetObject'],Resource:'*',Effect:'Allow'}}}),
    GetPolicy:()=>({Policy:{DefaultVersionId:'v1'}}),
    GetPolicyVersion:()=>({PolicyVersion:{Document:doc}}),
    SimulateCustomPolicy:r=>({EvaluationResults:r.ActionNames.map(EvalActionName=>({EvalActionName,EvalDecision:'explicitDeny'}))})
  };
  const context={connection:{region:'us-east-1',async call(op,r){
    const name=op.split(':')[1];
    calls.push([name,r]);
    return replies[name]?.(r)??{};
  }}};
  return {replies,calls,file,context,check:()=>drift({},{stack:Object.keys(stacks)},context)};
}

// @verifies DI-083-01
test('resource drift states',async suite=>{
  for(const [state,verdict] of [['IN_SYNC','PASS'],['DELETED','BLOCKED'],['UNKNOWN','INDETERMINATE']]){
    await suite.test('resource state '+state,async t=>{
      const {replies,check}=fixture(t);
      replies.DescribeStackResourceDrifts=()=>({StackResourceDrifts:[status('Bucket',state)]});
      const {result}=await check();
      assert.deepEqual(result.steps,[]);
      for(const key of ["checked","notChecked","uncheckedChanges"])assert.ok(!(key in result));
      assert.equal(result.verdict,verdict);
    });
  }
});
// @verifies DI-083-01 FR-009-01 FR-017-04
test('modified properties on page two expose values only in JSON',async t=>{
  const {replies,file,context}=fixture(t,{app:{A:bucket,B:bucket,C:bucket}});
  replies.DescribeStackResourceDrifts=r=>r.NextToken?{StackResourceDrifts:[{
    ...status('B','MODIFIED'),PropertyDifferences:[{PropertyPath:'/Tags',ExpectedValue:'old-data',ActualValue:'new-data'}]
  }]}:{NextToken:'next',StackResourceDrifts:[status('A')]};
  const json=file('result','');
  const {stdout,result}=await drift({},{stack:['app'],json},context);
  assert.match(stdout,/\/Tags/);
  assert.doesNotMatch(stdout,/old-data|new-data/);
  assert.equal(result.summary.error,1);
  assert.deepEqual(result.unchecked,['app/C: AWS returned no drift result for AWS::S3::Bucket']);
  assert.deepEqual(JSON.parse(readFileSync(json)).drift[0].findings[0].differences,
    [{path:'/Tags',expected:'old-data',actual:'new-data'}]);
});
// @verifies DI-083-01
test('failed detection retains the reason and ignores stale results',async t=>{
  const {replies,check}=fixture(t);
  replies.DescribeStackDriftDetectionStatus=()=>({DetectionStatus:'DETECTION_FAILED',DetectionStatusReason:'partial',Timestamp:10});
  replies.DescribeStackResourceDrifts=()=>({StackResourceDrifts:[status('Bucket','DELETED',1)]});
  const {stdout,result}=await check();
  assert.match(stdout,/Detection failed: partial/);
  assert.match(stdout,/predates/);
  assert.match(stdout,/No resources/);
  assert.equal(result.summary.error,0);
});
// @verifies DI-083-01
test('nested drift uses the physical child and reports the logical path',async t=>{
  const {replies,context}=fixture(t,{app:{Child:{Type:'AWS::CloudFormation::Stack'},B:bucket},'Child-physical':{B:bucket}});
  replies.DescribeStackResourceDrifts=r=>({StackResourceDrifts:[status('B',r.StackName==='app'?'IN_SYNC':'DELETED')]});
  const {result}=await drift({},{stack:['app']},context);
  assert.deepEqual(result.drift.map(r=>[r.stack,r.verdict]),[['app','PASS'],['app/Child','BLOCKED']]);
  assert.deepEqual(result.unchecked,[]);
});
// @verifies DI-083-01
test('cross-stack attachments and repeated logical IDs share one expected state',async t=>{
  const {check}=fixture(t,{app:{A:role},access:{A:policy}});
  const {result}=await check();
  assert.equal(result.verdict,'PASS');
});
// @verifies DI-083-01
test('inline policy and role differences',async suite=>{
  for(const fault of ['missing','different','unreadable']){
    await suite.test(fault+' inline policy or role',async t=>{
      const {replies,check}=fixture(t,{app:{A:role,P:policy}});
      if(fault==='missing')replies.ListRolePolicies=()=>({});
      if(fault==='different')replies.GetRolePolicy=()=>({PolicyDocument:{Statement:[]}});
      if(fault==='unreadable')replies.GetRole=()=>{throw Object.assign(Error(),{name:'AccessDenied'});};
      const {result}=await check();
      assert.equal(result.verdict,fault==='unreadable'?'INDETERMINATE':'BLOCKED');
    });
  }
});
// @verifies DI-083-01
test('extra inline policy, managed attachment and boundary are warnings',async t=>{
  const {check,replies}=fixture(t,{app:{A:role}});
  replies.GetRole=()=>({Role:{Arn:'arn:aws:iam::123456789012:role/Worker',PermissionsBoundary:{PermissionsBoundaryArn:'boundary'}}});
  replies.ListAttachedRolePolicies=()=>({AttachedPolicies:[{PolicyArn:'extra'}]});
  const {result}=await check();
  assert.deepEqual(result.summary,{error:0,warning:3});
});
// @verifies DI-083-01
test('current app declarations are checked without opening proposed templates',async t=>{
  const {context,file}=fixture(t,{app:{A:role,P:policy,B:bucket}});
  file('use','// @resource app/B/specific\n// @actions s3:GetObject');
  const plan=file('plan',{apps:[{runsAs:'app/A',sources:['use']}],stacks:[{stack:'app',template:'absent'}]});
  const {result}=await drift({plan},{},context);
  assert.ok(result.drift[0].findings.some(f=>f.action==='s3:GetObject'&&f.severity==='error'));
  assert.deepEqual((await drift({plan},{stack:['app']},context)).result.drift,result.drift);
});
// @verifies DI-083-01
test('drift never blocks later steps and skips future stacks only in run',async t=>{
  const {context,file,replies,calls}=fixture(t);
  replies.DescribeStackResourceDrifts=()=>({StackResourceDrifts:[status('Bucket','DELETED')]});
  const template=file('template',{Resources:{Bucket:bucket}});
  const plan=file('plan',{steps:['app','future'].map(stack=>({stacks:[{stack,template}]}))});
  const plain=await run({plan},{},context);
  assert.ok(!('drift' in plain.result));
  assert.ok(!calls.some(([op])=>op==='DetectStackDrift'));
  const {result}=await run({plan},{drift:true},context);
  assert.ok(result.checked.includes("drift"));
  assert.ok(plain.result.notChecked.includes("drift"));
  assert.deepEqual(result.steps,plain.result.steps);
  assert.equal(result.steps.length,2);
  assert.equal(result.drift.length,1);
  assert.equal(result.drift[0].verdict,'BLOCKED');
  assert.equal((await drift({},{stack:['future']},context)).result.verdict,'BLOCKED');
  assert.equal((await run({plan},{snapshot:'file',drift:true},context)).exitCode,2);
});
// @verifies DI-083-01
test('unchanged functions still check their application role',async t=>{
  const fn={Type:'AWS::Lambda::Function',Properties:{FunctionName:'worker',DeadLetterConfig:{TargetArn:'arn:aws:sqs:us-east-1:123456789012:queue'},Role:'arn:aws:iam::123456789012:role/Worker'}};
  const {check}=fixture(t,{app:{A:role,P:policy,Fn:fn}});
  const {result}=await check();
  assert.ok(result.drift[0].findings.some(f=>f.action&&f.severity==='error'),JSON.stringify(result));
});

// @verifies DI-083-01
test('unknown policy values and user or group targets leave explicit gaps',async t=>{
  const p={Type:policy.Type,Properties:{...policy.Properties,Users:['Alice'],Groups:['Ops'],
    PolicyDocument:{Statement:[{Effect:'Allow',Action:'s3:GetObject',Resource:{Ref:'Missing'}}]}}};
  const {check}=fixture(t,{app:{A:role,P:p}});
  const {result}=await check();
  assert.equal(result.verdict,'INDETERMINATE');
  assert.ok(result.unchecked.some(k=>k.startsWith('app/P ')));
});

// @verifies DI-083-01
test('independent detections start before either finishes',async t=>{
  const {replies,check,calls}=fixture(t,{a:{B:bucket},b:{B:bucket}});
  let concurrent=false;
  replies.DescribeStackDriftDetectionStatus=()=>{
    concurrent=calls.filter(([op])=>op==='DetectStackDrift').length===2;
    return {Timestamp:10,DetectionStatus:'DETECTION_COMPLETE'};
  };
  await check();
  assert.ok(concurrent);
});

// @verifies DI-083-01
test('inline policy comparison counts even when CloudFormation returns no resources',async t=>{
  const {check}=fixture(t,{app:{A:role},access:{P:policy}});
  const {result}=await check();
  assert.equal(result.drift.find(r=>r.stack==='access').verdict,'PASS');
});

// @verifies DI-083-01
test('only fully compared role attachments leave unchecked coverage',async t=>{
  const external={Type:policy.Type,Properties:{...policy.Properties,PolicyName:'Elsewhere',Roles:['Other']}};
  const {check,replies}=fixture(t,{app:{A:role,P:policy,Outside:external}});
  const read=replies.GetRole;
  replies.GetRole=r=>{
    if(r.RoleName==='Other')throw Object.assign(Error(),{name:'NoSuchEntity'});
    return read(r);
  };
  const {result}=await check();
  assert.deepEqual(result.unchecked,['app/Outside: AWS returned no drift result for AWS::IAM::Policy']);
  const mixed={Type:policy.Type,Properties:{...policy.Properties,Roles:["Worker","Other"]}};
  const both=fixture(t,{app:{A:role},access:{P:mixed}});
  both.replies.GetRole=replies.GetRole;
  const partial=await both.check();
  assert.deepEqual(partial.result.unchecked,["access/P: AWS returned no drift result for AWS::IAM::Policy"]);
  assert.equal(partial.result.summary.warning,1);
  assert.match(partial.stdout,/Cannot compare inline policy Read on role Other/);
});

// @verifies DI-083-01
test('unsupported resources are listed without a status warning',async t=>{
  const {check,replies}=fixture(t,{app:{B:bucket,C:bucket}});
  replies.DescribeStackResourceDrifts=()=>({StackResourceDrifts:[status('B'),status('C','UNSUPPORTED')]});
  const {result}=await check();
  assert.deepEqual(result.unchecked,['app/C: AWS returned no drift result for AWS::S3::Bucket']);
  assert.equal(result.summary.warning,0);
});

// @verifies DI-083-01
test('boolean and numeric IAM conditions match equivalent strings',async t=>{
  const statement=doc.Statement[0];
  const condition=(b,n)=>({Statement:[{...statement,Condition:{Bool:{flag:b},NumericEquals:{count:n}}}]});
  const p={Type:policy.Type,Properties:{...policy.Properties,PolicyDocument:condition(true,1)}};
  const {check,replies}=fixture(t,{app:{A:role,P:p}});
  replies.GetRolePolicy=()=>({PolicyDocument:condition('true','1')});
  assert.equal((await check()).result.verdict,'PASS');
});

// @verifies DI-083-01
test('a nested function trust finding belongs to its child stack',async t=>{
  const fn={Type:'AWS::Lambda::Function',Properties:{FunctionName:'worker',Role:'arn:aws:iam::123456789012:role/Worker'}};
  const {context}=fixture(t,{app:{Child:{Type:'AWS::CloudFormation::Stack'}},'Child-physical':{F:fn,A:role,P:policy}});
  const {result}=await drift({},{stack:['app']},context);
  const trust=f=>f.logicalId==='F'&&/trust/.test(f.message);
  assert.ok(result.drift[1].findings.some(trust));
  assert.ok(!result.drift[0].findings.some(trust));
});

// @verifies DI-088-01
test('detection errors show the first AWS message line',async t=>{
  const {check,replies}=fixture(t);
  replies.DetectStackDrift=()=>{throw Error('Missing cloudformation:DetectStackDrift\nsecond line');};
  const {stdout}=await check();
  assert.match(stdout,/Missing cloudformation:DetectStackDrift/);
  assert.doesNotMatch(stdout,/second line/);
});

// @verifies DI-087-01
test('standalone drift skips importers and unrelated schemas',async t=>{
  const {check,replies,calls}=fixture(t);
  replies.ListExports=()=>({Exports:[{Name:'Example',ExportingStackId:'app',Value:'x'}]});
  const {result}=await check();
  assert.equal(result.verdict,'PASS');
  assert.equal(calls.some(([op])=>op==='ListImports'||op==='DescribeType'),false);
});

// @verifies DI-088-01 FR-017-05 FR-014-01 DI-092-01
test('isolated drift read failures',async suite=>{
  for(const op of ['DescribeStacks','GetTemplate','ListStackResources']){
    await suite.test('standalone drift isolates '+op+' failures',async t=>{
      const {check,replies}=fixture(t,{bad:{B:bucket},ok:{B:bucket}});
      const read=replies[op];
      replies[op]=r=>{
        if(r.StackName==='bad')throw Error('Rate exceeded\nextra line');
        return read(r);
      };
      const {result,stdout,exitCode}=await check();
      assert.equal(exitCode,1);
      assert.equal(result.verdict,'INDETERMINATE');
      assert.deepEqual(result.drift.map(r=>r.verdict),['INDETERMINATE','PASS']);
      assert.ok(stdout.includes('cloudformation:'+op+': Rate exceeded'));
      assert.doesNotMatch(stdout,/extra line/);
    });
  }
});

// @verifies DI-083-01
test('drift labels undeclared functions separately from resource comparisons',async t=>{
  const {check}=fixture(t,{app:{F:{Type:'AWS::Lambda::Function'}}});
  const {stdout,result}=await check();
  assert.ok(result.unchecked.includes('app/F: no declared application actions'));
  assert.match(stdout,/Unchecked: app\/F: no declared application actions/);
});

// @verifies DI-088-01 FR-014-01
test('SDK retries throttling and identifies the failed operation',async t=>{
  let count=0;
  const server=createServer((req,res)=>{
    req.resume();
    res.setHeader('Content-Type','text/xml');
    if(++count===2)return res.end('<ListExportsResponse><ListExportsResult><Exports/></ListExportsResult></ListExportsResponse>');
    res.statusCode=400;
    const code=count===1?'Throttling':'ValidationError';
    res.end('<ErrorResponse><Error><Code>'+code+'</Code><Message>fixture</Message></Error></ErrorResponse>');
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  t.after(()=>server.close());
  const vars={AWS_ENDPOINT_URL:'http://127.0.0.1:'+server.address().port,AWS_ACCESS_KEY_ID:'fixture',AWS_SECRET_ACCESS_KEY:'fixture'};
  for(const [key,value] of Object.entries(vars)){
    const old=process.env[key];
    t.after(()=>{if(old===undefined)delete process.env[key];else process.env[key]=old});
    process.env[key]=value;
  }
  const connection=await connect('us-east-1');
  t.after(()=>connection.close());
  await connection.call('cloudformation:ListExports',{});
  assert.equal(count,2);
  await assert.rejects(connection.call('cloudformation:DescribeStacks',{StackName:'Example'}),/cloudformation:DescribeStacks: fixture/);
});

// @verifies DI-087-01 FR-013-01
test('standalone drift reads only a tagged target schema and run still requires all stacks',async t=>{
  const tagged={...bucket,Properties:{BucketName:'fixture',Tags:[{Key:'team',Value:'blue'}]}};
  const {context,calls,replies,file}=fixture(t,{app:{R:role,B:tagged,Unused:{Type:'AWS::SNS::Topic',Properties:{Tags:tagged.Properties.Tags}}}});
  const ref=id=>({stack:'app',id});
  await capture({stackNames:['app'],steps:[],apps:[{runsAs:ref('R'),uses:[{target:ref('B'),actions:['s3:ListBucket']}]}]},context.connection,true);
  assert.deepEqual(calls.filter(([op])=>op==='DescribeType').map(([,r])=>r.TypeName),[bucket.Type]);
  const template=file('template',{Resources:{B:bucket}});
  const plan=file('plan',{steps:[{stacks:[{stack:'app',template}]}]});
  replies.GetTemplate=()=>{throw Error('Rate exceeded')};
  const out=await run({plan},{drift:true},context);
  assert.equal(out.exitCode,1);
  assert.match(out.stderr,/Rate exceeded/);
});

// @verifies DI-081-01
test('use the deployed name for log access only while the same unnamed function exists',async t=>{
  const fn={Type:'AWS::Lambda::Function',Properties:{Code:{ZipFile:'example'},Role:'arn:aws:iam::123456789012:role/Worker'}};
  const {check,replies}=fixture(t,{app:{R:role,F:fn}});
  const name='app-F-generated';
  const list=replies.ListStackResources;
  replies.ListStackResources=r=>{
    const result=list(r);
    result.StackResourceSummaries.find(x=>x.LogicalResourceId==='F').PhysicalResourceId=name;
    return result;
  };
  replies.SimulateCustomPolicy=r=>({EvaluationResults:r.ActionNames.map(EvalActionName=>({
    EvalActionName,EvalDecision:r.ResourceArns[0].includes('/aws/lambda/app-')?'allowed':'implicitDeny'
  }))});
  const {result}=await check();
  const log=result.drift[0].findings.find(f=>f.action==='logs:PutLogEvents');
  assert.equal(log.decision,'allowed');
  assert.ok(log.resource.endsWith('/aws/lambda/'+name+':log-stream:*'));
  const env={partition:'aws',region:'us-east-1',account:'fixture',stacks:{app:{resources:[{logical_id:'F',physical_id:name}]}}};
  for(const change of ['create','replace','update']){
    const {ref}=resourceIdentity(env,'app','F',fn,[change]);
    const group=resourceActions(fn,env,undefined,ref).find(u=>u.action==='logs:CreateLogGroup');
    assert.ok(group.arn.endsWith('/aws/lambda/'+(change==='update'?name:'*')),change);
  }
});

// @verifies DI-088-01
test('unreadable application stacks',async suite=>{
  for(const [failed,stacks] of [['data',['app','data']],['app',['data']]]){
    await suite.test('unreadable application stack '+failed+' reports the read failure instead of a missing resource',async t=>{
      const {file,replies,context}=fixture(t,{app:{Worker:role},data:{Bucket:bucket}});
      file('use','// @resource data/Bucket\n// @actions s3:ListBucket');
      const plan=file('plan',{apps:[{runsAs:'app/Worker',sources:['use']}],
        steps:[{stacks:stacks.map(stack=>({stack,template:'unused'}))}]});
      const read=replies.GetTemplate;
      replies.GetTemplate=r=>{
        if(r.StackName===failed)throw Error('Rate exceeded');
        return read(r);
      };
      const {result,stdout,exitCode}=await drift({plan},{},context);
      assert.equal(result.verdict,'INDETERMINATE');
      assert.equal(exitCode,1);
      assert.equal(result.summary.error,0);
      assert.ok(stdout.includes(failed+': cloudformation:GetTemplate: Rate exceeded'));
      assert.doesNotMatch(stdout,/missing (runsAs|data\/Bucket)/i);
    });
  }
});

// @verifies FR-009-02
const accepted={stack:'app',resource:'Bucket',path:'/Version',reason:'Automatic updates'};
const modified=(id,...paths)=>({StackResourceDrifts:[{...status(id,'MODIFIED'),
  PropertyDifferences:paths.map(PropertyPath=>({PropertyPath,ExpectedValue:'old-value',ActualValue:'new-value'}))}]});

// @verifies DI-083-01
test('acceptedDrift example keeps accepted values in JSON and shows the reason in the terminal',async t=>{
  const {context,replies,file}=fixture(t,{compute:{Worker:{Type:'AWS::Lambda::Function',Properties:{Runtime:'nodejs22.x'}}}});
  replies.DescribeStackResourceDrifts=()=>modified('Worker','/Runtime');
  const json=file('report','');
  const {result,exitCode,stdout}=await drift({plan:'examples/accepted-drift.yaml'},{json},context);
  assert.equal(exitCode,0);
  assert.equal(result.verdict,'PASS');
  assert.deepEqual(result.summary,{error:0,warning:0});
  assert.match(stdout,/Drift compute: PASS \(1 accepted\)\n  info Worker Accepted drift: \/Runtime \(The deployment system manages runtime upgrades\)/);
  assert.doesNotMatch(stdout,/old-value|new-value/);
  const [row]=JSON.parse(readFileSync(json,'utf8')).drift;
  assert.deepEqual(Object.keys(row).sort(),['findings','stack','verdict']);
  assert.deepEqual(row.findings,[{check:'drift',severity:'none',logicalId:'Worker',
    message:'Accepted drift: /Runtime (The deployment system manages runtime upgrades)',
    differences:[{path:'/Runtime',expected:'old-value',actual:'new-value'}]}]);
  assert.equal((await drift({},{stack:['compute']},context)).result.verdict,'BLOCKED');
});

// @verifies DI-083-01 FR-009-02
test('acceptedDrift separates exact differences for both drift and run --drift',async t=>{
  const {context,replies,file}=fixture(t);
  const template=file('template',{Resources:{Bucket:bucket}});
  const plan=file('plan',{role:replies.GetRole().Role.Arn,steps:[{stacks:[{stack:'app',template}]}],
    acceptedDrift:[accepted,{...accepted,path:'/Tag',reason:'Maintained separately'}]});
  const plain=await run({plan},{},context);
  for(const execute of [()=>drift({plan},{},context),()=>run({plan},{drift:true},context)]){
    replies.DescribeStackResourceDrifts=()=>modified('Bucket','/Version');
    const pass=await execute();
    assert.equal(pass.result.drift[0].verdict,'PASS');
    assert.equal(pass.result.verdict,'PASS',pass.stdout);
    assert.equal(pass.exitCode,0);
    assert.match(pass.stdout,/Drift app: PASS \(1 accepted\)/);
    replies.DescribeStackResourceDrifts=()=>modified('Bucket','/Version','/Tag','/Tag/0');
    const {result,stdout}=await execute();
    if(result.steps.length)assert.deepEqual(result.steps,plain.result.steps);
    assert.equal(result.verdict,'BLOCKED');
    assert.match(stdout,/Drift app: BLOCKED \(2 accepted\)/);
    assert.equal(stdout.match(/info Bucket Accepted drift/g).length,2);
    const errors=result.drift[0].findings.filter(f=>f.severity==='error');
    assert.equal(errors.length,1);
    assert.deepEqual(errors[0].differences.map(d=>d.path),['/Tag/0']);
    assert.equal(errors[0].message,'Modified: /Tag/0');
  }
});

// @verifies DI-083-01
test('acceptedDrift does not mask other IDs, paths, deletions or empty MODIFIED reports',async t=>{
  const {context,replies,file}=fixture(t);
  for(const [entry,response] of [
    [{...accepted,resource:'Buckets'},modified('Bucket','/Version')],
    [{...accepted,path:'/Versions'},modified('Bucket','/Version')],
    [{...accepted,path:'/*'},modified('Bucket','/Version')],
    [accepted,modified('Bucket')],
    [accepted,{StackResourceDrifts:[status('Bucket','MODIFIED')]}],
    [accepted,{StackResourceDrifts:[status('Bucket','DELETED')]}]
  ]){
    replies.DescribeStackResourceDrifts=()=>response;
    const plan=file('plan',{stacks:[{stack:'app',template:'unused'}],acceptedDrift:[entry]});
    const {result,stdout}=await drift({plan},{},context);
    assert.equal(result.verdict,'BLOCKED');
    assert.match(stdout,/Drift app: BLOCKED\n/);
    assert.doesNotMatch(stdout,/info Bucket Accepted drift|\d+ accepted/);
  }
});

// @verifies DI-083-01
test('acceptedDrift matches a nested logical stack path only',async t=>{
  const {context,replies,file}=fixture(t,{app:{Bucket:bucket,Child:{Type:'AWS::CloudFormation::Stack'}},'Child-physical':{Bucket:bucket}});
  replies.DescribeStackResourceDrifts=()=>modified('Bucket','/Version');
  const plan=file('plan',{stacks:[{stack:'app',template:'unused'}],acceptedDrift:[{...accepted,stack:'app/Child'}]});
  const {result}=await drift({plan},{},context);
  assert.deepEqual(result.drift.map(r=>[r.stack,r.verdict]),[['app','BLOCKED'],['app/Child','PASS']]);
});

// @verifies DI-083-01 FR-009-02
test('invalid acceptedDrift entries are plan errors before AWS calls',async t=>{
  const {context,file,calls}=fixture(t);
  for(const acceptedDrift of [null,{},[null],[{...accepted,stack:'unknown/Child'}],[{...accepted,other:'x'}],
      ...Object.keys(accepted).flatMap(k=>[undefined,'',42].map(v=>[{...accepted,[k]:v}]))]){
    const plan=file('plan',{stacks:[{stack:'app',template:'unused'}],acceptedDrift});
    const {result}=await drift({plan},{},context);
    assert.ok(result.planErrors.some(e=>e.includes('acceptedDrift')));
  }
  assert.equal(calls.length,0);
});

// @verifies DI-083-01 FR-009-02
test('only completed comparisons and absent resources identify unused accepted drift',async t=>{
  const {context,replies,file}=fixture(t);
  const plan=file('plan',{stacks:[{stack:'app',template:'unused'}],acceptedDrift:[accepted,{...accepted,resource:'Gone'}]});
  for(const [items,expected,complete=true] of [
    [[status('Bucket')],['Bucket','Gone']],
    [modified('Bucket','/Other').StackResourceDrifts,['Bucket','Gone']],
    [modified('Bucket','/Version').StackResourceDrifts,['Gone']],
    [[],['Gone']],
    [[status('Bucket','UNKNOWN')],['Gone']],
    [[status('Bucket','DELETED')],['Gone']],
    [[status('Bucket','IN_SYNC',1)],['Gone']],
    [[status('Bucket')],[],false]
  ]){
    replies.DescribeStackDriftDetectionStatus=()=>({Timestamp:10,DetectionStatus:complete?'DETECTION_COMPLETE':'DETECTION_FAILED'});
    replies.DescribeStackResourceDrifts=()=>({StackResourceDrifts:items});
    const {stdout,result}=await drift({plan},{},context);
    const info=result.drift[0].findings.filter(f=>f.message.startsWith('Unused'));
    assert.deepEqual(info.map(f=>f.logicalId),expected);
    for(const f of info){
      assert.equal(f.check,'drift');
      assert.equal(f.severity,'none');
      assert.ok(stdout.includes('  info Unused accepted drift: '+f.logicalId+' /Version\n'));
    }
    if(items[0]?.StackResourceDriftStatus==='IN_SYNC')assert.doesNotMatch(stdout,/\d+ accepted/);
  }
});

// @verifies DI-085-01 FR-011-01
test('reverse response delays preserve serialized results and finding order',async t=>{
  const {context,file,replies}=fixture(t,{app:{A:role,B:bucket},data:{C:bucket}});
  file('use','// @resource app/B/specific\n// @actions s3:GetObject');
  const plan=file('plan',{apps:[{runsAs:'app/A',sources:['use']}],stacks:['data','app'].map(stack=>({stack,template:'absent'}))});
  replies.DescribeStackResourceDrifts=r=>r.StackName==='app'?modified('B','/Version'):{StackResourceDrifts:[]};
  const call=context.connection.call;
  async function execute(reverse){
    context.connection.call=async(op,r)=>{
      if(reverse===(op.endsWith('SimulateCustomPolicy')||r.StackName==='data'))
        await new Promise(resolve=>setTimeout(resolve,5));
      return call(op,r);
    };
    const json=file('output','');
    const {result}=await drift({plan},{json},context);
    assert.deepEqual(result.drift.map(row=>row.stack),['data','app']);
    const findings=result.drift[1].findings;
    assert.match(findings[0].message,/Modified/);
    assert.ok(findings.some(f=>f.action==='s3:GetObject'));
    assert.match(result.unchecked[0],/^data\//);
    assert.match(result.unchecked[1],/^app\//);
    return readFileSync(json,'utf8').replace(/"durationMs": \d+/, '"durationMs": 0');
  }
  assert.equal(await execute(true),await execute(false));
});

// @verifies DI-087-01 FR-013-01 FR-002-02
test('standalone drift operation budgets',async suite=>{
  for(const count of [5,20])await suite.test('standalone drift operation budget for '+count+' stacks',async t=>{
    const stacks=Object.fromEntries(Array.from({length:count},(_,i)=>['app'+i,
      i%2?{Bucket:bucket}:{A:{...role,Properties:{RoleName:'Worker'+i}}}]));
    const {check,replies,calls}=fixture(t,stacks);
    replies.GetRole=({RoleName})=>({Role:{Arn:'arn:aws:iam::000000000000:role/'+RoleName}});
    replies.ListAttachedRolePolicies=()=>({AttachedPolicies:[{PolicyArn:'shared'}]});
    const {result}=await check();
    assert.equal(result.drift.length,count);
    const roles=Math.ceil(count/2);
    const actual={};
    for(const [op] of calls)actual[op]=(actual[op]??0)+1;
    assert.deepEqual(actual,{
      DescribeStacks:count,GetTemplate:count,ListStackResources:count,ListExports:1,
      DetectStackDrift:count,DescribeStackDriftDetectionStatus:count,DescribeStackResourceDrifts:count,
      GetRole:roles,ListRolePolicies:roles,ListAttachedRolePolicies:roles,GetRolePolicy:roles,
      GetPolicy:1,GetPolicyVersion:1
    });
  });
});

// @verifies DI-089-01 FR-015-01
test('input hashes follow actual reads, repeated steps and cached children',async t=>{
  const {context,file}=fixture(t);
  const hash=path=>createHash('sha256').update(readFileSync(path)).digest('hex');
  const child=file('child',{Resources:{B:bucket}});
  const nested={Type:'AWS::CloudFormation::Stack',Properties:{TemplateURL:'child'}};
  const template=file('root',{Resources:{Left:nested,Right:nested}});
  const next=file('next',{Resources:{Bucket:bucket}});
  const plan=file('plan',{steps:[template,next].map(template=>({stacks:[{stack:'app',template}]}))});
  const snapshot=file('snapshot',{region:'us-east-1',account:'fixture',absent_stacks:['app']});
  const {result}=await run({plan},{snapshot},context);
  assert.equal(result.tool,JSON.parse(readFileSync('package.json')).version);
  assert.deepEqual(result.inputs,{plan:hash(plan),snapshot:hash(snapshot),templates:{
    app:[hash(template),hash(next)],'app/Left':hash(child),'app/Right':hash(child)}});
  assert.deepEqual((await run({},{stack:'app',template:next},context)).result.inputs,{templates:{app:hash(next)}});
  assert.deepEqual((await drift({plan},{},context)).result.inputs,{plan:hash(plan)});
  assert.deepEqual((await drift({},{stack:['app']},context)).result.inputs,{});
});

// @verifies DI-083-01
test('five detection slots include children and refill before other polls or reads finish',async t=>{
  const stacks={app:{Child:{Type:'AWS::CloudFormation::Stack'}},'Child-physical':{B:bucket}};
  for(let i=0;i<6;i++)stacks['s'+i]={B:bucket};
  const {context,replies}=fixture(t,stacks);
  const poll=Promise.withResolvers(),read=Promise.withResolvers();
  let active=0,peak=0;
  const started=[];
  replies.DetectStackDrift=({StackName})=>{
    started.push(StackName);
    peak=Math.max(peak,++active);
    if(started.length===6){poll.resolve();read.resolve();}
    return {StackDriftDetectionId:StackName};
  };
  replies.DescribeStackDriftDetectionStatus=async({StackDriftDetectionId:id})=>{
    if(id!=='app')await poll.promise;
    active--;
    return {Timestamp:10,DetectionStatus:'DETECTION_COMPLETE'};
  };
  const describe=replies.DescribeStackResourceDrifts;
  replies.DescribeStackResourceDrifts=async r=>{await read.promise;return describe(r);};
  const {result}=await drift({},{stack:Object.keys(stacks).filter(s=>s!=='Child-physical')},context);
  assert.equal(peak,5);
  assert.deepEqual(started,Object.keys(stacks));
  assert.equal(result.verdict,'PASS');
});

const failed=(ids,other=[])=>({Timestamp:10,DetectionStatus:'DETECTION_FAILED',
  DetectionStatusReason:JSON.stringify({Failures:[
    ...ids.map(Resource=>({Resource,FailureReason:'Internal Failure'})),
    ...other.map(Resource=>({Resource,FailureReason:'Access denied'}))
  ]})});
const attempts=calls=>calls.filter(([name])=>name==='DetectStackDrift').map(([,r])=>r.LogicalResourceIds);

// @verifies DI-088-01
test('retry only internal failures and read final results once',async t=>{
  const wait=t.mock.method(timers,'setTimeout',async ms=>assert.equal(ms,3000));
  await Promise.all([
    t.test('recovered resources accept declared paths and retain first-attempt timestamps',async t=>{
      const {context,file,calls,replies}=fixture(t,{app:{Bucket:bucket,Other:bucket}});
      const plan=file('plan',{stacks:[{stack:'app',template:'unused'}],acceptedDrift:[accepted]});
      const responses=[failed(['Bucket']),{Timestamp:30,DetectionStatus:'DETECTION_COMPLETE'}];
      replies.DescribeStackDriftDetectionStatus=()=>responses.shift();
      replies.DescribeStackResourceDrifts=()=>({StackResourceDrifts:[
        status('Other','IN_SYNC',15),{...modified('Bucket','/Version').StackResourceDrifts[0],Timestamp:35}
      ]});
      const {result,stdout,exitCode}=await drift({plan},{},context);
      assert.equal(exitCode,0,stdout);
      assert.equal(result.verdict,'PASS');
      assert.match(stdout,/1 accepted/);
      assert.deepEqual(attempts(calls),[undefined,['Bucket']]);
      assert.equal(calls.filter(([op])=>op==='DescribeStackResourceDrifts').length,1);
    }),
    t.test('two retries leave one warning without stale or unused duplicates',async t=>{
      const {context,file,replies,calls}=fixture(t,{app:{A:bucket,B:bucket}});
      const plan=file('plan',{stacks:[{stack:'app',template:'unused'}],acceptedDrift:[{...accepted,resource:'A'}]});
      replies.DescribeStackDriftDetectionStatus=()=>failed(['A','B']);
      replies.DescribeStackResourceDrifts=()=>({StackResourceDrifts:[status('A','IN_SYNC',1),status('B')]});
      const {result,exitCode}=await drift({plan},{},context);
      assert.deepEqual(attempts(calls),[undefined,['A','B'],['A','B']]);
      assert.equal(calls.filter(([op])=>op==='DescribeStackResourceDrifts').length,1);
      assert.equal(exitCode,1);
      assert.deepEqual(result.summary,{warning:1,error:0});
      assert.deepEqual(result.drift[0].findings.map(f=>f.message),['Detection failed for A, B: Internal Failure']);
    }),
    t.test('shrink the second retry and preserve overflow and permanent errors',async t=>{
      const {check,calls,replies}=fixture(t);
      const ids=Array.from({length:201},(_,i)=>'R'+i);
      const responses=[failed(ids,['X','Y']),failed(['R1']),{Timestamp:30,DetectionStatus:'DETECTION_COMPLETE'}];
      replies.DescribeStackDriftDetectionStatus=()=>responses.shift();
      const {result}=await check();
      assert.deepEqual(attempts(calls),[undefined,ids.slice(0,200),['R1']]);
      assert.deepEqual(result.drift[0].findings.map(f=>f.message),[
        'Detection failed for R200: Internal Failure','Detection failed for X, Y: Access denied']);
    })
  ]);
  assert.equal(wait.mock.callCount(),5);
});

// @verifies DI-088-01
test('permanent failure does not retry',async t=>{
  const {check,calls,replies}=fixture(t);
  replies.DescribeStackDriftDetectionStatus=()=>failed([],['Bucket']);
  const {exitCode,stdout}=await check();
  assert.equal(exitCode,1);
  assert.deepEqual(attempts(calls),[undefined]);
  assert.match(stdout,/Detection failed for Bucket: Access denied/);
});

// @verifies DI-083-01
test('plan filter keeps parent order, nested acceptance and only selected reads',async t=>{
  const {context,file,calls,replies}=fixture(t,{app:{Child:{Type:'AWS::CloudFormation::Stack'}},
    'Child-physical':{Bucket:bucket},data:{B:bucket},skip:{B:bucket}});
  const plan=file('plan',{stacks:['data','skip','app'].map(stack=>({stack,template:'unused'})),
    acceptedDrift:[{...accepted,stack:'app/Child'},{...accepted,stack:'skip'}],
    apps:[{runsAs:'skip/Worker',sources:['not-present']}]});
  const read=replies.DescribeStackResourceDrifts;
  replies.DescribeStackResourceDrifts=r=>r.StackName==='Child-physical'?modified('Bucket','/Version'):read(r);
  const {result,stdout}=await drift({plan},{stack:['app','data','app']},context);
  assert.deepEqual(result.drift.map(r=>r.stack),['data','app','app/Child']);
  assert.match(stdout,/1 accepted/);
  assert.doesNotMatch(stdout,/Unused|skip/);
  assert.equal(result.verdict,'PASS');
  assert.ok(!calls.some(([,r])=>r.StackName==='skip'));
  assert.deepEqual(Object.fromEntries(Object.entries(Object.groupBy(calls,([op])=>op)).map(([op,list])=>[op,list.length])),
    {DescribeStacks:3,GetTemplate:3,ListStackResources:3,ListExports:1,DetectStackDrift:3,
      DescribeStackDriftDetectionStatus:3,DescribeStackResourceDrifts:3});
  calls.length=0;
  const bad=await drift({plan},{stack:['data','missing']},context);
  assert.equal(bad.exitCode,1);
  assert.match(bad.stderr,/Unknown plan stack: missing/);
  assert.equal(calls.length,0);
  assert.equal((await drift({},{},context)).exitCode,2);
});

// @verifies DI-083-01
test('selected applications read external targets without detecting their drift',async t=>{
  const {file,context,calls}=fixture(t,{app:{Worker:role},data:{Bucket:bucket}});
  file('use','// @resource data/Bucket\n// @actions s3:ListBucket');
  const plan=file('plan',{names:{source:'app'},apps:[{runsAs:'source/Worker',sources:['use']}],
    stacks:['app','data'].map(stack=>({stack,template:'unused'}))});
  const {result}=await drift({plan},{stack:['app']},context);
  assert.deepEqual(result.drift.map(r=>r.stack),['app']);
  assert.ok(result.drift[0].findings.some(f=>f.action==='s3:ListBucket'));
  assert.deepEqual(calls.filter(([op])=>op==='DescribeStacks').map(([,r])=>r.StackName),['app','data']);
  assert.deepEqual(calls.filter(([op])=>op==='DetectStackDrift').map(([,r])=>r.StackName),['app']);
});

// @verifies DI-083-01
test('policy finding ownership',async suite=>{
  for(const fault of ['missing','different','equal','absent role','denied role','two roles']){
    await suite.test('policy findings stay with the declaring stack: '+fault,async t=>{
      const multiple=fault==='two roles';
      const roles=multiple?['Worker','Other']:['Worker'];
      const other={...role,Properties:{RoleName:'Other'}};
      const {file,replies,calls,context}=fixture(t,{
        a:{W:role,...(multiple?{O:other}:{})},b:{P:{...policy,Properties:{...policy.Properties,Roles:roles}}}
      });
      const plan=file('plan',{stacks:['a','b'].map(stack=>({stack,template:'unused'}))});
      replies.GetRole=({RoleName})=>{
        if(fault==='absent role'||fault==='denied role')
          throw Object.assign(Error(),{name:fault==='absent role'?'NoSuchEntity':'AccessDenied'});
        return {Role:{Arn:'arn:aws:iam::000000000000:role/'+RoleName}};
      };
      replies.ListRolePolicies=({RoleName})=>({PolicyNames:fault==='missing'||RoleName==='Other'?[]:['Read']});
      if(fault==='different')replies.GetRolePolicy=()=>({PolicyDocument:{Statement:[]}});
      const check=async stack=>(await drift({plan},{stack},context)).result.drift;
      const [a,b]=await check();
      const [roleOnly]=await check(['a']);
      const declared=f=>!f.message.includes('not declared in the specified stacks');
      assert.deepEqual(roleOnly.findings.filter(declared),a.findings);
      if(['equal','different','two roles'].includes(fault))
        assert.ok(roleOnly.findings.some(f=>!declared(f)));
      calls.length=0;
      assert.deepEqual(await check(['b']),[b]);
      assert.deepEqual(calls.filter(([op])=>op==='GetRole').map(([,r])=>r.RoleName),roles);
      assert.deepEqual(calls.filter(([op])=>op==='GetTemplate').map(([,r])=>r.StackName),['b']);
      if(fault==='equal')assert.equal(b.verdict,'PASS');
      else{
        const unavailable=fault.endsWith('role');
        assert.equal(b.verdict,unavailable?'INDETERMINATE':'BLOCKED');
        const label=unavailable?'Cannot compare':fault==='different'?'Different':'Missing';
        assert.ok(b.findings.some(f=>f.logicalId==='P'&&f.message===label+' inline policy Read on role '+roles.at(-1)));
      }
    });
  }
});

// @verifies DI-088-01
test('retry failure preserves original differences',async suite=>{
  for(const operation of ['DetectStackDrift','DescribeStackDriftDetectionStatus']){
    await suite.test('retain initial differences when a retry fails in '+operation,async t=>{
      t.mock.method(timers,'setTimeout',async()=>{});
      const {check,replies,calls}=fixture(t,{app:{Bucket:bucket,Other:bucket}});
      replies.DescribeStackDriftDetectionStatus=()=>failed(['Other']);
      const original=replies[operation];
      let count=0;
      replies[operation]=r=>{
        if(++count===2)throw Error('retry unavailable');
        return original(r);
      };
      replies.DescribeStackResourceDrifts=()=>({StackResourceDrifts:[
        ...modified('Bucket','/Version').StackResourceDrifts,status('Other','IN_SYNC',1)
      ]});
      const {result,stdout}=await check();
      assert.equal(result.verdict,'BLOCKED');
      assert.deepEqual(result.summary,{warning:2,error:1});
      assert.match(stdout,/Drift detection failed: retry unavailable/);
      assert.match(stdout,/Detection failed for Other: Internal Failure/);
      assert.match(stdout,/Modified: \/Version/);
      assert.equal(calls.filter(([op])=>op==='DescribeStackResourceDrifts').length,1);
    });
  }
});

// @verifies DI-083-01
test('unused nested declarations appear only on a selected, readable parent',async t=>{
  const {file,context,replies}=fixture(t,{app:{Bucket:bucket},other:{Bucket:bucket}});
  const plan=file('plan',{stacks:['app','other'].map(stack=>({stack,template:'unused'})),
    acceptedDrift:['app/Z','other/Z'].map(stack=>({...accepted,stack}))});
  const check=()=>drift({plan},{stack:['app']},context);
  const {result,stdout}=await check();
  assert.equal(result.verdict,'PASS');
  assert.deepEqual(result.drift[0].findings.map(f=>f.message),['Unused accepted drift: app/Z Bucket /Version']);
  assert.match(stdout,/info Unused accepted drift: app\/Z Bucket \/Version/);
  replies.GetTemplate=()=>{throw Error('unavailable');};
  assert.doesNotMatch((await check()).stdout,/Unused/);
});

// @verifies DI-083-01
test('an unresolved policy target warns on the declaration without reading a role',async t=>{
  const P={...policy,Properties:{...policy.Properties,Roles:[{Ref:'Missing'}]}};
  const {check,calls}=fixture(t,{b:{P}});
  const {result}=await check();
  assert.ok(result.drift[0].findings.some(f=>f.logicalId==='P'&&f.severity==='warning'&&/resolve policy/.test(f.message)));
  assert.ok(!calls.some(([op])=>op==='GetRole'));
});

// @verifies DI-078-01
test('a later declaration of the same role and policy name still wins',async t=>{
  const changed={...policy,Properties:{...policy.Properties,PolicyDocument:{Statement:[]}}};
  const {check,calls}=fixture(t,{a:{W:role},b:{P:policy},c:{Q:changed}});
  const {result}=await check();
  assert.deepEqual(result.drift.flatMap(row=>row.findings.filter(f=>f.severity==='error')
    .map(f=>[row.stack,f.logicalId,f.message])),[['c','Q','Different inline policy Read on role Worker']]);
  assert.equal(calls.filter(([op])=>op==='GetRole').length,1);
});
