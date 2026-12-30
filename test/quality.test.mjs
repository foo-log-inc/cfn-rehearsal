import {test} from 'node:test';
import assert from 'node:assert/strict';
import {propertyMap,roleChecks} from '../dist/permissions.js';

const actions=['autoscaling:DescribeTags','autoscaling:DescribePolicies','autoscaling:DescribeAutoScalingGroups'];
const wildcard='autoscaling:Describe*';
const arn='arn:aws:iam::000000000000:role/Execution';
const resource='arn:aws:autoscaling:us-west-2:000000000000:autoScalingGroup:id:autoScalingGroupName/red';
const key='aws:PrincipalTag/team';
const grant={Effect:'Allow',Action:'*',Resource:'*'};
const operators=['StringEquals','StringNotEquals','StringEqualsIfExists','StringNotEqualsIfExists',
  'Null','ForAllValues:StringEquals','ForAnyValue:StringEquals'];
const variable='${aws:PrincipalTag/group}';
const values=[undefined,'red','blue'];

function statement(pick){
  const op=pick(operators);
  return {
    Effect:pick(['Allow','Deny']),
    [pick(['Action','NotAction'])]:pick(['*',wildcard,actions[0],actions[1],'autoscaling:UpdateAutoScalingGroup']),
    [pick(['Resource','NotResource'])]:pick(['*',resource,resource.replace('red','blue'),resource.replace('red',variable)]),
    ...(pick([true,false])?{Condition:{[op]:{[key]:op==='Null'?pick(['true','false']):'red'}}}:{})
  };
}

// Finite semantics independent of the production pattern and uncertainty checks.
function matches(s,action,value,group){
  const a=s.Action??s.NotAction;
  const hit=a==='*'||a===action||a===wildcard&&action.startsWith('autoscaling:Describe');
  if(hit===!!s.NotAction)return false;
  const r=s.Resource??(Array.isArray(s.NotResource)?s.NotResource[0]:s.NotResource);
  if(r.includes(variable)&&group===undefined)return false;
  if((r==='*'||r.replace(variable,group)===resource)===!!s.NotResource)return false;
  if(!s.Condition)return true;
  const [op,fields]=Object.entries(s.Condition)[0];
  if(op==='Null')return String(value===undefined)===fields[key];
  if(value===undefined)return op.endsWith('IfExists')||op==='ForAllValues:StringEquals'||op==='StringNotEquals';
  return op.startsWith('StringNotEquals')?value!==fields[key]:value===fields[key];
}

function decide(groups,action,value,group){
  let permitted=true;
  for(const statements of groups){
    let grant=false;
    for(const s of statements)if(matches(s,action,value,group)){
      if(s.Effect==='Deny')return 'explicitDeny';
      grant=true;
    }
    permitted&&=grant;
  }
  return permitted?'allowed':'implicitDeny';
}

async function simulate(request){
  const groups=[request.PolicyInputList,request.PermissionsBoundaryPolicyInputList]
    .filter(Boolean).map(list=>list.flatMap(raw=>JSON.parse(raw).Statement));
  // The simulator treats a wildcard request as one literal operation.
  const EvalDecision=decide(groups,request.ActionNames[0],undefined);
  const MissingContextValues=EvalDecision==='implicitDeny'?[key,'aws:PrincipalTag/unrelated']:[];
  return {EvaluationResults:[{EvalDecision,MissingContextValues}]};
}

// @verifies DI-084-01 FR-010-01 FR-017-03
test('finite IAM cases never pass a possible denial or block a certain grant',async t=>{
  const seed=0xdec2026;
  let state=seed;
  const pick=values=>values[Math.floor(((state=(Math.imul(state,1664525)+1013904223)>>>0)/2**32)*values.length)];
  let grants=0,passes=0,denials=0,errors=0;
  for(let i=0;i<20000;i++){
    const group=()=>[...pick([[],[grant]]),...Array.from({length:pick([1,2,3])},()=>statement(pick))];
    const groups=Array.from({length:pick([1,2])},group);
    const action=pick([actions[0],wildcard]);
    const outcomes=(action===wildcard?actions:[action]).flatMap(a=>
      values.flatMap(value=>values.map(group=>decide(groups,a,value,group)==='allowed')));
    const role={arn,policies:[{name:'base',document:{Statement:groups[0]}}],boundary_arn:groups[1]?'limit':undefined};
    const env={roles:{Execution:role},managed_policies:{limit:{document:{Statement:groups[1]}}},region:'us-west-2'};
    const finding=await roleChecks(env,simulate,arn,'demo','Unit','AWS::Lambda::Function')(action,resource);
    const certain=outcomes.every(Boolean);
    if(certain){grants++;if(finding.severity==='none')passes++;}
    if(!outcomes.some(Boolean)){denials++;if(finding.severity==='error')errors++;}
    if(certain?finding.severity==='error':finding.severity==='none')
      assert.fail(JSON.stringify({seed,i,groups,action,outcomes,finding}));
  }
  const stats=JSON.stringify({seed,passes,grants,errors,denials});
  t.diagnostic(stats);
  assert.ok(passes/grants>=0.80,stats);
  assert.ok(errors/denials>=0.67,stats);
});

// @verifies DI-090-01 FR-016-01
test('action mappings have distinct property paths per target and agree across action aliases',()=>{
  assert.ok(propertyMap.size>0);
  const entries=new Map();
  for(const [name,paths] of propertyMap){
    assert.ok(paths.length>0,name);
    // Collection updates return the necessity of their sole dependency.
    if(paths.includes('Tags') || paths.includes('Volumes'))assert.equal(paths.length,1,name);
    assert.equal(new Set(paths).size,paths.length,name);
    const key=name.toLowerCase();
    if(entries.has(key))assert.deepEqual(paths,entries.get(key),name);
    entries.set(key,paths);
  }
});
