import type {Finding} from './generated/types.js';
import {policyRoles, roleName, type Proposal} from './ledger.js';
import {automatic, overlaps} from './names.js';
import {canonical, permissions} from './permissions.js';
import {uncertain} from './template.js';
import type {Doc, Environment, PermissionInput, Role} from './model.js';

// @implements DI-034
function missingTrust(doc?:Doc){
  if(!doc?.Statement || uncertain(doc))return false;
  for(const s of [doc.Statement].flat()){
    if(!s?.Principal || s.Condition || s.NotAction || s.NotPrincipal || !s.Action ||
       !['Allow','Deny'].includes(s.Effect) || /[*?$]/.test(JSON.stringify(s)))return false;
    const keys=Object.keys(s.Principal);
    if(!keys.length||![s.Action].flat().every(a=>typeof a==='string'&&a)||
       keys.some(key=>!['Service','AWS','Federated','CanonicalUser'].includes(key)))return false;
    for(const key of keys){
      const principals=[s.Principal[key]].flat();
      if(!principals.length||principals.some(p=>typeof p!=='string'||!p||p.startsWith('cloudformation.')))return false;
    }
  }
  return true;
}

// @implements DI-034
type Binding={arn?:string;document?:Doc};
// @implements DI-034
type State=Map<string,Binding>;
// @implements DI-034
type Unit=(s:State)=>void;
// @implements DI-034
export type States={trust?:Doc;inputs:NonNullable<PermissionInput['execution']>[]};

// @implements DI-034
export function executionFindings(env:Environment,arn:string|undefined,state?:States|null):Finding[]{
  const rows:Finding[]=[];
  const current=arn && env.roles[arn.split('/').at(-1)!];
  if(current && current.arn===arn && missingTrust(current.trust))
    rows.push({check:'permission',severity:'error',message:'Execution role does not trust cloudformation.amazonaws.com: '+arn});
  else if(missingTrust(state?.trust))
    rows.push({check:'permission',severity:'warning',message:'Execution role may lose CloudFormation trust during the same step: '+arn});
  if(state===null)rows.push({check:'permission',severity:'warning',message:'Execution role changes during the same operation: '+arn});
  return rows;
}

// @implements DI-034
function fingerprint(doc?:Doc){
  return [...new Set([doc?.Statement??[]].flat().filter(Boolean).map(item=>{
    const {Sid,...s}=item;
    for(const key of Object.keys(s).filter(k=>/^(Not)?(Action|Resource)$/.test(k)))
      s[key]=[s[key]].flat().sort();
    return canonical(s);
  }))].sort();
}

// @implements DI-034
function describe(state:State){
  return canonical(Object.fromEntries([...state].map(([key,b])=>[key,[b.arn,fingerprint(b.document)]])));
}

// @implements DI-034
function input(arn:string,state:State){
  const identity:Role={arn,policies:[],managed_policy_arns:[]};
  const managed:Environment['managed_policies']={};
  for(const [key,b] of state){
    if(!b.arn)identity.policies.push({name:key.slice(7),document:b.document!});
    else{
      managed[b.arn]={document:b.document!};
      if(key==='boundary')identity.boundary_arn=b.arn;
      else identity.managed_policy_arns.push(b.arn);
    }
  }
  return {identity,managed};
}

// @implements DI-034 DI-082
function enumerate(arn:string,updates:Proposal[],env:Environment,prior:Map<string,Doc>,versions:Map<string,Doc>):States|null|undefined{
  const name=arn.split('/').at(-1)!,role=env.roles[name];
  const puts:Unit[]=[],removals:Unit[]=[];
  let trust:Doc|undefined;
  const relevant=new Set<string>();
  function managed(id:string){
    relevant.add(id);
    return {arn:id,document:env.managed_policies[id]?.document??prior.get(id)};
  }
  // Compare within one owner. A change of owner produces two independent calls.
  for(const p of updates)for(const {logicalId:id,type,change} of p.changes){
    const sides:State[]=[];
    for(const side of [p.before,p.after]){
      const bindings:State=new Map();
      sides.push(bindings);
      const resource=side.template.Resources[id];
      if(!resource)continue;
      const props=resource.Properties??{},identity=side.identities.get(id)!;
      if(type==='AWS::IAM::Role'){
        if(props.RoleName==null && uncertain(identity.name))continue;
        if(change==='create'&&!uncertain(props.RoleName))continue;
        if(!overlaps(roleName(identity.name),roleName(name)))continue;
        if(identity.name!==name||change!=='update'||p.invalid)return null;
        trust=p.after.template.Resources[id]?.Properties?.AssumeRolePolicyDocument;
        for(const policy of props.Policies??[])bindings.set('inline:'+policy.PolicyName,{document:policy.PolicyDocument});
        for(const key of props.ManagedPolicyArns??[])bindings.set(key,managed(key));
        if(props.PermissionsBoundary)bindings.set('boundary',managed(props.PermissionsBoundary));
      }else for(const target of policyRoles(props)){
        if(automatic(target)||!overlaps(roleName(target),roleName(name)))continue;
        if(target!==name||p.invalid)return null;
        if(type==='AWS::IAM::ManagedPolicy')bindings.set(identity.arn,managed(identity.arn));
        else bindings.set('inline:'+props.PolicyName,{document:props.PolicyDocument});
      }
    }
    const [old,next]=sides;
    for(const [key,value] of next){
      const previous=old.get(key);
      if(previous && previous.arn===value.arn && canonical(fingerprint(previous.document))===canonical(fingerprint(value.document)))continue;
      puts.push(s=>s.set(key,value));
    }
    for(const key of old.keys())if(!next.has(key))removals.push(s=>s.delete(key));
  }
  if(!puts.length&&!removals.length&&!trust&&![...role?.managed_policy_arns??[],role?.boundary_arn].some(k=>versions.has(k!)))return;
  if(role?.arn!==arn)return null;
  const initial:State=new Map();
  for(const p of role.policies??[])initial.set('inline:'+p.name,{document:p.document});
  for(const key of role.managed_policy_arns??[])initial.set(key,managed(key));
  if(role.boundary_arn)initial.set('boundary',managed(role.boundary_arn));
  // Expand references first. A single version choice updates all uses of that ARN together.
  const units=[...puts,...removals];
  for(const key of relevant){
    if(!versions.has(key))continue;
    units.push(state=>{
      for(const [id,b] of state)if(b.arn===key)state.set(id,{arn:key,document:versions.get(key)});
    });
  }
  const states=new Map([[describe(initial),initial]]);
  for(const apply of units)for(const prior of [...states.values()]){
    const state=new Map(prior);
    apply(state);
    const key=describe(state);
    states.set(key,state);
    if(states.size>16)return null;
  }
  return {trust,inputs:[...states.values()].map(s=>input(arn,s))};
}

// @implements DI-034 DI-082
export function roleStates(entries:{proposal:Proposal;row:{role?:string}}[],env:Environment){
  const states=new Map<string,States|null>();
  const updates:Proposal[]=[];
  const prior=new Map<string,Doc>(),versions=new Map<string,Doc>();
  for(const {proposal:p} of entries){
    for(const {logicalId:id,change} of p.changes.filter(c=>c.type==='AWS::IAM::ManagedPolicy')){
      const old=p.before.identities.get(id),next=p.after.identities.get(id);
      if(old)prior.set(old.arn,p.before.template.Resources[id].Properties?.PolicyDocument);
      if(next){
        const doc=p.after.template.Resources[id].Properties?.PolicyDocument;
        if(change==='create')prior.set(next.arn,doc);
        else if(change==='update')versions.set(next.arn,doc);
      }
    }
    const changes=p.changes.filter(c=>c.handlers.length&&/^AWS::IAM::(Role|ManagedPolicy|RolePolicy|Policy)$/.test(c.type));
    if(changes.length)updates.push({...p,changes});
  }
  if(updates.length)for(const role of new Set(entries.map(e=>e.row.role))){
    if(!role)continue;
    const result=enumerate(role,updates,env,prior,versions);
    if(result!==undefined)states.set(role,result);
  }
  return states;
}

// @implements DI-034 DI-082
export async function stepPermissions(states:States|undefined,input:PermissionInput):Promise<Finding[]>{
  if(!states)return permissions(input);
  // An intermediate state with no grants implicitly denies every required action.
  const active=states.inputs.filter(({identity:r})=>r.policies.length+r.managed_policy_arns.length);
  if(!active.length)return permissions(input);
  const results=await Promise.all(active.map(execution=>permissions({...input,execution})));
  const unavailable=()=>({check:'permission' as const,severity:'warning' as const,
    logicalId:input.change.logicalId,message:'Execution role changes during the same operation: '+input.role});
  if(results.some(rows=>rows.some(f=>f.check==='permission'&&!f.action)))return [unavailable()];
  return results[0].map((row,i)=>{
    if(!row.action||row.necessity==='NOT_REQUIRED')return row;
    const rows=results.map(r=>r[i]);
    if(rows.some(f=>f.missingContextValues?.length||
        f.severity==='warning'&&!['implicitDeny','explicitDeny'].includes(f.decision??'')))
      return {...row,...unavailable()};
    if(active.length===states.inputs.length&&rows.every(f=>f.decision==='allowed')||rows.every(f=>f.decision==='implicitDeny'||f.decision==='explicitDeny'))return row;
    return {...row,severity:'warning',message:'Execution role changes during the same step. Depending on order, '+row.action+' may be denied.'};
  });
}
