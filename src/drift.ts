import {isDeepStrictEqual} from 'node:util';
import timers from 'node:timers/promises';
import {ApplicationChecks} from './applications.js';
import type {Call} from './aws.js';
import type {Result} from './generated/types.js';
import {Ledger,policyRoles} from './ledger.js';
import type {Doc,Environment,Evaluation,Simulate} from './model.js';
import {childKey,stackType} from './nested.js';
import type {Rollout} from './plan.js';
import {expandSam} from './sam.js';
import {evaluate,uncertain} from './template.js';

// @implements DI-083
type Row=NonNullable<Result['drift']>[number];
// @implements DI-083
function issue(row:Row,severity:'error'|'warning',message:string,logicalId?:string){
  row.findings.push({check:'drift',severity,message,logicalId});
}

// @implements DI-083 DI-085 DI-087
const detectionLimit=5;
// @implements DI-083
type Coverage={seen:Set<string>;compared:number;failed?:boolean};
// @implements DI-083
type Detection={timestamp:Date;failures:Map<string,string>;complete:boolean};

// @implements DI-083
async function detect(row:Row,StackName:string,call:Call):Promise<Detection>{
  const failures=new Map<string,string>();
  let timestamp:Date|undefined;
  let retry:string[]=[];
  for(let attempt=0;;attempt++){
    if(attempt)await timers.setTimeout(3000);
    let status:Doc;
    try{
      const {StackDriftDetectionId}=await call('cloudformation:DetectStackDrift',
        attempt?{StackName,LogicalResourceIds:retry}:{StackName});
      do{
        status=await call('cloudformation:DescribeStackDriftDetectionStatus',{StackDriftDetectionId});
        if(status.DetectionStatus==='DETECTION_IN_PROGRESS')await timers.setTimeout(3000);
      }while(status.DetectionStatus==='DETECTION_IN_PROGRESS');
    }catch(e){
      if(!timestamp)throw e;
      detectionError(row,e);
      return {timestamp,failures,complete:false};
    }
    timestamp??=new Date(status.Timestamp);
    // Only resources retried in this round can have recovered.
    for(const id of retry)failures.delete(id);
    if(status.DetectionStatus==='DETECTION_FAILED'){
      let items;
      try{items=JSON.parse(status.DetectionStatusReason)?.Failures;}catch{ /* Free-form reason. */ }
      if(!Array.isArray(items)||!items.length||!items.every(f=>typeof f?.Resource==='string'&&typeof f.FailureReason==='string')){
        issue(row,'warning','Detection failed: '+status.DetectionStatusReason);
        return {timestamp,failures,complete:false};
      }
      for(const item of items)failures.set(item.Resource,item.FailureReason);
      if(attempt<2){
        retry=items.filter(f=>f.FailureReason==='Internal Failure').slice(0,200).map(f=>f.Resource);
        if(retry.length)continue;
      }
    }
    return {timestamp,failures,complete:!failures.size&&status.DetectionStatus==='DETECTION_COMPLETE'};
  }
}

// @implements DI-088
function detectionError(row:Row,e:unknown){
  issue(row,'warning','Drift detection failed: '+(e instanceof Error?e.message:String(e)).split(/[\r\n]/)[0]);
}

// @implements DI-083
async function readResults(row:Row,StackName:string,call:Call,coverage:Coverage,resources:Doc,
    accepted:NonNullable<Rollout['acceptedDrift']>,{timestamp,failures,complete}:Detection){
  const {seen}=coverage;
  try{
    const reasons=new Map<string,string[]>();
    for(const [id,reason] of failures){
      seen.add(id);
      if(!reasons.has(reason))reasons.set(reason,[]);
      reasons.get(reason)!.push(id);
    }
    coverage.failed=failures.size>0;
    for(const [reason,ids] of reasons)issue(row,'warning','Detection failed for '+ids.join(', ')+': '+reason);
    const declarations=new Map(accepted.map(d=>[JSON.stringify([d.resource,d.path]),{...d,used:false}]));
    const compared=new Set<string>();
    let token:string|undefined;
    do{
      const page=await call('cloudformation:DescribeStackResourceDrifts',token?{StackName,NextToken:token}:{StackName});
      for(const item of page.StackResourceDrifts??[]){
        const {LogicalResourceId:id,StackResourceDriftStatus:state}=item;
        if(failures.has(id)||state==='UNSUPPORTED')continue;
        seen.add(id);
        if(new Date(item.Timestamp)<timestamp){
          issue(row,'warning','Result predates this detection.',id);
          continue;
        }
        if(state==='DELETED')issue(row,'error','Resource deleted.',id);
        else if(state==='MODIFIED'){
          const differences=[];
          for(const d of item.PropertyDifferences??[]){
            const diff={path:d.PropertyPath,expected:d.ExpectedValue,actual:d.ActualValue};
            const entry=declarations.size?declarations.get(JSON.stringify([id,diff.path])):undefined;
            const reason=entry?.reason;
            if(entry)entry.used=true;
            if(reason)row.findings.push({check:'drift',severity:'none',logicalId:id,differences:[diff],
              message:'Accepted drift: '+diff.path+' ('+reason+')'});
            else differences.push(diff);
          }
          if(differences.length||!item.PropertyDifferences?.length)
            row.findings.push({check:'drift',severity:'error',logicalId:id,differences,
              message:'Modified: '+differences.map(d=>d.path).join(', ')});
        }else if(state!=='IN_SYNC'){
          issue(row,'warning','Resource status: '+state,id);
          continue;
        }
        if(declarations.size&&(state==='IN_SYNC'||state==='MODIFIED'&&item.PropertyDifferences?.length))compared.add(id);
        coverage.compared++;
      }
      token=page.NextToken;
    }while(token);
    if(complete)for(const {resource,path,used} of declarations.values()){
      if(used)continue;
      if(compared.has(resource)||!seen.has(resource)&&!Object.hasOwn(resources,resource))
        row.findings.push({check:'drift',severity:'none',logicalId:resource,message:'Unused accepted drift: '+resource+' '+path});
    }
  }catch(e){detectionError(row,e);}
}

// @implements DI-083
function reportCoverage(row:Row,env:Environment,unchecked:Set<string>,coverage:Coverage){
  const {stack}=row;
  const {seen}=coverage;
  for(const {logical_id:id,type} of env.stacks[stack].resources){
    if(!seen.has(id)&&!(type===stackType&&env.stacks[childKey(stack,id)]))
      unchecked.add(stack+'/'+id+': AWS returned no drift result for '+type);
  }
  if(!coverage.compared&&!coverage.failed)issue(row,'warning','No resources could be compared.');
}

// @implements DI-083
function normalize(value:any):any{
  if(Array.isArray(value))return value.length===1?normalize(value[0]):value.map(normalize);
  if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).map(([k,v])=>[k,normalize(v)]));
  return typeof value==='number'||typeof value==='boolean'?String(value):value;
}

// @implements DI-083
function compareRoles(rows:Row[],env:Environment,current:Map<string,Evaluation>,unchecked:Set<string>,coverage:Map<string,Coverage>){
  const expected=new Ledger({...env,stacks:{},roles:{},managed_policies:{}});
  expected.loadRoles(current);
  type Attachment={row:Row;id:string;document:Doc;pending:Set<string>};
  const standalone=new Map<string,Map<string,Attachment>>();
  const policies:{stack:string;id:string;count:number;pending:Set<string>}[]=[];
  for(const row of rows){
    const active=current.get(row.stack);
    if(!active)continue;
    for(const [id,r] of Object.entries<Doc>(active.template.Resources)){
      if(r.Type!=='AWS::IAM::Policy')continue;
      const p=r.Properties??{};
      if(p.Users?.length||p.Groups?.length)unchecked.add(row.stack+'/'+id+' ('+r.Type+' users/groups)');
      const pending=new Set(policyRoles(p));
      if(pending.size)policies.push({stack:row.stack,id,count:pending.size,pending});
      for(const name of pending){
        if(!name||!p.PolicyName||uncertain(name)||uncertain(p.PolicyName)){
          issue(row,'warning','Cannot resolve policy target or name.',id);
          continue;
        }
        if(!standalone.has(name))standalone.set(name,new Map());
        standalone.get(name)!.set(p.PolicyName,{row,id,document:p.PolicyDocument,pending});
      }
    }
  }
  for(const [name,attachments] of standalone){
    const actual=env.roles[name];
    const inline=new Map(actual?.policies.map(p=>[p.name,p.document]));
    for(const [policy,{row,id,document,pending}] of attachments){
      const label='inline policy '+policy+' on role '+name;
      if(!actual||uncertain(document)||inline.get(policy)===null){
        issue(row,'warning','Cannot compare '+label,id);
        continue;
      }
      pending.delete(name);
      if(!inline.has(policy))issue(row,'error','Missing '+label,id);
      else if(!isDeepStrictEqual(normalize(document),normalize(inline.get(policy))))
        issue(row,'error','Different '+label,id);
    }
  }
  for(const row of rows){
    for(const r of env.stacks[row.stack]?.resources??[]){
      if(r.type!=='AWS::IAM::Role')continue;
      const {physical_id:name,logical_id:id}=r;
      const actual=env.roles[name],wanted=expected.env.roles[name];
      if(!actual||!wanted){issue(row,'warning','Cannot compare role '+name,id);continue;}
      const extra=(what:string)=>issue(row,'warning',what+' is not declared in the specified stacks.',id);
      for(const {name:key} of actual.policies)if(!wanted.policies.some(p=>p.name===key))extra('Inline policy '+key);
      for(const arn of actual.managed_policy_arns)if(!wanted.managed_policy_arns.includes(arn))extra('Managed policy '+arn);
      if(actual.boundary_arn&&!wanted.boundary_arn)extra('Permissions boundary '+actual.boundary_arn);
    }
  }
  for(const {stack,id,count,pending} of policies){
    const result=coverage.get(stack)!;
    if(pending.size<count)result.compared++;
    if(!pending.size)result.seen.add(id);
  }
}

// @implements DI-083
export async function checkDrift(plan:Rollout,env:Environment,call:Call,simulate:Simulate,standalone:boolean){
  const unchecked=new Set<string>();
  const names=new Map<string,string>();
  function visit(key:string,physical=key){
    if(names.has(key)||(!standalone&&!env.stacks[key]))return;
    names.set(key,physical);
    for(const r of env.stacks[key]?.resources??[])if(r.type===stackType&&r.physical_id)
      visit(childKey(key,r.logical_id),r.physical_id);
  }
  for(const name of plan.stackNames??plan.steps.flat().map(o=>o.input.stack))visit(name);
  const rows:Row[]=[...names.keys()].map(stack=>({stack,verdict:'PASS',findings:[]}));
  const coverage=new Map<string,Coverage>();
  const separate=()=>rows.map(row=>({...row,findings:[] as Row['findings']}));
  const comparisons=separate(),permissions=separate();
  const accepted=new Map<string,NonNullable<Rollout['acceptedDrift']>>();
  for(const entry of plan.acceptedDrift??[]){
    if(!accepted.has(entry.stack))accepted.set(entry.stack,[]);
    accepted.get(entry.stack)!.push(entry);
  }
  const byStack=new Map(rows.map(row=>[row.stack,row]));
  for(const [path,entries] of accepted){
    if(!path.includes('/')||env.stacks[path])continue;
    const [root,...parts]=path.split('/');
    const row=byStack.get(root);
    if(!row||!env.stacks[root])continue;
    let parent=root;
    for(const part of parts){
      const child=childKey(parent,part);
      if(!env.stacks[child]){
        if(!env.stack_errors?.[child])for(const {resource,path:property} of entries)
          row.findings.push({check:'drift',severity:'none',logicalId:resource,
            message:'Unused accepted drift: '+path+' '+resource+' '+property});
        break;
      }
      parent=child;
    }
  }
  const queue=rows.filter(row=>{
    const failure=env.stack_errors?.[row.stack];
    if(failure)return issue(row,'warning',failure);
    if(!env.stacks[row.stack])return issue(row,'error','Stack does not exist: '+row.stack);
    const state={seen:new Set<string>(),compared:0};
    coverage.set(row.stack,state);
    return true;
  }).values();
  const reads:Promise<void>[]=[];
  async function worker(){
    for(const row of queue){
      const name=names.get(row.stack)!;
      try{
        const result=await detect(row,name,call);
        reads.push(readResults(row,name,call,coverage.get(row.stack)!,env.stacks[row.stack].template.Resources,
          accepted.get(row.stack)??[],result));
      }catch(e){detectionError(row,e);}
    }
  }
  const detections=Promise.all(Array.from({length:Math.min(detectionLimit,coverage.size)},worker))
    .then(()=>Promise.all(reads));
  const current=new Map<string,Evaluation>();
  for(const [stack,s] of Object.entries(env.stacks)){
    try{
      const source=expandSam(s.template,s.parameters,env,[],stack);
      current.set(stack,evaluate(source,s.parameters,env,stack,true,{},s.tags));
    }catch{
      const row=comparisons.find(r=>r.stack===stack);
      if(row)issue(row,"warning","Cannot evaluate deployed template.");
    }
  }
  compareRoles(comparisons,env,current,unchecked,coverage);
  const applications:Pick<Result,"unchecked">={};
  if(rows.length){
    const apps=new ApplicationChecks(env,plan.apps??[],simulate,current);
    apps.step([],permissions,true);
    await Promise.all([detections,apps.finish(applications)]);
    for(const [i,row] of rows.entries()){
      const state=coverage.get(row.stack);
      if(state)reportCoverage(row,env,unchecked,state);
      row.findings.push(...comparisons[i].findings,...permissions[i].findings);
    }
  }
  for(const key of applications.unchecked??[])unchecked.add(key);
  return {rows,unchecked};
}
