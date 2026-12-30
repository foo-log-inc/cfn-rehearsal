import type {Call} from './aws.js';
import type {Ledger,Proposal} from './ledger.js';
import type {Doc,Environment} from './model.js';
import {automatic,collisionName,declaredName,nameProperty,nameKey,primaryValue,listing,physicalName,type Listing} from './names.js';
import {contexts,uncertain} from './template.js';
import {fieldChanged} from './changes.js';
import type {ApplicationChecks} from './applications.js';
import type {CheckId,Result} from './generated/types.js';

// https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_CreateStack.html
// https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_UpdateStack.html
// @implements DI-054
const iamNames=new Map([
  ['AWS::IAM::Group','GroupName'],['AWS::IAM::InstanceProfile','InstanceProfileName'],
  ['AWS::IAM::ManagedPolicy','ManagedPolicyName'],['AWS::IAM::Role','RoleName'],
  ['AWS::IAM::User','UserName'],['AWS::IAM::AccessKey',''],['AWS::IAM::Policy',''],
  ['AWS::IAM::UserToGroupAddition','']
]);

// A nested deployment shares the capabilities supplied on the root request.
// @implements DI-054 DI-082
function requirements(family:Proposal[],side:'before'|'after'){
  let iam=false, named=false, expand=false;
  for(const p of family){
    const evaluation=p[side];
    expand ||= !!(evaluation.template.Transform || evaluation.inlineTransform);
    for(const resource of Object.values<Doc>(evaluation.template.Resources)){
      const key=iamNames.get(resource.Type);
      if(key===undefined)continue;
      iam=true;
      if(key && resource.Properties?.[key]!=null)named=true;
    }
  }
  return {iam,named,expand};
}

// https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_CreateChangeSet.html
// @implements DI-054 DI-082
export function checkCapabilities(root:Proposal,children:Proposal[],specified?:string[]){
  if(!root.next)return;
  const family=[root,...children];
  const next=requirements(family,'after');
  const provided=root.next.capabilities??[];
  const missingIAM=next.iam && !provided.includes('CAPABILITY_NAMED_IAM') &&
    (next.named || !provided.includes('CAPABILITY_IAM'));
  const missingExpand=next.expand && !provided.includes('CAPABILITY_AUTO_EXPAND');
  if(!missingIAM && !missingExpand)return !specified && (next.iam || next.expand);
  const previous=specified?undefined:requirements(family,'before');
  const reportIAM=missingIAM && !(next.named?previous?.named:previous?.iam);
  const reportExpand=missingExpand && !previous?.expand;
  if(reportIAM)
    root.findings.push({check:'template',severity:specified?'error':'warning',
      message:'Required capabilities: '+(next.named?'CAPABILITY_NAMED_IAM':'CAPABILITY_IAM')+'. Specify them in the plan.'});
  if(reportExpand)
    root.findings.push({check:'template',severity:'warning',
      message:'CAPABILITY_AUTO_EXPAND is required for direct creation or update and can safely be specified for change sets, where it has no effect.'});
  return !reportIAM && !reportExpand;
}

// https://docs.aws.amazon.com/cloudcontrolapi/latest/APIReference/API_GetResource.html
// @implements DI-019
function identifier(p:Proposal,id:string,r:Doc,schema:Doc,account:string){
  const paths:string[]=schema.primaryIdentifier;
  const identity=p.after.identities.get(id);
  const parts:string[]=[];
  for(const path of paths){
    let value=primaryValue(r,path);
    if(schema.readOnlyProperties?.includes(path) || value==null){
      if(paths.length!==1 || !declaredName(r) || account==='unknown')return;
      if(/arn$/i.test(path))value=identity?.arn;
      else if(/url$/i.test(path))value=identity?.ref;
      else return;
    }
    // The unresolved identity marker also contains a wildcard.
    if((typeof value!=='string' && typeof value!=='number') || !String(value) || String(value).includes('*'))return;
    parts.push(String(value));
  }
  if(parts.length>1 && parts.some(v=>v.includes('|')))
    return JSON.stringify(Object.fromEntries(paths.map((path,i)=>[path.split('/').at(-1),parts[i]])));
  return parts.join('|');
}

// @implements DI-023 DI-024
type Answer=NonNullable<Environment['resource_checks']>[string];
// @implements DI-023 DI-024
async function inspect(call:Call,TypeName:string,Identifier:string):Promise<Answer>{
  try{
    const result=await call('cloudformation:GetResource',{TypeName,Identifier});
    return {status:result.ResourceDescription?'present':'unknown'};
  }catch(error){
    if(error instanceof Error && error.name==="ResourceNotFoundException")return {status:"absent"};
    return failedRead(error);
  }
}

// @implements DI-023 DI-024
function failedRead(error:unknown):Answer{
  const denied=error instanceof Error && /^AccessDenied(Exception)?$/.test(error.name);
  const action=denied?error.message.match(/(?:perform|action)[: ]+([a-z0-9-]+:[A-Za-z][A-Za-z0-9]*)\b/i)?.[1]:undefined;
  return {status:'unknown',action};
}

// https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-list.html
// @implements DI-019 DI-023
async function scan(call:Call,TypeName:string,rule:Listing){
  const names=new Map<string,Set<string>>();
  const regional=new Set(['region']);
  const groups=new Set<string>();
  let count=0;
  let incomplete:Answer|undefined;
  let NextToken:string|undefined;
  function record(name:unknown,vpc?:string){
    if(typeof name!=='string' || !name){
      incomplete??={status:'unknown'};
      return;
    }
    const key=nameKey(TypeName,name);
    if(rule.scope==='region')names.set(key,regional);
    else {
      const scopes=names.get(key)??new Set<string>();
      scopes.add(vpc||'');
      names.set(key,scopes);
    }
  }
  try{
    do{
      const page=await call('cloudformation:ListResources',{TypeName,NextToken});
      if(!Array.isArray(page.ResourceDescriptions)){incomplete={status:'unknown'};break;}
      count+=page.ResourceDescriptions.length;
      if(rule.scope==='vpc' && count>200)return {names:new Map<string,Set<string>>(),incomplete:{status:'too_many'} as Answer};
      for(const row of page.ResourceDescriptions){
        let props:Doc|undefined;
        try{props=row.Properties && JSON.parse(row.Properties);}catch{/* Some providers only return the identifier. */}
        const name=props?.[rule.field];
        const id=row.Identifier??props?.Id;
        if(!name && rule.scope==='vpc' && id)groups.add(id);
        else if(!name && rule.identifier?.test(id))record(physicalName(TypeName,id));
        else record(name,props?.VpcId);
      }
      NextToken=page.NextToken;
    }while(NextToken);
  }catch(error){incomplete=failedRead(error);}
  // Wait for the row count before starting any individual reads.
  const ids=groups.values();
  async function readGroups(){
    for(const Identifier of ids){
      try{
        const result=await call('cloudformation:GetResource',{TypeName,Identifier});
        const props=JSON.parse(result.ResourceDescription.Properties);
        record(props.GroupName,props.VpcId);
      }catch(error){incomplete??=failedRead(error);}
    }
  }
  await Promise.all(Array.from({length:Math.min(5,groups.size)},readGroups));
  return {names,incomplete};
}

// @implements DI-019 DI-023 DI-024
export class NameListings {
  private scans=new Map<string,ReturnType<typeof scan>>();
  unchecked=new Set<string>();
  // @implements DI-019 DI-023 DI-024
  async lookup(call:Call,type:string,rule:Listing,key:string,scope:string):Promise<Answer>{
    let pending=this.scans.get(type);
    if(!pending){
      pending=scan(call,type,rule);
      this.scans.set(type,pending);
    }
    const {names,incomplete}=await pending;
    const scopes=names.get(key);
    if(scope && scopes?.has(scope))return {status:'present'};
    if(incomplete)return incomplete;
    if(scopes && (!scope || scopes.has('')))return {status:'unknown'};
    return {status:'absent'};
  }
}

// @implements DI-019 DI-023 DI-024
export async function checkExternalNames(ledger:Ledger,proposals:Proposal[],settled:Set<string>,records:NonNullable<Environment['resource_checks']>,call?:Call,lists=new NameListings()){
  const pending=new Map<string,Promise<Answer>>();
  await Promise.all(proposals.map(async p=>{
    if(p.invalid)return;
    const checks=[];
    for(const c of p.changes){
      if(c.change!=='create' && c.change!=='replace')continue;
      const id=c.logicalId,r=p.after.template.Resources[id];
      const schema=ledger.env.schemas[r.Type];
      const name=collisionName(r,schema)?.name;
      if(name && settled.has(nameKey(r.Type,name)))continue;
      const value=schema?.primaryIdentifier?.length?identifier(p,id,r,schema,ledger.env.account):undefined;
      const rule=listing(r.Type);
      const explicit=declaredName(r);
      const label=p.stack+'/'+id+' ('+r.Type;
      if(!value && (!rule || !explicit || explicit.includes('*'))){
        const own=nameProperty(r.Type)?explicit:r.Properties?.Name || r.Properties?.[r.Type.split('::').at(-1)+'Name'];
        if(own)lists.unchecked.add(label+')');
        continue;
      }
      const group=r.Properties?.VpcId;
      const scope=rule?.scope==='vpc'?(typeof group==='string' && !group.includes('*')?group:''):'region';
      const lookup=value?undefined:nameKey(r.Type,explicit!);
      const key=JSON.stringify(value?[r.Type,value]:['list',lookup,scope]);
      let answer=pending.get(key);
      if(!answer){
        answer=records[key] || !call ? Promise.resolve(records[key]??{status:'unknown'}):
          (value?inspect(call,r.Type,value):lists.lookup(call,r.Type,rule!,lookup!,scope)).then(result=>records[key]=result);
        pending.set(key,answer);
      }
      checks.push({id,type:r.Type,answer,label,listed:!value,missing:!call && !records[key]});
    }
    const failed=[], actions=new Set<string>();
    let stale=false;
    for(const {id,type,answer,label,listed,missing} of checks){
      const result=await answer;
      if(result.status==='present'){
        p.findings.push({check:'name',logicalId:id,type,severity:p.possibleReplacements?.has(id)?'warning':'error',
          message:type+' '+id+' already exists. Choose another name, or import it if you own it.'});
      }else if(result.status==='too_many'){
        lists.unchecked.add(label+', too many to compare)');
      }else if(result.status!=='absent'){
        failed.push(id);
        if(result.action)actions.add(result.action);
        stale ||= missing;
      }else if(listed && type==='AWS::SecretsManager::Secret'){
        lists.unchecked.add(label+', pending deletion)');
      }
    }
    if(failed.length)p.findings.push({check:'name',severity:'warning',
      message:'Could not check for existing resources: '+failed.join(', ')+'. Missing actions: '+([...actions].join(', ')||'unknown')+'.'+(stale?' Refresh the snapshot.':'')});
  }));
}

// @implements DI-095
const storage=new Map<string,{field:string;url:string;applies?:(p:Doc)=>boolean|undefined}>([
  ['AWS::EC2::Volume',{field:'Size',url:'https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-volume.html'}],
  ['AWS::RDS::DBInstance',{field:'AllocatedStorage',url:'https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_PIOPS.Autoscaling.html',
    applies:p=>uncertain(p.Engine)?undefined:!p.DBClusterIdentifier && !/^(aurora|custom-)/i.test(p.Engine)}],
  ['AWS::FSx::FileSystem',{field:'StorageCapacity',url:'https://docs.aws.amazon.com/fsx/latest/APIReference/API_UpdateFileSystem.html',
    applies:p=>{
      if(!p.FileSystemType || uncertain(p.FileSystemType))return;
      if(p.FileSystemType!=='LUSTRE')return ['WINDOWS','OPENZFS'].includes(p.FileSystemType);
      const deployment=p.LustreConfiguration?.DeploymentType;
      if(!deployment || uncertain([deployment,p.StorageType]))return;
      const medium=p.StorageType??'SSD';
      return deployment==='SCRATCH_2'?medium==='SSD':
        ['PERSISTENT_1','PERSISTENT_2'].includes(deployment) && ['SSD','HDD'].includes(medium);
    }}]
]);

// @implements DI-095
function integer(value:unknown){
  const n=typeof value==='string' && /^\d+$/.test(value)?Number(value):value;
  return Number.isSafeInteger(n)?n as number:undefined;
}

// @implements DI-095
type Inventory=ReturnType<ApplicationChecks['step']>;

// https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-configure.html
// @implements DI-095 DI-096
export function checkValues(proposals:Proposal[],step:number,inventory:Inventory,missing:Set<CheckId>,
    unchecked:NonNullable<Result['uncheckedChanges']>){
  const compared=new Map<Doc,string>();
  for(const p of proposals)for(const c of p.changes){
    if(c.type!=='AWS::Lambda::EventSourceMapping' || !['create','replace','update'].includes(c.change))continue;
    const logicalId=c.logicalId;
    const props=p.after.template.Resources[logicalId].Properties??{};
    const source=contexts.get(p.after)?.source.Resources[logicalId].Properties;
    const arn=props.EventSourceArn;
    if(!arn || (typeof arn==='string' && arn.startsWith('arn:') && arn.split(':')[2]!=='sqs'))continue;
    function local(attr:any){
      const target=attr?.['Fn::GetAtt'];
      const id=attr?.Ref??(typeof target==='string'?target.split('.')[0]:target?.[0]);
      return id && inventory.items.get(p.stack+'/'+id);
    }
    const queue=local(source?.EventSourceArn)??inventory.byArn.get(arn);
    if(queue && queue.resource.Type!=='AWS::SQS::Queue')continue;
    const name=props.FunctionName;
    const fn=local(source?.FunctionName)??(uncertain(name) && !automatic(String(name))?undefined:inventory.functions.get(name));
    const {Timeout=3}=fn?.resource.Properties??{};
    const {VisibilityTimeout=30}=queue?.resource.Properties??{};
    const timeout=integer(Timeout);
    const visibility=integer(VisibilityTimeout);
    if(!queue || fn?.resource.Type!=='AWS::Lambda::Function' || timeout===undefined || visibility===undefined ||
        c.possible?.some(change=>change.change==='none')){
      missing.add('sqsMappingTimeout');
      continue;
    }
    compared.set(fn.resource,'Timeout');
    compared.set(queue.resource,'VisibilityTimeout');
    if(timeout>visibility)p.findings.push({logicalId,type:c.type,check:'template',severity:'error',
      message:fn.stack+'/'+fn.id+'.Timeout '+timeout+'s exceeds '+queue.stack+'/'+queue.id+'.VisibilityTimeout '+visibility+'s. Lambda rejects this event source mapping.'});
  }
  for(const p of proposals){
    let known:Parameters<typeof fieldChanged>[2]|undefined;
    for(const {logicalId,type,change} of p.changes){
      if(change!=='update' && change!=='create' && change!=='replace')continue;
      const resource=p.after.template.Resources[logicalId];
      const props=resource.Properties??{};
      const row={step,stack:p.stack,logicalId,change} as const;
      if(change!=='update'){
        if(Object.keys(props).some(k=>k!==compared.get(resource)))unchecked.push(row);
        continue;
      }
      const prior=p.before.template.Resources[logicalId].Properties??{};
      known??=new Map(p.changes.map(c=>[c.logicalId,c]));
      const properties:string[]=[];
      const rule=storage.get(type);
      for(const key of new Set([...Object.keys(prior),...Object.keys(props)])){
        if(key===compared.get(resource))continue;
        const changed=fieldChanged(p.before,p.after,known,logicalId,key);
        if(changed===false)continue;
        if(!changed && p.after.uncheckedText?.has(logicalId))continue;
        if(rule?.field===key){
          const applies=rule.applies?rule.applies(props):true;
          const old=integer(prior[key]),next=integer(props[key]);
          if(applies && old!==undefined && next!==undefined){
            if(next<old)p.findings.push({logicalId,type,check:'template',severity:'error',
              message:logicalId+'.'+key+' '+old+' → '+next+' GiB: '+type+' does not support decreasing storage. '+rule.url});
            continue;
          }
          if(applies!==false)missing.add('storageDecrease');
        }
        properties.push(key);
      }
      if(properties.length)unchecked.push({...row,properties});
    }
  }
}
