import { CloudControlClient, GetResourceCommand, ListResourcesCommand } from "@aws-sdk/client-cloudcontrol";
import {children,childKey,stackType} from './nested.js';
import {resourceActions,functionType,taskType} from './resource-actions.js';
import {
  CloudFormationClient, DescribeStacksCommand, GetTemplateCommand, ListStackResourcesCommand,
  DetectStackDriftCommand, DescribeStackDriftDetectionStatusCommand, DescribeStackResourceDriftsCommand,
  DescribeTypeCommand, ListExportsCommand, ListImportsCommand
} from '@aws-sdk/client-cloudformation';
import {
  IAMClient, GetRoleCommand, GetRolePolicyCommand, GetPolicyCommand, GetPolicyVersionCommand,
  ListRolePoliciesCommand, ListAttachedRolePoliciesCommand, SimulateCustomPolicyCommand
} from '@aws-sdk/client-iam';
import { GetParametersCommand, SSMClient } from '@aws-sdk/client-ssm';
import type { Doc, Environment, Stack } from './model.js';
import { environment, jsonInput, template, type Operation, type Rollout } from './plan.js';
import { policyRoles, roleReferences, explicitValues, outputValues } from './ledger.js';
import { evaluate, unknown, uncertain } from './template.js';
import { expandSam } from './sam.js';

// @implements DI-023
export const operations = {
  'cloudformation:GetResource': GetResourceCommand,
  'cloudformation:ListResources': ListResourcesCommand,
  "cloudformation:DetectStackDrift":DetectStackDriftCommand,
  "cloudformation:DescribeStackDriftDetectionStatus":DescribeStackDriftDetectionStatusCommand,
  "cloudformation:DescribeStackResourceDrifts":DescribeStackResourceDriftsCommand,
  'cloudformation:DescribeStacks': DescribeStacksCommand, 'cloudformation:GetTemplate': GetTemplateCommand,
  'cloudformation:ListStackResources': ListStackResourcesCommand, 'cloudformation:DescribeType': DescribeTypeCommand,
  'cloudformation:ListExports': ListExportsCommand, 'cloudformation:ListImports': ListImportsCommand,
  'iam:GetRole': GetRoleCommand, 'iam:ListRolePolicies': ListRolePoliciesCommand,
  'iam:GetRolePolicy': GetRolePolicyCommand, 'iam:ListAttachedRolePolicies': ListAttachedRolePoliciesCommand,
  'iam:GetPolicy': GetPolicyCommand, 'iam:GetPolicyVersion': GetPolicyVersionCommand,
  'iam:SimulateCustomPolicy': SimulateCustomPolicyCommand, 'ssm:GetParameters': GetParametersCommand
};
// @implements DI-023
export type Call = (operation:keyof typeof operations,input:Doc)=>Promise<Doc>;
// @implements DI-023
export interface Connection {call:Call; region:string; close?():void}

// @implements DI-023 DI-026 DI-074
export async function connect(region?:string,profile?:string):Promise<Connection> {
  const config = {region,profile,retryMode:'adaptive',maxAttempts:6,
    requestHandler:{httpAgent:{maxSockets:10},httpsAgent:{maxSockets:10}}};
  const clients = {cloudcontrol:new CloudControlClient(config),cloudformation:new CloudFormationClient(config),iam:new IAMClient(config),ssm:new SSMClient(config)};
  return {
    region: await clients.cloudformation.config.region(),
    async call(op, input) {
      const service = op==='cloudformation:GetResource'||op==='cloudformation:ListResources'?'cloudcontrol':op.split(':')[0] as keyof typeof clients;
      const Command = operations[op] as new (data:Doc)=>any;
      const client = clients[service] as {send(command:any):Promise<Doc>};
      try { return await client.send(new Command(input)); }
      catch(error) {
        if(error instanceof Error)error.message=op+': '+error.message;
        throw error;
      }
    },
    close(){ for(const c of Object.values(clients)) c.destroy(); }
  };
}

// @implements DI-024
function policy(text:unknown,source:string) {
  if (typeof text !== 'string') return text;
  return jsonInput(text.trimStart().startsWith('{') ? text : decodeURIComponent(text),source);
}

// @implements DI-088
const denied=(error:unknown)=>error instanceof Error&&['AccessDenied','AccessDeniedException'].includes(error.name);

// @implements DI-088
function missing(error:unknown) {
  return error instanceof Error && ['NoSuchEntity','NoSuchEntityException','TypeNotFoundException'].includes(error.name);
}

// @implements DI-021 DI-024 DI-025 DI-026
export async function capture(plan:Rollout,{call,region}: Connection,drift=false): Promise<Environment> {
  const ops = plan.steps.flat();
  const standalone=drift&&!ops.length;
  const tagTargets=new Set<string>();
  const tagged=new Map<string,string>();
  if(standalone)for(const app of plan.apps??[])for(const {target} of app.uses){
    if(typeof target==='string')tagTargets.add(target);
    else if(!target.path)tagTargets.add(target.stack+'/'+target.id);
  }
  const names = new Set(plan.stackNames??ops.map(o=>o.input.stack));
  const selected=drift?new Set(names):undefined;
  for(const app of plan.apps??[]){
    if(typeof app.runsAs!=='string')names.add(app.runsAs.stack);
    for(const {target} of app.uses)if(typeof target!=='string')names.add(target.stack);
  }
  const sources=new Set(ops.flatMap(op=>Object.values(op.outputs??{}).map(ref=>ref.stack)));
  const roleArns = new Set<string>();
  const resourceRoles=new Set<string>();
  const candidates:{name:string;p:Doc;implicit:boolean}[]=[];
  const relevant=new Set<string>();
  const references = new Set<string>();
  const policyArns = new Set<string>();
  const types = new Set<string>();
  const requested = new Set<string>();
  const resolved = new Map<string,Map<string,string>>();
  const env = environment({region,account:'unknown'});
  function identity(arn?:string) {
    if (!arn?.startsWith('arn:')) return;
    const [,part,,,account] = arn.split(':');
    if (account && env.account === 'unknown') { env.account=account; env.partition=part; }
  }
  async function list(op:keyof typeof operations,input:Doc,field:string) {
    const rows:any[]=[];
    const token = op.startsWith('iam:')?'Marker':'NextToken';
    let next:string|undefined;
    do {
      const page = await call(op, next ? {...input,[token]:next} : input);
      rows.push(...(page[field] ?? []));
      next=page[token];
    } while(next);
    return rows;
  }
  const stackKeys=new Map<string,string>();
  async function readStack(name:string,physical=name) {
    const failed=(op:string,error:unknown)=>{
      if(!standalone)throw error;
      const message=String(error instanceof Error?error.message:error).split(/[\r\n]/)[0];
      (env.stack_errors??={})[name]=message.startsWith('cloudformation:')?message:'cloudformation:'+op+': '+message;
    };
    let desc:Doc;
    try { desc=(await call('cloudformation:DescribeStacks',{StackName:physical})).Stacks[0]; }
    catch(error) {
      if (error instanceof Error && /does not exist/i.test(error.message)) {
        (env.absent_stacks??=[]).push(name);
        return;
      }
      return failed('DescribeStacks',error);
    }
    identity(desc.StackId);
    if(desc.StackStatus==='REVIEW_IN_PROGRESS'){
      (env.absent_stacks??=[]).push(name);
      (env.pending_change_sets??=[]).push(name);
      return;
    }
    if(desc.StackId)stackKeys.set(desc.StackId,name);
    if(physical!==name){
      stackKeys.set(physical.split('/')[1],name);
      if(!plan.stackNames&&desc.RoleARN)roleArns.add(desc.RoleARN);
    }
    if(!names.has(name)){
      env.stacks[name]={template:{Resources:{}},parameters:{},resources:[],tags:{},exports:{},
        outputs:Object.fromEntries((desc.Outputs??[]).map((out:Doc)=>[out.OutputKey,out.OutputValue]))};
      return;
    }
    const [body,items]=await Promise.all([
      call('cloudformation:GetTemplate',{StackName:physical,TemplateStage:'Original'}).catch(e=>failed('GetTemplate',e)),
      list('cloudformation:ListStackResources',{StackName:physical},'StackResourceSummaries').catch(e=>failed('ListStackResources',e))
    ]);
    if(!body||!items)return;
    const current:Stack = {
      capabilities:desc.Capabilities,status:desc.StackStatus,termination_protection:desc.EnableTerminationProtection,
      template:typeof body.TemplateBody==='string'?template(body.TemplateBody,'template of stack '+name):body.TemplateBody,
      parameters:{},resources:items.filter(r=>r.ResourceStatus!=='DELETE_COMPLETE' && r.ResourceStatus!=='DELETE_SKIPPED')
        .map(r=>({logical_id:r.LogicalResourceId,type:r.ResourceType,physical_id:r.PhysicalResourceId})),
      tags:Object.fromEntries((desc.Tags??[]).map((t:Doc)=>[t.Key,t.Value])),
      exports:{},outputs:{},role:desc.RoleARN
    };
    for(const out of desc.Outputs??[]) {
      if(out.ExportName)current.exports[out.ExportName]=out.OutputValue;
      current.outputs![out.OutputKey]=out.OutputValue;
    }
    for(const p of desc.Parameters??[]) {
      current.parameters[p.ParameterKey]=p.ParameterValue;
      if(p.ResolvedValue!==undefined) {
        if(!resolved.has(name))resolved.set(name,new Map());
        resolved.get(name)!.set(p.ParameterKey,p.ResolvedValue);
      }
    }
    env.stacks[name]=current;
    await Promise.all(current.resources.map(async r=>{
      if(r.type!==stackType || !r.physical_id)return;
      const key=childKey(name,r.logical_id);
      names.add(key);
      await readStack(key,r.physical_id);
    }));
  }
  async function readExports(rows:Doc[]) {
    await Promise.all(rows.map(async row=>{
      const stack=stackKeys.get(row.ExportingStackId)??row.ExportingStackId?.split('/')[1]??row.ExportingStackId;
      const input={ExportName:row.Name};
      let importers:string[]=[];
      if(!standalone&&names.has(stack)) {
        try { importers=await list('cloudformation:ListImports',input,'Imports'); }
        catch(e) { if (!(e instanceof Error && /not imported by any stack/i.test(e.message))) throw e; }
      }
      env.exports[row.Name]={stack,importers:importers.map(id=>stackKeys.get(id)??id),value:row.Value};
    }));
  }
  if(plan.role)identity(plan.role);
  for(const {input} of ops) identity(input.role);
  const roots=[...new Set([...names,...sources])];
  const [exports]=await Promise.all([list('cloudformation:ListExports',{},'Exports'),
    Promise.all(roots.map(name=>readStack(name)))]);
  // Restore input order after concurrent reads, including nested stacks.
  const ordered:Environment['stacks']={};
  function collect(key:string){
    const stack=env.stacks[key];
    if(!stack||Object.hasOwn(ordered,key))return;
    ordered[key]=stack;
    for(const r of stack.resources)if(r.type===stackType&&r.physical_id)collect(childKey(key,r.logical_id));
  }
  for(const root of roots)collect(root);
  env.stacks=ordered;
  await readExports(exports);
  async function inspect(source:Doc,params:Doc,stack:string,op?:Operation):Promise<import('./model.js').Evaluation|undefined> {
    let expanded:Doc,active;
    try {
      expanded=expandSam(source,params,env,[],stack);
      active=evaluate(expanded,params,env,stack,!op);
      if(op)active=await children(op,env,expanded,active,
        outputs=>evaluate(expanded,params,env,stack,false,{},undefined,undefined,outputs),[],async child=>{
          if(child.error || !('template' in child.input))return;
          if(child.input.role && !uncertain(child.input.role)){
            identity(child.input.role);
            roleArns.add(child.input.role);
          }
          const state=await inspect(child.source,child.input.parameters??{},child.input.stack,child);
          return state && outputValues(state);
        });
    } catch {
      // The step evaluator reports malformed templates against their own stack.
      return;
    }
    const comparePolicies=!op&&selected?.has(stack.split('/',1)[0]);
    for(const [id,r] of Object.entries<Doc>(active.template.Resources)){
      if(comparePolicies&&r.Type==='AWS::IAM::Policy')
        for(const name of policyRoles(r.Properties??{}))if(!uncertain(name))resourceRoles.add(name);
      for(const value of roleReferences(r))references.add(value);
      const p=r.Properties??{};
      const needs=(value:unknown)=>{
        if(typeof value!=='string')return;
        const name=value.split('/').at(-1)!;
        relevant.add(name);
        if(!uncertain(value))resourceRoles.add(name);
      };
      if(r.Type==='AWS::IAM::Role'){
        const name=active.identities.get(id)!.name;
        candidates.push({name,p,implicit:!!r.__implicitRole});
        if(plan.apps?.some(a=>typeof a.runsAs!=='string'&&a.runsAs.stack===stack&&a.runsAs.id===id))needs(name);
      }
      if(plan.apps?.some(a=>typeof a.runsAs!=='string'&&a.runsAs.stack===stack&&a.runsAs.id===id))
        needs(r.Type===functionType?p.Role:r.Type===taskType?p.TaskRoleArn:undefined);
      for(const use of resourceActions(r,env))if(use.action){
        needs(use.role);
        if(standalone)tagTargets.add(use.arn);
      }
      if(standalone&&(Object.keys(env.stacks[stack]?.tags??{}).length||Object.keys(p.Tags??{}).length)){
        if(tagTargets.has(stack+'/'+id))types.add(r.Type);
        const arn=active.identities.get(id)?.arn;
        if(arn&&!uncertain(arn))tagged.set(arn,r.Type);
      }
    }
    if(!standalone)for (const r of Object.values<Doc>(expanded.Resources??{})) {
      if(typeof r?.Type==='string' && r.Type!=='AWS::CDK::Metadata' &&
          !r.Type.startsWith('Custom::') && r.Type!=='AWS::CloudFormation::CustomResource') types.add(r.Type);
    }
    for(const [key,def] of Object.entries<Doc>(source.Parameters??{})) {
      const value=params[key]??def?.Default;
      if(typeof def?.Type==="string" && def.Type.startsWith('AWS::SSM::Parameter::') && typeof value==='string' && !uncertain(value))requested.add(value);
    }
    for(const name of active.ssm)if(!uncertain(name))requested.add(name);
    return active;
  }
  const parameters=new Map<string,Doc>();
  const currentRoles=new Map<string,string|undefined>();
  for(const [name,s] of Object.entries(env.stacks)) {
    if(!names.has(name))continue;
    await inspect(s.template,s.parameters,name);
    currentRoles.set(name,s.role);
    parameters.set(name,s.parameters);
    for(const resource of s.resources)if(resource.type==='AWS::IAM::Role' && resource.physical_id)
      (drift?resourceRoles:references).add(resource.physical_id);
  }
  // Project values for role and parameter discovery only.
  // @implements DI-077
  const outputs=new Map([...sources].map(name=>[name,env.stacks[name]?.outputs]));
  for(const step of plan.steps){
    const next=new Map<string,Record<string,string>|undefined>();
    for(const op of step){
      const {input,source}=op;
      const role=input.role??plan.role??currentRoles.get(input.stack);
      if(role)roleArns.add(role);
      currentRoles.set(input.stack,'delete' in input?undefined:role);
      if('template' in input) {
        const explicit=explicitValues(op,(stack,key)=>outputs.get(stack)?.[key]??unknown);
        const values={...parameters.get(input.stack),...explicit};
        const active=await inspect(source,values,input.stack,op);
        if(sources.has(input.stack))next.set(input.stack,active && outputValues(active));
        parameters.set(input.stack,Object.fromEntries(Object.entries<Doc>(source.Parameters??{})
          .map(([key,def])=>[key,values[key]??def?.Default])));
      } else {
        parameters.delete(input.stack);
        if(sources.has(input.stack))next.set(input.stack,undefined);
      }
    }
    for(const [name,values] of next)outputs.set(name,values);
  }
  const requiredPolicies=new Set<string>();
  async function readRole(arn:string, execution:boolean, required:boolean) {
    const RoleName=arn.split('/').at(-1)!;
    let role:Doc;
    try { role=(await call('iam:GetRole',{RoleName})).Role; }
    catch(e) { if(missing(e))return; throw e; }
    const trust=policy(role.AssumeRolePolicyDocument,'trust policy of role '+RoleName);
    if(!execution) { env.roles[RoleName]={arn:role.Arn,trust,managed_policy_arns:[],policies:[]}; return; }
    const [inline,attached]=await Promise.all([
      list('iam:ListRolePolicies',{RoleName},'PolicyNames'),
      list('iam:ListAttachedRolePolicies',{RoleName},'AttachedPolicies')
    ]);
    const boundary=role.PermissionsBoundary?.PermissionsBoundaryArn;
    for(const arn of [boundary,...attached.map(item=>item.PolicyArn)])if(arn){
      policyArns.add(arn);
      if(required)requiredPolicies.add(arn);
    }
    env.roles[RoleName]={arn:role.Arn,trust,managed_policy_arns:attached.map(p=>p.PolicyArn),boundary_arn:boundary,
      policies:await Promise.all(inline.map(async name=>{
        try {
          const response=await call('iam:GetRolePolicy',{RoleName,PolicyName:name});
          return {name,document:policy(response.PolicyDocument,'policy document of role '+RoleName)};
        } catch(e) {
          if(required||!denied(e)&&!missing(e))throw e;
          return {name,document:null};
        }
      }))};
  }
  async function readPolicies() {
    for(const {runsAs} of plan.apps??[])if(typeof runsAs==='string' &&
      (env.account==='unknown'||runsAs.split(':')[4]===env.account))resourceRoles.add(runsAs.split('/').at(-1)!);
    const execution = new Set([...roleArns].map(a=>a.split("/").at(-1)!));
    const aliases=new Set<string>();
    for(const {name,p,implicit} of candidates)if(relevant.has(name)){
      for(const arn of [...p.ManagedPolicyArns??[],p.PermissionsBoundary]){
        if(typeof arn!=='string')continue;
        if(arn.startsWith('arn:')&&!uncertain(arn))policyArns.add(arn);
        else if(implicit&&arn.startsWith(unknown)&&/^[\w+=,.@-]+$/.test(arn.slice(unknown.length)))aliases.add(arn.slice(unknown.length));
      }
    }
    const allNames = new Set([...execution,...resourceRoles,...[...references].map(a=>a.split("/").at(-1)!)]);
    await Promise.all([...allNames].map(async name=>{
      try{await readRole(name,execution.has(name)||resourceRoles.has(name),execution.has(name));}
      catch(e){
        if(execution.has(name)||!resourceRoles.has(name)||!denied(e)&&!missing(e))throw e;
        // An unreadable role cannot establish a missing role or an allowed action.
        (env.unreadable_roles??=[]).push(name);
      }
    }));
    for(const s of Object.values(env.stacks))for(const r of s.resources)
      if(r.type==='AWS::IAM::Role')r.arn=env.roles[r.physical_id]?.arn;
    const requests=new Map<string,Promise<boolean>>();
    async function readPolicy(PolicyArn:string){
      try {
        const meta=await call('iam:GetPolicy',{PolicyArn});
        const data=await call('iam:GetPolicyVersion',{PolicyArn,VersionId:meta.Policy.DefaultVersionId});
        env.managed_policies[PolicyArn]={document:policy(data.PolicyVersion.Document,'managed policy '+PolicyArn)};
        return true;
      } catch(e) {
        if(missing(e))return false;
        if(denied(e)&&!requiredPolicies.has(PolicyArn))return true;
        throw e;
      }
    }
    function load(arn:string){
      if(!requests.has(arn))requests.set(arn,readPolicy(arn));
      return requests.get(arn)!;
    }
    await Promise.all([...Array.from(policyArns,load),...Array.from(aliases,async alias=>{
      for(const path of ['','service-role/','job-function/'])
        if(await load('arn:'+env.partition+':iam::aws:policy/'+path+alias))break;
    })]);
  }
  async function readSchema(TypeName:string) {
    try {
      const data=await call('cloudformation:DescribeType',{Type:'RESOURCE',TypeName});
      if(data.Schema)env.schemas[TypeName]=typeof data.Schema==='string'?jsonInput(data.Schema,'schema of '+TypeName):data.Schema;
    } catch(e) { if(!missing(e))throw e; }
  }
  // @implements DI-015
  async function readParameters() {
    const keys=[...requested];
    const values=new Map<string,string>();
    const batches=[];
    for(let i=0;i<keys.length;i+=10)batches.push(keys.slice(i,i+10));
    await Promise.all(batches.map(async Names=>{
      const data=await call('ssm:GetParameters',{Names,WithDecryption:false});
      for(const p of data.Parameters??[])for(const name of [p.Name,p.ARN])if(name) {
        env.ssm_parameters.push(name);
        if(p.Type!=='SecureString' && p.Value!==undefined)values.set(name,p.Value);
      }
    }));
    for(const [name,previous] of resolved) {
      const stack=env.stacks[name];
      stack.ssm_equal={};
      for(const [key,value] of previous) {
        const input=stack.parameters[key];
        stack.ssm_equal[key]=values.has(input)?values.get(input)===value:null;
      }
    }
  }
  for(const [arn,type] of tagged)if(tagTargets.has(arn))types.add(type);
  // Limit registry requests independently of IAM and SSM reads.
  const schemaConcurrency=3;
  const pending=types.values();
  async function readSchemas() {
    for(const type of pending)await readSchema(type);
  }
  await Promise.all([readPolicies(),readParameters(),
    ...Array.from({length:Math.min(types.size,schemaConcurrency)},readSchemas)]);
  return env;
}
