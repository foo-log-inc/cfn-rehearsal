import {dataLoss} from './data-loss.js';
import {checkCapabilities, checkExternalNames, checkValues, NameListings} from './preflight.js';
import {schemas} from './generated/schemas.js';
import type {CheckId} from './generated/types.js';
import {checkDrift} from "./drift.js";
import type {DriftArgs,DriftOptions} from "./generated/types.js";
import {isDeepStrictEqual} from 'node:util';
import {children,childKey,stackType,type ChildOutputs} from './nested.js';
import {ApplicationChecks} from './applications.js';
import {createRequire} from 'node:module';
import { constants, closeSync, fstatSync, ftruncateSync, fchmodSync, openSync, writeFileSync } from 'node:fs';
import type { RunArgs, RunOptions, SnapshotArgs, SnapshotOptions, Result, Finding } from './generated/types.js';
import { capture, connect, type Connection } from './aws.js';
import { jsonInput, readInput, readPlan, environment, type Operation } from './plan.js';
import { changes, fieldChanged, projectOutputs, projectParameters } from './changes.js';
import { Ledger, summarizeSteps, type Proposal } from './ledger.js';
import { expandSam } from './sam.js';
import { evaluate, uncertain } from './template.js';
import {automatic,listing} from './names.js';
import { executionFindings, roleStates, stepPermissions, type States } from './execution-role.js';
import { simulator } from './simulation.js';
import type { Doc, Evaluation, Simulate } from './model.js';

// @implements DI-001 DI-069
export type { Plan, Result } from './generated/types.js';

// @implements DI-069
const tool:string=createRequire(import.meta.url)('../package.json').version;

// @implements DI-023
interface Context {region?:string; profile?:string; connection?:Connection}
// @implements DI-003
type Step = Result['steps'][number];
// @implements DI-005
type Row = Step['stacks'][number];
// @implements DI-003
type Entry={proposal:Proposal;row:Row;check?:(regions:Set<string>,states?:States|null)=>Promise<void>};

// @implements DI-091 DI-002 DI-004 DI-007 DI-009 DI-034 DI-076
async function propose(op:Operation, defaultRole:string|undefined, ledger:Ledger, simulate:Simulate,
                       descendants:Entry[],nested?:ReturnType<typeof projectParameters>):Promise<Entry> {
  const {input,source}=op;
  const {stack}=input;
  const {env}=ledger;
  const current=env.stacks[stack];
  const role=input.role??(op.parent?current?.role??defaultRole:defaultRole??current?.role);
  const operation:Row['operation']='delete' in input?'DELETE':current?'UPDATE':'CREATE';
  const findings:Finding[]=[];
  const blank:Evaluation={identities:new Map(),template:{Resources:{}},findings:[],ssm:[],imports:[],exports:{}};
  const proposal:Proposal={stack,parent:op.parent,findings,changes:[],before:blank,after:blank};
  const row:Row={stack,operation,role,verdict:'PASS',changes:[],findings};
  if(!current && operation==='CREATE' && env.pending_change_sets?.includes(stack)){
    findings.push({check:'template',severity:'none',message:'An empty stack awaits change set execution.'});
    env.pending_change_sets=env.pending_change_sets.filter(name=>name!==stack);
  }
  if(ledger.replay && current){
    if(!current.inputOrigins && !current.status)
      findings.push({check:'template',severity:'warning',message:'Snapshot lacks stack status.'});
    if(operation==='DELETE' && current.termination_protection==null)
      findings.push({check:'template',severity:'warning',message:'Snapshot lacks termination protection.'});
  }
  if(op.error || (operation==='DELETE' && !current)){
    if(op.error || !ledger.unknown(stack)){
      const causedByStep=ledger.missing(stack);
      findings.push({check:'template',severity:'error',message:op.error??'Stack does not exist: '+stack,causedByStep});
    }
    proposal.invalid=true;
    return {proposal,row};
  }
  const explicit=ledger.parameters(op,findings);
  const parameters=op.parent?explicit:{...current?.parameters,...explicit};
  const tags=('template' in input?input.tags:undefined)??current?.tags??{};
  let candidates:ReturnType<typeof changes>;
  try {
    const previous=current?.parameters??{};
    const before=proposal.before=current?
      evaluate(expandSam(current.template,previous,env,findings,stack),previous,env,stack,true,{},current.tags):blank;
    before.inputOrigins=current?.inputOrigins;
    const inputOrigins=nested?.origins??ledger.inputOrigins(op,explicit);
    const expanded=operation==='DELETE'?undefined:expandSam(source,parameters,env,findings,stack);
    const nestedChanges=new Set<string>();
    const impacts=nested?.impacts??new Map();
    function render(outputs?:ChildOutputs){
      let after=expanded?evaluate(expanded,parameters,env,stack,false,explicit,tags,undefined,outputs):blank;
      after.inputOrigins=inputOrigins;
      after.impacts=impacts;
      let items=changes(before,after,env,stack,nestedChanges);
      if(expanded && current && items.some(c=>c.change==='replace'||c.change==='create')){
        const operations=new Map(items.map(c=>[c.logicalId,(c.possible??[c]).map(op=>op.change)]));
        after=evaluate(expanded,parameters,env,stack,false,explicit,tags,operations,outputs);
        after.inputOrigins=inputOrigins;
        after.impacts=impacts;
        items=changes(before,after,env,stack,nestedChanges);
      }
      return Object.assign(after,{items});
    }
    const initial=render();
    const after=expanded?await children(op,env,expanded,initial,render,findings,async (child,id,active)=>{
      const prior=env.stacks[child.input.stack];
      if(!('template' in child.input))return;
      child.input.tags={...tags,...child.input.tags};
      child.input.parameters={...child.input.parameters};
      const projection=projectParameters(before,active,active.items,id,child.input.parameters,prior);
      const entry=await propose(child,role,ledger,simulate,descendants,projection);
      for(const key of Object.keys(entry.proposal.next?.outputs??{})){
        const name="Outputs."+key;
        impacts.set(id+"."+name,entry.proposal.after.impacts?.get(name)??"same");
      }
      descendants.push(entry);
      if(!prior || entry.proposal.changes.some(c=>c.change!=='none') ||
         !isDeepStrictEqual(prior.template.Outputs,child.source.Outputs))
        nestedChanges.add(child.input.stack);
      return entry.proposal.next?.outputs;
    }):initial;
    candidates=after.items;
    for(const c of candidates){
      if(c.type!==stackType || c.change!=='delete' || !c.handlers.includes('delete'))continue;
      const key=childKey(stack,c.logicalId);
      if(env.stacks[key])descendants.push(await propose({input:{stack:key,delete:true},parent:stack,
        source:{Resources:{}}},role,ledger,simulate,descendants));
      else findings.push({check:'template',severity:'warning',message:'Missing nested stack state: '+key});
    }
    proposal.after=after;
    findings.push(...after.findings);
    for(const f of before.findings)if((f.message.startsWith('Unsupported')||f.message.startsWith('Undecidable deployed condition:')) &&
      !after.findings.some(other=>other.message===f.message)) findings.push(f);
    if(operation!=='DELETE'){
      const saved:Doc={};
      for(const [key,def] of Object.entries<Doc>(source.Parameters??{}))
        saved[key]=parameters[key]??def?.Default;
      proposal.next={termination_protection:current?current.termination_protection:false,template:source,parameters:saved,inputOrigins,tags,role,
        capabilities:('template' in input?input.capabilities:undefined)??current?.capabilities,
        ...projectOutputs(before,after,candidates,current?.outputs,current?.exports),resources:[]};
    }
  } catch(error) {
    findings.push({check:'template',severity:'error',message:String(error)});
    proposal.invalid=true;
    return {proposal,row};
  }
  if(!role && !candidates.some(c=>c.handlers.length))findings.push({check:"permission",severity:"warning",message:"Cannot determine the execution role."});
  if(findings.some(f=>f.check==="template" && f.severity==="error"))proposal.invalid=true;
  const status=current?.status;
  if(operation==='DELETE' && current?.termination_protection)
    findings.push({check:'template',severity:'error',message:'Termination protection prevents deletion of '+stack+'.'});
  if(status?.endsWith('_IN_PROGRESS'))
    findings.push({check:'template',severity:'warning',message:'Stack operation in progress: '+status+'.'});
  else if(operation==='UPDATE' && status){
    if(['ROLLBACK_COMPLETE','ROLLBACK_FAILED','DELETE_FAILED','UPDATE_ROLLBACK_FAILED','IMPORT_ROLLBACK_FAILED','DELETE_COMPLETE'].includes(status))
      findings.push({check:'template',severity:'error',message:'Cannot update a stack in '+status+'.'});
    else if(status==='CREATE_FAILED' || status==='UPDATE_FAILED')
      findings.push({check:'template',severity:'warning',message:'Updating a stack in '+status+' requires preserving successfully provisioned resources.'});
  }
  const recipientStep=candidates.some(c=>c.change!=='none') && ledger.recipientCause(role);
  if(recipientStep)findings.push({check:'permission',severity:'warning',causedByStep:recipientStep,
    message:'An earlier policy change may affect the execution role.'});
  const cause=input.role || defaultRole?ledger.roleCause(role):ledger.cause(stack,role);
  const localRoles=new Map<string,string>();
  const deploymentGroups={before:new Map<string,Doc|undefined>(),after:new Map<string,Doc|undefined>()};
  for(const key of ['before','after'] as const){
    const side=proposal[key];
    for(const [id,r] of Object.entries<Doc>(side.template.Resources))
      if(r.Type==='AWS::IAM::Role'){
        const {name,arn}=side.identities.get(id)!;
        localRoles.set(name,arn);
      }else if(r.Type==='AWS::CodeDeploy::DeploymentGroup'){
        const groups=deploymentGroups[key];
        const props=r.Properties;
        for(const name of new Set([side.identities.get(id)?.ref,props?.DeploymentGroupName])){
          if(typeof name==='string' && name && (!uncertain(name)||automatic(name)))
            groups.set(name,groups.has(name)?undefined:props);
        }
      }
  }
  proposal.changes=candidates;
  let known:Map<string,typeof candidates[number]>|undefined;
  async function check(regions:Set<string>,states?:States|null){
    findings.push(...executionFindings(env,role,states));
    const results=await Promise.all(candidates.map(async ({possible,textOnly,...base})=>{
      if(possible && base.change==='replace'){
        base.possibleReplacement=true;
        (proposal.possibleReplacements??=new Set()).add(base.logicalId);
      }
      if(possible && base.change==='replace' && proposal.after.uncheckedText?.has(base.logicalId))
        findings.push({check:'template',logicalId:base.logicalId,severity:'warning',
          message:'GetTemplate text loss may hide a replacement. '+base.reason});
      row.changes.push(textOnly?possible![0]:base);
      if(states===null)return [];
      const checks=await Promise.all((possible??[base]).map(change=>stepPermissions(states,{
        env,regions,role:op.parent?(role??""):role,stack,change,simulate,localRoles,deploymentGroups,
        fieldChanged:key=>fieldChanged(proposal.before,proposal.after,
          known??=new Map(candidates.map(c=>[c.logicalId,c])),change.logicalId,key),
        before:proposal.before.template.Resources[change.logicalId],
        after:proposal.after.template.Resources[change.logicalId],
        tags
      })));
      return checks.flat().map(finding=>{
        if(possible && finding.severity==='error')finding.severity='warning';
        if(textOnly && finding.check==='permission' && finding.severity==='warning' && finding.handler==='update')
          finding.message='GetTemplate text loss may hide an update. '+finding.message;
        if(cause && finding.severity!=='none' && finding.check==='permission')finding.causedByStep=cause;
        return finding;
      });
    }));
    findings.push(...results.flat());
  }
  return {proposal,row,check};
}

// @implements DI-019 DI-024 DI-054 DI-082
async function prepare(step:Operation[],role:string|undefined,ledger:Ledger,simulate:Simulate,assumed?:Set<string>){
  return (await Promise.all(step.map(async op=>{
    const descendants:Entry[]=[];
    const parent=await propose(op,role,ledger,simulate,descendants);
    if(assumed && "template" in op.input && checkCapabilities(parent.proposal,descendants.map(d=>d.proposal),op.input.capabilities))
      assumed.add(op.input.stack);
    return [parent,...descendants];
  }))).flat();
}

// @implements DI-005 DI-068 DI-100
function render(result:Result,removals:string[]) {
  const lines=['Region: '+result.region,...result.steps.flatMap(s=>s.stacks.map(r=>r.operation+' '+r.stack)),...result.planErrors];
  for(const edge of result.dependencies??[])lines.push(edge.stack+' requires '+edge.requires+' ('+edge.reason+')');
  for(const row of result.drift??[]){
    const accepted=row.findings.filter(f=>f.check==='drift'&&f.severity==='none'&&f.differences?.length);
    lines.push("Drift "+row.stack+": "+row.verdict+(accepted.length?' ('+accepted.length+' accepted)':''));
    for(const f of row.findings)if(f.check==='drift'&&f.severity==='none')
      lines.push('  info '+(f.differences?.length?f.logicalId+' ':'')+f.message);
    for(const f of row.findings)if(f.severity!=="none")lines.push("  "+[f.severity,f.logicalId,f.message].filter(Boolean).join(" "));
  }
  result.steps.forEach(({stacks,verdict,conditionalOnSteps:deps},i)=>{
    const label=!deps?verdict:deps.length===1?'PASS if step '+deps[0]+' succeeds':'PASS if steps '+deps.join(', ')+' succeed';
    lines.push('Step '+(i+1)+': '+label);
    for(const row of stacks) {
      lines.push('  '+row.stack+': '+row.verdict);
      for(const c of row.changes)lines.push('    '+c.change+' '+c.logicalId+' ('+c.type+')'+(c.reason?' — '+c.reason:''));
      // Each stack row has one execution role. Keep groups local to that row.
      const groups=new Map<string,{index:number,actions:Set<string>}>();
      for(const f of row.findings){
        if(f.severity==='none' && f.decision==='allowed')continue;
        if(f.severity==='none' && f.necessity==='NOT_REQUIRED' && f.handler && f.action){
          const key=f.logicalId+' '+f.handler;
          let group=groups.get(key);
          if(!group){
            group={index:lines.length,actions:new Set()};
            groups.set(key,group);
            lines.push('');
          }
          group.actions.add(f.action);
        }else lines.push('    '+[f.severity==='none'?'info':f.severity,f.logicalId,f.resource,
          f.message,f.causedByStep?'(from step '+f.causedByStep+')':''].filter(Boolean).join(' '));
      }
      for(const [key,{index,actions}] of groups){
        lines[index]='    info '+key+': '+actions.size+(actions.size===1?' permission':' permissions')+
          ' not needed because the associated properties are absent: '+[...actions].join(', ');
      }
    }
  });
  if(result.summary.acceptedDataLoss || result.unusedDataLoss)
    lines.push('Accepted data loss: '+(result.summary.acceptedDataLoss??0));
  for(const entry of result.unusedDataLoss??[])lines.push('Unused accepted data loss: '+entry);
  renderScope(result,lines,removals);
  lines.push(result.verdict+' — errors: '+result.summary.error+', warnings: '+result.summary.warning);
  return lines.map(visible).join('\n')+'\n';
}

// @implements DI-068 DI-092
const visible=(line:string)=>line.replace(/^(\s*)::/u,'$1\\u003a:')
  .replace(/^(\s*)##\[/u,'$1\\u0023#[')
  .replace(/[\p{Cc}\u2028-\u202e\u2066-\u2069]/gu,c=>'\\u'+c.charCodeAt(0).toString(16).padStart(4,'0'));

// @implements DI-070 DI-025
function writeResult(path:string,data:unknown){
  const text=JSON.stringify(data,null,2)+'\n';
  let warning:string|undefined;
  const fd=openSync(path,constants.O_WRONLY|constants.O_CREAT,0o600);
  try{
    const stat=fstatSync(fd);
    if(stat.isFile()){
      if(stat.uid===process.geteuid!()){
        try{fchmodSync(fd,0o600);}
        catch{warning=visible('Cannot set mode 0600 on '+path);}
      }
      ftruncateSync(fd);
    }
    writeFileSync(fd,text);
    return warning;
  }finally{closeSync(fd);}
}
// @implements DI-070 DI-092
const failure=(error:unknown)=>({exitCode:1 as const,stderr:visible(String(error).split('\n')[0])});

// @implements DI-083
export async function drift(args:DriftArgs,options:DriftOptions,context:Context={}) {
  if(!args.plan&&!options.stack?.length)return {exitCode:2 as const,stderr:"Specify a plan or --stack."};
  const plan=args.plan?readPlan(args,{},true,options.stack):{steps:[],stackNames:options.stack,errors:[]};
  return execute(plan,{json:options.json,drift:true},context,true);
}

// @implements DI-001 DI-003 DI-005 DI-023 DI-026 DI-069 DI-070 DI-071 DI-075
export async function run(args:RunArgs,options:RunOptions,context:Context={}) {
  if(options.drift&&options.snapshot)return {exitCode:2 as const,stderr:"Cannot combine --snapshot and --drift."};
  return execute(readPlan(args,options),options,context,false);
}

// @implements DI-070 DI-092
async function execute(plan:ReturnType<typeof readPlan>,options:RunOptions,context:Context,standalone:boolean){
  const start=performance.now();
  const result:Result={tool,inputs:plan.planHash?{plan:plan.planHash}:{},region:context.region??context.connection?.region??'',durationMs:0,planErrors:plan.errors,
    dependencies:plan.dependencies,steps:[],summary:{error:0,warning:0},verdict:plan.errors.length?'BLOCKED':'PASS'};
  const missing=new Set<CheckId>();
  if(!standalone)result.uncheckedChanges=[];
  let owned:Connection|undefined;
  try {
    if(!plan.errors.length){
      const snapshot=options.snapshot?readInput(options.snapshot):undefined;
      if(snapshot)result.inputs.snapshot=snapshot.hash;
      const stored=snapshot?environment(jsonInput(snapshot.text,options.snapshot!),options.snapshot):undefined;
      if(stored){
        const covered=new Set([...Object.keys(stored.stacks),...stored.absent_stacks??[]]);
        for(const {input,outputs} of plan.steps.flat()){
          for(const name of [input.stack,...Object.values(outputs??{}).map(ref=>ref.stack)])
            if(!covered.has(name))throw Error('Snapshot does not cover plan stack '+name);
        }
      }
      const connection=context.connection??(owned=await connect(stored?.region??context.region,context.profile));
      const env=stored??await capture(plan,connection,options.drift);
      result.region=env.region;
      const simulate=simulator(connection);
      const comparison=options.drift?checkDrift(plan,standalone?env:structuredClone(env),connection.call,simulate,standalone):undefined;
      const rehearse=async()=>{
        if(standalone)return;
        const ledger=new Ledger(env,!!stored);
        const data=dataLoss(plan.acceptedDataLoss,result);
        const uncheckedText=new Set<string>();
        const assumed=new Set<string>();
        const lists=new NameListings();
        const regions=new Map<string,Set<string>>();
        const apps=new ApplicationChecks(ledger.env,plan.apps??[],simulate);
        for(const step of plan.steps){
          const entries=await prepare(step,plan.role,ledger,simulate,assumed);
          const proposals=entries.map(e=>e.proposal);
          const states=roleStates(entries,ledger.env);
          await Promise.all(entries.map(e=>{
            const services=regions.get(e.row.stack)??new Set<string>();
            regions.set(e.row.stack,services);
            return e.check?.(services,states.get(e.row.role!));
          }));
          const settled=ledger.check(proposals);
          await checkExternalNames(ledger,proposals,settled,env.resource_checks??={},stored?undefined:connection.call,lists);
          for(const proposal of proposals)data.check(proposal,result.steps.length+1);
          for(const {stack,after} of proposals)for(const id of after.uncheckedText??[])
            uncheckedText.add(stack+'/'+id+': cannot compare non-ASCII text; GetTemplate returns "?"');
          const stacks=entries.map(e=>e.row);
          result.steps.push({stacks,verdict:'PASS'});
          ledger.apply(proposals,result.steps.length);
          const inventory=apps.step(proposals,stacks);
          checkValues(proposals,result.steps.length,inventory,missing,result.uncheckedChanges!);
        }
        await apps.finish(result);
        if(apps.undeclared)missing.add('applicationPermissions');
        if(assumed.size)missing.add('capabilities');
        if(lists.unchecked.size)missing.add('names');
        data.finish();
        for(const [stack,services] of regions)if(services.size)
          uncheckedText.add(stack+': endpoint region not reviewed for '+[...services].sort().join(', '));
        if(lists.unchecked.size)uncheckedText.add('existing names not checked for '+[...lists.unchecked].sort().join(', '));
        if(assumed.size)uncheckedText.add("capabilities not declared for "+[...assumed].sort().join(", ")+"; assuming the deployment passes the required acknowledgements");
        if(uncheckedText.size)result.unchecked=[...result.unchecked??[],...uncheckedText].sort();
      };
      const [driftResult]=await Promise.all([comparison,rehearse()]);
      summarizeSteps(result);
      if(driftResult){
        result.drift=driftResult.rows;
        const order=new Map(result.drift.map(({stack},i)=>[stack,i]));
        const rank=(entry:string)=>order.get(entry.slice(0,entry.lastIndexOf('/',entry.indexOf(':'))))??order.size;
        result.unchecked=[...new Set([...result.unchecked??[],...driftResult.unchecked])].sort((a,b)=>rank(a)-rank(b));
        for(const row of result.drift)for(const f of row.findings){
          if(f.severity==="none")continue;
          result.summary[f.severity]++;
          const level=f.severity==="error"?"BLOCKED":"INDETERMINATE";
          if(row.verdict!=="BLOCKED")row.verdict=level;
          if(result.verdict!=="BLOCKED")result.verdict=level;
        }
      }
    }
    if(!standalone){
      if(!options.drift)missing.add('drift');
      result.checked=[];
      result.notChecked=[];
      for(const id of schemas.CheckId.enum){
        const skipped=plan.errors.length || missing.has(id) || Object.hasOwn(outside,id);
        (skipped?result.notChecked:result.checked).push(id);
      }
    }
    const hashes=new Map<string,string|string[]>();
    for(const op of plan.steps.flat())for(const [path,hash] of op.hashes??[]){
      const prior=hashes.get(path);
      hashes.set(path,prior?[prior,hash].flat():hash);
    }
    if(hashes.size)result.inputs.templates=Object.fromEntries(hashes);
    result.durationMs=Math.round(performance.now()-start);
    const removals=standalone?[]:summarizeChanges(result);
    const warning=options.json?writeResult(options.json,result):undefined;
    const stderr=[...plan.errors.slice(0,1).map(visible),warning].filter(Boolean).join('\n');
    return {exitCode:result.verdict==='PASS'?0 as const:1 as const,result,stdout:render(result,removals),
      ...(stderr?{stderr}:{})};
  } catch(error){return failure(error);}
  finally {owned?.close?.();}
}

// @implements DI-024 DI-025 DI-070
export async function snapshot(args:SnapshotArgs,options:SnapshotOptions,context:Context={}) {
  const plan=readPlan(args,{});
  if(plan.errors.length)return failure(plan.errors[0]);
  let owned:Connection|undefined;
  try {
    const connection=context.connection??(owned=await connect(context.region,context.profile));
    const data=await capture(plan,connection);
    if(Object.keys(data.schemas).some(type=>listing(type)||data.schemas[type].primaryIdentifier?.length)){
      const ledger=new Ledger(structuredClone(data));
      const lists=new NameListings();
      const simulate=simulator(connection);
      for(const [i,step] of plan.steps.entries()){
        const proposals=(await prepare(step,plan.role,ledger,simulate)).map(e=>e.proposal);
        const settled=ledger.check(proposals);
        await checkExternalNames(ledger,proposals,settled,data.resource_checks??={},connection.call,lists);
        ledger.apply(proposals,i+1);
      }
    }
    const stderr=writeResult(options.out,data);
    return {exitCode:0 as const,...(stderr?{stderr}:{})};
  } catch(error){return failure(error);}
  finally {owned?.close?.();}
}

// @implements DI-096
const outside={
  otherServiceValueRules:'Other service value rules',serviceQuotas:'service quotas',
  organizationPolicies:'organization policies (SCPs/RCPs)',resourcePolicies:'resource policies',
  customResourceLogic:'custom resource logic'
} satisfies Partial<Record<CheckId,string>>;

// @implements DI-096
function renderScope(result:Result,lines:string[],removals:string[]){
  const text=new Map<string,string[]>(),values=new Map<string,string[]>();
  const add=(groups:Map<string,string[]>,stack:string,name:string)=>{
    const names=groups.get(stack);
    if(names)names.push(name);
    else groups.set(stack,[name]);
  };
  const sample=(names:string[])=>names.slice(0,5).join(', ')+(names.length>5?', +'+(names.length-5):'');
  for(const notice of result.unchecked??[]){
    const match=notice.match(/^(.+)\/([^/]+): cannot compare non-ASCII text;/);
    if(match)add(text,match[1],match[2]);
    else lines.push('Unchecked: '+notice);
  }
  for(const [stack,names] of text)
    lines.push('Unchecked: '+stack+': cannot compare non-ASCII text; GetTemplate returns "?" ('+names.length+': '+sample(names)+')');
  if(!result.checked)return;
  for(const {stack,logicalId,properties} of result.uncheckedChanges!){
    if(properties)for(const key of properties)add(values,stack,logicalId+'.'+key);
    else add(values,stack,logicalId);
  }
  for(const [stack,names] of values)lines.push('Unchecked values '+stack+': '+sample(names));
  lines.push(...removals);
  lines.push('Checked: '+(result.checked.join(', ')||'none'));
  lines.push('Not checked: '+(result.notChecked!.filter(id=>!Object.hasOwn(outside,id)).join(', ')||'see below'));
  lines.push('  '+Object.values(outside).join(', '));
}

// @implements DI-100
function summarizeChanges(result:Result){
  const labels={replacements:'Replacements',possibleReplacements:'Possible replacements',
    deletions:'Deletions',retained:'Removed from stack, retained'};
  const counts={replacements:0,possibleReplacements:0,deletions:0,retained:0};
  const names:Record<keyof typeof labels,string[]>={replacements:[],possibleReplacements:[],deletions:[],retained:[]};
  for(const {stacks} of result.steps)for(const {stack,changes} of stacks)for(const c of changes){
    if(c.change!=='delete' && c.change!=='replace')continue;
    const id=c.change==='delete'
      ? c.oldPolicy==='Retain'||c.oldPolicy==='RetainExceptOnCreate'?'retained':'deletions'
      : c.possibleReplacement?'possibleReplacements':'replacements';
    if(++counts[id]>5)continue;
    let name=stack+'/'+c.logicalId;
    if(c.change==='replace' && c.reason?.startsWith('Change at ')){
      const fields=c.reason.slice(10).split(', ');
      name+=' ('+fields.slice(0,5).map(p=>p.replace(/^\/properties\//,'').replaceAll('/','.')).join(', ')+
        (fields.length>5?', +'+(fields.length-5):'')+')';
    }
    names[id].push(name);
  }
  Object.assign(result.summary,counts);
  const lines:string[]=[];
  for(const id of Object.keys(labels) as (keyof typeof labels)[]){
    const n=counts[id];
    if(n)lines.push(labels[id]+' ('+n+'): '+names[id].join(', ')+(n>5?', +'+(n-5):''));
  }
  return lines;
}
