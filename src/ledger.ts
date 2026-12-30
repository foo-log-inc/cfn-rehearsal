import type { Change, Finding, Result, Verdict } from './generated/types.js';
import type { Doc, Environment, Evaluation, Stack, Role } from './model.js';
import { apiChildKey, automatic, collisionName, declaredName, displayName, nameKey, observedName, physicalName, overlaps, type Identity } from './names.js';
import { exportChange } from './changes.js';
import type { Operation } from './plan.js';
import { expandSam } from './sam.js';
import { evaluate, uncertain, unknown } from './template.js';

// @implements DI-077
export function outputValues(evaluation:Evaluation):Record<string,string> {
  return Object.fromEntries(Object.entries<Doc>(evaluation.template.Outputs??{})
    .map(([key,out])=>[key,out.Value==null?unknown:String(out.Value)]));
}

// @implements DI-007
export function explicitValues(op:Operation, lookup:(stack:string,key:string)=>string):Doc {
  const values={...('template' in op.input?op.input.parameters:{})};
  for(const [parameter,{stack,key}] of Object.entries(op.outputs??{}))
    values[parameter]=lookup(stack,key);
  return values;
}

// @implements DI-006
export type Proposal = {
  parent?:string;
  stack: string;
  before: Evaluation;
  after: Evaluation;
  changes: ReturnType<typeof import("./changes.js").changes>;
  next?: Stack;
  findings: Finding[];
  invalid?: boolean;
  possibleReplacements?: Set<string>;
};
// @implements DI-006
type Report = (message:string, key:string, check?: Finding['check'], uncertain?:boolean)=>void;
// @implements DI-015
const ssmKey=(name:string)=>name.replace(/^arn:[^:]+:ssm:[^:]+:[^:]+:parameter\//,'').replace(/^\//,'');
// A missing output already produces an error and cannot establish a physical name.
// @implements DI-077
const missingOutput=unknown+'\u0003';
// @implements DI-034
const roleKey = (name:string)=>'role:'+name.toLowerCase();
// @implements DI-068
const short = (name:string)=>name.split('/').at(-1)!;
// @implements DI-034
export function roleName(value:string){return short(value).toLowerCase();}
// @implements DI-030
function namesOf(env:Environment,children:Set<string>) {
  const names = new Map<string,string>();
  for(const [stack,state] of Object.entries(env.stacks)) {
    let active:Doc={};
    if(state.resources.length && state.template){
      try {
        const expanded=expandSam(state.template,state.parameters,env,[],stack);
        active=evaluate(expanded,state.parameters,env,stack,true).template.Resources;
      } catch {
        // Stack evaluation reports malformed deployments. Keep physical IDs for independent checks.
      }
    }
    for(const r of state.resources){
      const source=active[r.logical_id];
      if(r.type==="AWS::ApiGateway::Resource" && source?.Properties?.RestApiId && r.physical_id)
        children.add(apiChildKey(source.Properties.RestApiId,r.physical_id));
      const claim=source && collisionName(source,env.schemas[r.type]);
      if(claim?.tentative)continue;
      const id=r.physical_id;
      const name=observedName(claim?.name,physicalName(r.type,id));
      if(name)names.set(nameKey(r.type,name),stack);
    }
  }
  for(const key of Object.keys(env.roles))names.set(nameKey('AWS::IAM::Role',key),'existing role');
  for(const key of Object.keys(env.managed_policies))names.set(nameKey('AWS::IAM::ManagedPolicy',short(key)),'existing policy');
  for(const key of env.ssm_parameters)names.set(nameKey('AWS::SSM::Parameter',key),'existing parameter');
  return names;
}

// @implements DI-030
export function policyRoles(props:Doc):string[]{
  return [props.Roles??props.RoleName??[]].flat().filter(target=>typeof target==='string');
}

// @implements DI-034
export function roleReferences(resource: Doc):string[] {
  const p=resource.Properties??{};
  const fields = ['Role','RoleArn','RoleARN','ExecutionRoleArn','ServiceRoleArn','TaskRoleArn','Roles','ServiceRole'];
  if(resource.Type==='AWS::IAM::RolePolicy')fields.push('RoleName');
  const targets = [...(Array.isArray(p.Targets)?p.Targets:[]),p.Target];
  return [...new Set([...fields.flatMap(k=>[p[k]].flat()),...targets.map(t=>t?.RoleArn)].filter(v=>typeof v==='string' && !uncertain(v)))];
}

// @implements DI-003 DI-004 DI-006 DI-019 DI-020 DI-021 DI-022 DI-034
export class Ledger {
  private names: Map<string,string>;
  private apiChildren=new Set<string>();
  private uncertainNames=new Set<string>();
  private uncertainRecipients=new Map<string,number>();
  private causes = new Map<string,number>();
  private unknownExports=new Map<string,number>();
  private incomplete = new Map<string,number>();
  private roleIndex = new Map<string,string>();
  // @implements DI-006
  constructor(readonly env: Environment, readonly replay=false) {
    this.names=namesOf(env,this.apiChildren);
    for(const key of this.names.keys())if(uncertain(key))this.uncertainNames.add(key);
    for(const name of Object.keys(env.roles))this.roleIndex.set(name.toLowerCase(),name);
  }
  // @implements DI-077
  parameters(op:Operation,findings:Finding[]) {
    return explicitValues(op,(stack,key)=>{
      const prior=this.incomplete.get(stack);
      const state=this.env.stacks[stack];
      const outputs=state?.outputs;
      const value=outputs && Object.hasOwn(outputs,key)?outputs[key]:undefined;
      const path=stack+'/'+key;
      if(prior || value==null || state?.undecidedOutputs?.has(key)){
        const missing=!prior && value==null;
        findings.push({check:'reference',severity:missing?'error':'warning',
          message:(missing?'Missing output ':'Unresolved output ')+path,
          causedByStep:prior??this.causes.get('output:'+path)??this.missing(stack)});
        return missing?missingOutput:unknown;
      }
      return value;
    });
  }
  // Keep provenance separate from the value passed to intrinsics and handlers.
  // @implements DI-077
  inputOrigins(op:Operation,explicit:Doc) {
    const previous=this.env.stacks[op.input.stack]?.inputOrigins;
    const origins=new Map<string,string>();
    for(const id of Object.keys(op.source?.Parameters??{})){
      if(!Object.hasOwn(explicit,id)){
        const inherited=previous?.get(id);
        if(inherited)origins.set(id,inherited);
        continue;
      }
      const output=op.outputs?.[id];
      if(output && uncertain(explicit[id])){
        const path=output.stack+'/'+output.key;
        origins.set(id,path+'/'+(this.causes.get('output:'+path)??0));
      }
    }
    return origins;
  }
  // @implements DI-082
  private retainChild(path:string,step:number){
    const owner=(stack:string)=>stack===path || stack.startsWith(path+'/')?'Retain('+step+'):'+stack:stack;
    for(const stack of Object.keys(this.env.stacks)){
      if(owner(stack)===stack)continue;
      delete this.env.stacks[stack];
      this.causes.set('stack:'+stack,step);
    }
    for(const [key,stack] of this.names)if(owner(stack)!==stack)this.names.set(key,owner(stack));
    for(const entry of Object.values(this.env.exports)){
      entry.stack=owner(entry.stack);
      entry.importers=entry.importers.map(owner);
    }
  }
  // @implements DI-030
  recipientCause(arn?:string){
    if(!arn)return;
    const name=roleName(arn);
    let cause:number|undefined;
    for(const [target,step] of this.uncertainRecipients)
      if(overlaps(target,name))cause=Math.max(cause??0,step);
    return cause;
  }
  // @implements DI-034
  roleCause(arn?:string) {
    if(!arn)return;
    const key=roleName(arn);
    const role=this.env.roles[this.roleIndex.get(key)??short(arn)];
    const causes=[this.causes.get(roleKey(key)),...(role?.managed_policy_arns??[]).map(a=>this.causes.get(a)),
      this.causes.get(role?.boundary_arn??'')].filter((v):v is number=>v!==undefined);
    return causes.length?Math.max(...causes):undefined;
  }
  // Collect all claims before committing any of the proposed changes.
  // @implements DI-019 DI-020 DI-021
  check(proposals:Proposal[]) {
    const root=(stack:string)=>stack.split('/',1)[0];
    const familyRoles=new Map<string,Set<string>>();
    for(const {stack,after,invalid} of proposals){
      if(invalid)continue;
      const key=root(stack);
      const roles=familyRoles.get(key)??new Set<string>();
      for(const [id,r] of Object.entries<Doc>(after.template.Resources))
        if(r.Type==='AWS::IAM::Role')roles.add(after.identities.get(id)!.name.toLowerCase());
      familyRoles.set(key,roles);
    }
    const settled=new Set<string>();
    const claims=new Map<string,{proposal:Proposal;possible:boolean}[]>();
    const partial=new Map<string,Proposal>();
    const warned=new Set<Proposal>();
    const warn=(p:Proposal,type:string,key:string)=>{
      if(warned.has(p))return;
      warned.add(p);
      p.findings.push({check:'name',severity:'warning',message:'A proposed '+type+' name may already be in use.',
        causedByStep:this.causes.get(key)});
    };
    for (const proposal of proposals) {
      const {stack,before,after,changes,findings}=proposal;
      const report:Report=(message,key,check='reference',unknown=false)=>{
        const cause=this.causes.get(key);
        findings.push({check,message,severity:unknown?'warning':'error',...(cause?{causedByStep:cause}:{})});
      };
      const prior=this.incomplete.get(stack);
      if(prior)findings.push({check:'template',severity:'warning',message:'Earlier stack state is unknown',causedByStep:prior});
      if(proposal.invalid)continue;
      const claim=(key:string,label:string,owner?:string,possible=false)=>{
        if(owner || this.causes.has(key))settled.add(key);
        if(owner)report(displayName(label)+' already in use by '+owner,key,'name',possible);
        const peers=claims.get(key)??[];
        peers.push({proposal,possible});
        claims.set(key,peers);
      };
      const localRoles=familyRoles.get(root(stack))!;
      const localParameters=new Set(Object.values<Doc>(after.template.Resources)
        .filter(r=>r.Type==='AWS::SSM::Parameter').map(declaredName));
      for (const change of changes) {
        const resource=after.template.Resources[change.logicalId];
        if(!resource)continue;
        const identity=collisionName(resource,this.env.schemas[resource.Type]);
        const name=identity?.name;
        if(name && !name.includes(missingOutput) && (change.change==='create'||change.change==='replace')) {
          const key=nameKey(resource.Type,name);
          const prefix=nameKey(resource.Type,'');
          const old=before.template.Resources[change.logicalId];
          const previous=old && collisionName(old,this.env.schemas[old.Type]);
          const reused=previous && nameKey(old.Type,previous.name)===key;
          if(identity.tentative){
            const scope=resource.Type==='AWS::Lambda::Alias'?'FunctionName':resource.Type==='AWS::ECS::Service'?'Cluster':undefined;
            if(!uncertain(name) && reused && (!scope || old.Properties[scope]===resource.Properties[scope]))
              report(name+' may still be in use by '+stack,key,'name',true);
          }else {
            const unresolved=uncertain(name);
            if(!unresolved)claim(key,name,reused?stack:this.names.get(key),proposal.possibleReplacements?.has(change.logicalId));
            for(const candidate of unresolved?this.names.keys():this.uncertainNames){
              if(candidate.startsWith(prefix) && overlaps(key,candidate,this.apiChildren)){
                warn(proposal,resource.Type,candidate);
                break;
              }
            }
            if(unresolved){
              if(reused && !automatic(name))warn(proposal,resource.Type,key);
              for(const [candidate,peers] of claims){
                if(!candidate.startsWith(prefix) || !overlaps(key,candidate,this.apiChildren))continue;
                warn(proposal,resource.Type,candidate);
                for(const peer of peers)warn(peer.proposal,resource.Type,key);
              }
            }
            for(const [candidate,peer] of partial){
              if(!candidate.startsWith(prefix) || !overlaps(key,candidate,this.apiChildren))continue;
              warn(proposal,resource.Type,candidate);
              warn(peer,resource.Type,key);
            }
            // Equal partial claims already warned each other. Keep one representative.
            if(unresolved)partial.set(key,proposal);
          }
        }
        for(const ref of roleReferences(resource)){
          const key=roleName(ref);
          const known=this.env.roles[this.roleIndex.get(key)??short(ref)];
          if(this.env.unreadable_roles?.some(n=>n.toLowerCase()===key))continue;
          if(!localRoles.has(key) && (!known || (ref.startsWith('arn:') && known.arn!==ref)))
            report('Missing role '+ref,roleKey(key));
        }
      }
      for(const name of after.ssm) {
        const parameter=ssmKey(name);
        if(!this.env.ssm_parameters.some(k=>ssmKey(k)===parameter) &&
            (after.ssmInputs?.has(name)||!localParameters.has(name)))
          report(uncertain(name)?'Unresolved SSM parameter key':'Missing parameter '+name,'ssm:'+parameter,'reference',uncertain(name));
      }
      for(const name of after.imports) {
        const prior=this.unknownExports.get(name);
        if(prior)
          findings.push({check:'reference',severity:'warning',message:'Unresolved export '+name,
            causedByStep:prior});
        else if(!Object.hasOwn(this.env.exports,name)){
          const sibling=proposal.parent && proposals.some(p=>p!==proposal && p.parent===proposal.parent && Object.hasOwn(p.after.exports,name));
          report((sibling?'Unresolved sibling export ':'Missing export ')+name,'export:'+name,'reference',!!sibling);
        }
      }
      for(const name of Object.keys(after.exports)){
        const owner=this.env.exports[name]?.stack;
        claim('export:'+name,'Export '+name,owner!==stack?owner:undefined);
      }
      for(const name of Object.keys({...before.exports,...this.env.stacks[stack]?.exports})) {
        const source=this.env.exports[name];
        const users=source?.importers.filter(s=>s!==stack)??[];
        if(!users.length)continue;
        const difference=exportChange(name,before,after,changes);
        if(difference!=='same')report('Export '+name+' is imported by '+users.join(', '),'import:'+name,'reference',difference==='unknown');
      }
    }
    for(const [key,peers] of claims){
      if(peers.length<2)continue;
      settled.add(key);
      const certain=peers.filter(p=>!p.possible).length;
      for(const {proposal,possible} of peers)proposal.findings.push({
        check:'name',severity:possible || certain<2?'warning':'error',message:displayName(key)+' claimed more than once in this step'});
    }
    return settled;
  }

  // Replay deployed IAM resources in one batch, with roles before attachments.
  // @implements DI-035
  loadRoles(current:Map<string,Evaluation>){
    for(const roles of [true,false])for(const [stack,active] of current){
      for(const [id,r] of Object.entries<Doc>(active.template.Resources)){
        if(roles?r.Type==="AWS::IAM::Role":/^AWS::IAM::(ManagedPolicy|RolePolicy|Policy)$/.test(r.Type))
          this.resource(stack,active.identities.get(id)!,r,0,true);
      }
    }
  }

  // @implements DI-006
  apply(proposals:Proposal[],step:number) {
    const written=new Set<string>();
    const additions: Array<() => void>=[];
    const attachments: Array<() => void>=[];
    const membership: Array<() => void>=[];
    for(const p of proposals) {
      const {stack,changes,before,after,next}=p;
      if(p.invalid){
        this.incomplete.set(stack,step);
        for(const name of Object.keys({...this.env.stacks[stack]?.exports,...before.exports,...after.exports})){
          this.unknownExports.set(name,step);
          if(this.env.exports[name])this.env.exports[name].value=unknown;
        }
        continue;
      }
      const previous=this.env.stacks[stack];
      for(const change of changes){
        if(change.change==='none' || change.change==='invalid')continue;
        const id=change.logicalId;
        const old=before.template.Resources[id], fresh=after.template.Resources[id];
        if(change.type==='AWS::SSM::Parameter'){
          for(const side of [before,after]){
            const identity=side.identities.get(id);
            if(identity)written.add(ssmKey(identity.name));
          }
        }
        if(change.type==='AWS::CloudFormation::Stack' && change.change==='delete' && !change.handlers.includes('delete'))
          this.retainChild(stack+'/'+id,step);
        if(old && (change.change==='update'||change.handlers.includes('delete')))
          this.resource(stack,before.identities.get(id)!,old,step,false,change.change==='update'?fresh:undefined);
        if(fresh){
          const queue=/^AWS::IAM::(ManagedPolicy|RolePolicy|Policy)$/.test(fresh.Type)?attachments:additions;
          queue.push(()=>this.resource(stack,after.identities.get(id)!,fresh,step,true));
        }
      }
      for(const key of Object.keys({...previous?.outputs,...next?.outputs})){
        if(previous?.outputs?.[key]!==next?.outputs?.[key] || next?.changedUnknownOutputs?.has(key))
          this.causes.set('output:'+stack+'/'+key,step);
      }
      if(next){
        this.causes.delete('stack:'+stack);
        for(const [id,def] of Object.entries<Doc>(next.template.Parameters??{})){
          if(String(def.Type).startsWith('AWS::SSM::Parameter::Value') && typeof next.parameters[id]==='string' &&
              this.env.ssm_parameters.some(name=>ssmKey(name)===ssmKey(next.parameters[id])))
            (next.ssm_equal??={})[id]=true;
        }
        next.resources=Object.entries<Doc>(after.template.Resources).map(([logical_id,r])=>{
          const {ref,arn}=after.identities.get(logical_id)!;
          return {logical_id,type:r.Type,physical_id:ref,arn};
        });
        if(next.role && previous?.role!==next.role)this.causes.set('stackRole:'+stack,step);
        this.env.stacks[stack]=next;
      } else {
        delete this.env.stacks[stack];
        this.causes.set('stack:'+stack,step);
      }
      for(const key of Object.keys({...before.exports,...previous?.exports})) {
        if(!Object.hasOwn(after.exports,key)) {
          delete this.env.exports[key];
          this.causes.set('export:'+key,step);
        }
      }
      for(const [name,value] of Object.entries(next?.exports??{})){
        const ambiguous=after.ambiguousExports?.has(name);
        if(ambiguous)this.unknownExports.set(name,step);
        else this.unknownExports.delete(name);
        this.env.exports[name]={value:ambiguous?unknown:value,stack,importers:this.env.exports[name]?.importers??[]};
        this.causes.set('export:'+name,step);
      }
      membership.push(()=>{
        for(const name of before.imports){
          const entry=this.env.exports[name];
          if(entry && !after.imports.includes(name))entry.importers=entry.importers.filter(s=>s!==stack);
        }
        for(const name of after.imports){
          const entry=this.env.exports[name];
          if(entry && !entry.importers.includes(stack)){
            entry.importers.push(stack);
            this.causes.set('import:'+name,step);
          }
        }
      });
    }
    // Policies can precede their target roles in the template.
    for(const update of membership)update();
    for(const add of additions)add();
    for(const attach of attachments)attach();
    if(written.size)for(const {next,invalid} of proposals){
      if(!next || invalid)continue;
      for(const [id,def] of Object.entries<Doc>(next.template.Parameters??{})){
        const value=next.parameters[id]??def.Default;
        if(String(def.Type).startsWith('AWS::SSM::Parameter::Value') && typeof value==='string' && written.has(ssmKey(value)))
          (next.ssm_equal??={})[id]=null;
      }
    }
  }
  // @implements DI-034
  cause(stack:string,arn?:string){return this.roleCause(arn)??this.causes.get('stackRole:'+stack);}
  // @implements DI-004
  unknown(stack:string){return this.incomplete.has(stack);}
  // @implements DI-006
  missing(stack:string){return this.causes.get('stack:'+stack);}

  // @implements DI-015
  private refreshParameter(name:string,before?:unknown,after?:unknown){
    for(const state of Object.values(this.env.stacks)){
      for(const [id,parameter] of Object.entries<Doc>(state.template.Parameters??{})){
        const value=state.parameters[id]??parameter.Default;
        if(!String(parameter.Type).startsWith('AWS::SSM::Parameter::Value') ||
           typeof value!=='string' || ssmKey(value)!==name)continue;
        const comparisons=state.ssm_equal??={};
        if(before===after && before!=null && !uncertain(before))continue;
        comparisons[id]=comparisons[id]===true && before!=null && after!=null && !uncertain([before,after])
          ? String(before)===String(after):null;
      }
    }
  }

  // @implements DI-006
  private resource(stack:string,{name,arn}:Identity,r:Doc,step:number,add:boolean,updated?:Doc){
    const identity=collisionName(r,this.env.schemas[r.Type]);
    const key=nameKey(r.Type,observedName(identity?.name,name));
    if(!key.includes(missingOutput) && !identity?.tentative){
      if(identity && uncertain(key)){
        if(add)this.uncertainNames.add(key); else this.uncertainNames.delete(key);
      }
      if(add)this.names.set(key,stack); else this.names.delete(key);
      this.causes.set(key,step);
    }
    const props=r.Properties??{};
    if(r.Type==='AWS::SSM::Parameter'){
      const key=ssmKey(name);
      if(updated && declaredName(updated)===name){
        this.refreshParameter(key,props.Value,updated.Properties?.Value);
      }else{
        this.env.ssm_parameters=this.env.ssm_parameters.filter(k=>ssmKey(k)!==key);
        if(add)this.env.ssm_parameters.push(name);
        if(!add || this.causes.get('ssm:'+key)!==step)this.refreshParameter(key);
      }
      this.causes.set('ssm:'+key,step);
    }
    if(r.Type==='AWS::IAM::Role'){
      if(add){
        const role:Role={arn,trust:props.AssumeRolePolicyDocument,boundary_arn:props.PermissionsBoundary,
          policies:(props.Policies??[]).map((v:Doc)=>({name:v.PolicyName,document:v.PolicyDocument})),
          managed_policy_arns:props.ManagedPolicyArns??[]};
        const existing=this.env.roles[name];
        if(existing && existing.arn===role.arn){
          role.policies.push(...existing.policies.filter(p=>!role.policies.some(q=>q.name===p.name)));
          role.managed_policy_arns=[...new Set([...role.managed_policy_arns,...existing.managed_policy_arns])];
        }
        this.env.roles[name]=role;
        this.roleIndex.set(name.toLowerCase(),name);
      }else if(updated && this.env.roles[name]){
        const role=this.env.roles[name];
        role.policies=role.policies.filter(p=>!props.Policies?.some((q:Doc)=>q.PolicyName===p.name));
        role.managed_policy_arns=role.managed_policy_arns.filter(a=>!props.ManagedPolicyArns?.includes(a));
      }else {
        delete this.env.roles[name];
        this.roleIndex.delete(name.toLowerCase());
      }
      this.causes.set(roleKey(name),step);
    }
    const managed=r.Type==='AWS::IAM::ManagedPolicy';
    if(managed || r.Type==='AWS::IAM::Policy'||r.Type==='AWS::IAM::RolePolicy'){
      if(managed){
        if(add)this.env.managed_policies[arn]={document:props.PolicyDocument};
        else delete this.env.managed_policies[arn];
        this.causes.set(arn,step);
      }
      for(const target of policyRoles(props)){
        if(uncertain(target) && !target.includes(missingOutput) && !automatic(target))
          this.uncertainRecipients.set(target.toLowerCase(),step);
        const role=this.env.roles[target];
        if(!role)continue;
        if(managed){
          role.managed_policy_arns=role.managed_policy_arns.filter(a=>a!==arn);
          if(add)role.managed_policy_arns.push(arn);
        }else{
          role.policies=role.policies.filter(p=>p.name!==props.PolicyName);
          if(add)role.policies.push({name:props.PolicyName,document:props.PolicyDocument});
        }
        this.causes.set(roleKey(target),step);
      }
    }
  }
}

// @implements DI-005 DI-092
export function summarizeSteps(result:Result){
  const prior:number[]=[];
  for(const [i,step] of result.steps.entries()){
    const {stacks}=step;
    let verdict:Verdict='PASS';
    for(const row of stacks)for(const f of row.findings){
      if(f.severity==='none')continue;
      result.summary[f.severity]++;
      const level=f.severity==='error'?'BLOCKED':'INDETERMINATE';
      if(row.verdict!=='BLOCKED')row.verdict=level;
      if(verdict!=='BLOCKED')verdict=level;
    }
    if(verdict==='PASS'&&prior.length){
      step.verdict='CONDITIONAL_PASS';
      step.conditionalOnSteps=[...prior];
    }else step.verdict=verdict;
    if(verdict!=='PASS'){
      prior.push(i+1);
      if(result.verdict!=='BLOCKED')result.verdict=verdict;
    }
  }
}
