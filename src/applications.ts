import type {Doc,Environment,Evaluation,Simulate} from './model.js';
import type {Finding,Result} from './generated/types.js';
import type {Proposal} from './ledger.js';
import {keyOf,type Application} from './declarations.js';
import {expandSam} from './sam.js';
import {evaluate,list,uncertain} from './template.js';
import {iamPattern,roleChecks} from './permissions.js';
import {resourceActions,functionType,taskType} from './resource-actions.js';

// https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html
// @implements DI-078
const objectAction=(action:string)=>/^s3:.*(object|multipart)/i.test(action)&&!/bucket/i.test(action);
// @implements DI-080
type Item={stack:string;id:string;resource:Doc;arn:string;ref:string;tags:Record<string,string>};
// @implements DI-080
type Rows=Pick<NonNullable<Result['drift']>[number],'stack'|'findings'>[];
// @implements DI-080
type Pending={origin:string;row:Rows[number];run:()=>Promise<Finding>;key:string;missing?:string};

// @implements DI-081
function trust(doc:Doc|undefined,service:string,item:Item,env:Environment):Finding|undefined{
  const {id:logicalId,arn}=item;
  const source=service==='scheduler.amazonaws.com'?arn.replace(/:schedule\/([^/]+)\/.+$/,':schedule-group/$1'):
    service==='ecs-tasks.amazonaws.com'?'arn:'+env.partition+':ecs:'+env.region+':'+env.account+':*':arn;
  const base:Finding={logicalId,check:'permission',severity:'warning',message:'Cannot determine trust for '+service+'.'};
  if(!doc?.Statement)return base;
  let allowed=false;
  for(const s of list(doc.Statement)){
    if(!s?.Principal||!s.Action||s.NotPrincipal||s.NotAction||uncertain(s.Principal)||uncertain(s.Action)||list(s.Action).some(a=>typeof a!=='string'||a.includes('?')||a.includes('*')&&!['*','sts:*'].includes(a)))return base;
    if(!list(s.Action).some(a=>['*','sts:*','sts:assumerole'].includes(String(a).toLowerCase())))continue;
    if(s.Principal!=='*'&&!list(s.Principal.Service).some(p=>p===service||p==='*'||
      service==='states.amazonaws.com'&&p==='states.'+env.region+'.amazonaws.com'))continue;
    if(uncertain(s.Condition)||JSON.stringify(s.Condition)?.includes('${'))return base;
    let matches=true;
    for(const [op,fields] of Object.entries<Doc>(s.Condition??{})){
      if(!['ArnLike','ArnEquals','StringLike','StringEquals'].includes(op))return base;
      for(const [key,raw] of Object.entries(fields)){
        const values=list(raw);
        if(key.toLowerCase()==='aws:sourceaccount')matches&&=values.includes(env.account);
        else if(key.toLowerCase()==='aws:sourcearn'){
          if(!values.some(p=>typeof p==='string'&&(op==='StringEquals'?p===source:iamPattern(p,source))))return base;
        }else return base;
      }
    }
    if(!matches)continue;
    if(s.Effect==='Deny'){allowed=false;break;}
    if(s.Effect==='Allow')allowed=true;
  }
  if(!allowed)return {...base,severity:'error',message:'Role does not trust '+service+'.'};
}

// @implements DI-080 DI-081
export class ApplicationChecks {
  private items=new Map<string,Item>();
  private deleted=new Map<string,number>();
  private created=new Map<string,number[]>();
  private starts=new Map<string,number>();
  private roleState=new Map<string,string>();
  private pending:Pending[][]=[];
  private unchecked=new Set<string>();
  undeclared=false;
  // @implements DI-080
  constructor(private env:Environment,private apps:Application[],private simulate:Simulate,current?:Map<string,Evaluation>){
    for(const [stack,s] of Object.entries(env.stacks)){
      if(current){const active=current.get(stack);if(active)this.update(stack,active,0);continue;}
      try{
        const source=expandSam(s.template,s.parameters,env,[],stack);
        this.update(stack,evaluate(source,s.parameters,env,stack,true,{},s.tags),0);
      }catch{ /* The stack evaluator reports malformed templates. */ }
    }
    this.roleState=this.roles();
  }
  // @implements DI-081
  private roles(){
    const state=new Map<string,string>();
    for(const r of Object.values(this.env.roles)){
      const policies=[...r.managed_policy_arns??[],r.boundary_arn].map(a=>a&&this.env.managed_policies[a]?.document);
      state.set(r.arn,JSON.stringify([r,policies]));
    }
    return state;
  }
  // @implements DI-080
  private update(stack:string,after:Evaluation,step:number,roleChanges?:Set<string>){
    for(const [key,item] of this.items)if(item.stack===stack&&!after.template.Resources[item.id]){
      this.items.delete(key);
      this.deleted.set(key,step);
    }
    for(const [id,resource] of Object.entries<Doc>(after.template.Resources)){
      const key=stack+'/'+id,identity=after.identities.get(id)!;
      if(!this.items.has(key)&&step){
        if(!this.created.has(key))this.created.set(key,[]);
        this.created.get(key)!.push(step);
      }
      if(resource.Type===functionType&&this.items.get(key)?.resource.Properties?.Role!==resource.Properties?.Role)
        roleChanges?.add(key);
      const raw=resource.Properties?.Tags;
      const tags:Record<string,string>={};
      if(this.env.schemas[resource.Type]?.tagging?.taggable!==false){
        const local=Array.isArray(raw)?Object.fromEntries(raw.filter(t=>t?.Key).map(t=>[t.Key,t.Value])):raw;
        for(const [k,v] of Object.entries({...this.env.stacks[stack]?.tags,...local}))
          if(typeof v==='string'&&!uncertain(k)&&!uncertain(v))tags['aws:ResourceTag/'+k]=v;
      }
      this.items.set(key,{stack,id,resource,arn:identity.arn,ref:identity.ref,tags});
    }
  }
  // @implements DI-080 DI-098
  step(proposals:Proposal[],rows:Rows,all=false){
    const index=this.pending.length+1;
    const pending:Pending[]=[];
    this.pending.push(pending);
    const changed=new Set<string>(),roleChanges=new Set<string>();
    const before=this.roleState;
    this.roleState=this.roles();
    for(const p of proposals)if(!p.invalid){
      this.update(p.stack,p.after,index,roleChanges);
      for(const c of p.changes)if(['create','replace','update'].includes(c.change)){
        const key=p.stack+'/'+c.logicalId;
        changed.add(key);
        if(!this.starts.has(key))this.starts.set(key,index);
      }
    }
    const entries=[...this.items.values()];
    const byArn=new Map(entries.filter(i=>!uncertain(i.arn)).map(i=>[i.arn,i]));
    const functions=new Map<string,Item>();
    const groups=new Set(entries.filter(i=>i.resource.Type==='AWS::Logs::LogGroup').map(i=>i.ref));
    for(const item of entries)if(item.resource.Type===functionType){
      functions.set(item.ref,item);
      functions.set(item.arn,item);
    }
    const functionFor=(name:string)=>{
      if(typeof name!=='string')return;
      const full=name.startsWith(this.env.account+':function:')?'arn:'+this.env.partition+':lambda:'+this.env.region+':'+name:name;
      return functions.get(full)??functions.get(full.startsWith('arn:')?full.split(':').slice(0,7).join(':'):full.split(':')[0]);
    };
    const byStack=new Map(rows.map(row=>[row.stack,row]));
    const rowFor=(stack:string)=>byStack.get(stack)??rows[0];
    const cache=new Map<string,ReturnType<typeof roleChecks>>();
    const checks=(item:Item,role?:string)=>{
      const key=keyOf(item)+' '+role;
      if(!cache.has(key))cache.set(key,roleChecks(this.env,this.simulate,role,item.stack,item.id,item.resource.Type));
      return cache.get(key)!;
    };
    const issue=(key:string,f:Finding,missing?:string,app='')=>{
      pending.push({origin:key,key:app,row:rowFor(key.slice(0,key.lastIndexOf('/'))),run:async()=>f,missing});
    };
    const reference=(stack:string,logicalId:string,message:string):Finding=>{
      const failure=this.env.stack_errors?.[stack];
      return {check:'reference',logicalId,severity:failure?'warning':'error',
        message:failure?stack+': '+failure:message};
    };
    const declared=new Set(this.apps.map(({runsAs})=>typeof runsAs==='string'?runsAs:keyOf(runsAs)));
    for(const item of entries){
      const key=keyOf(item);
      if([taskType,functionType].includes(item.resource.Type)&&!declared.has(key) &&
          !declared.has(item.resource.Type===functionType?item.resource.Properties?.Role:item.resource.Properties?.TaskRoleArn)){
        this.undeclared=true;
        this.unchecked.add(key+': no declared application actions');
      }
      if(item.resource.Type===functionType&&item.resource.Properties?.FileSystemConfigs?.length)
        this.unchecked.add(key+': Lambda file system access');
      const props=item.resource.Properties;
      if(item.resource.Type==='AWS::StepFunctions::StateMachine' && (props?.Definition||props?.DefinitionString||props?.DefinitionS3Location))
        this.unchecked.add(key+': actions inside the state machine');
      if(item.resource.Type==='AWS::Events::Rule'){
        for(const target of props?.Targets??[]){
          if(target.EcsParameters)this.unchecked.add(key+': ECS task roles for target '+target.Id);
          if(target.DeadLetterConfig)this.unchecked.add(key+': dead-letter queue policy for target '+target.Id);
        }
      }
      let fn:Item|undefined;
      const uses=resourceActions(item.resource,this.env,name=>{
        fn=functionFor(name);
        return fn?.resource.Properties?.Role;
      },item.ref);
      const seen=new Set<string>();
      for(const use of uses){
        if(use.notice&&!use.unresolved){
          this.unchecked.add(key+': '+use.notice);
          continue;
        }
        if(!all&&!changed.has(key)&&!(fn&&roleChanges.has(keyOf(fn)))&&(!use.role||before.get(use.role)===this.roleState.get(use.role)))continue;
        if(use.notice){
          issue(key,{check:'permission',logicalId:item.id,severity:'warning',message:use.notice});
          continue;
        }
        if(use.action==='logs:CreateLogGroup'&&groups.has(use.arn.split(':log-group:')[1]))continue;
        const role=use.role,service=use.service+'.amazonaws.com';
        const identity=typeof role==='string'?this.env.roles[role.split('/').at(-1)!]:undefined;
        if(!fn&&!seen.has(service+role)){
          seen.add(service+role);
          const finding=trust(identity?.arn===role?identity?.trust:undefined,service,item,this.env);
          if(finding)issue(key,finding);
        }
        if(!use.action)continue;
        const check=checks(item,role),tags=byArn.get(use.arn)?.tags;
        pending.push({origin:key,row:rowFor(item.stack),key:'',run:()=>check(use.action!,use.arn,tags,use.optional,true)});
      }
    }
    for(const app of this.apps){
      const {runsAs}=app;
      const direct=typeof runsAs==='string';
      const key=direct?runsAs:keyOf(runsAs),owner=this.items.get(key);
      const stack=direct?rows[0].stack:runsAs.stack;
      const id=direct?runsAs.split('/').at(-1)!:runsAs.id;
      const type=owner?.resource.Type,p=owner?.resource.Properties;
      const role=direct?runsAs:type===functionType?p?.Role:type===taskType?p?.TaskRoleArn:type==='AWS::IAM::Role'?owner?.arn:undefined;
      if(!direct&&!owner){
        if(!this.deleted.has(key))issue(key,reference(stack,id,'Missing runsAs resource '+key),undefined,key);
        continue;
      }
      if(!role){
        issue(key,{check:'permission',severity:'warning',logicalId:id,message:'Cannot determine runsAs role for '+key},undefined,key);
      }
      const check=direct?roleChecks(this.env,this.simulate,runsAs,stack,id,'AWS::IAM::Role'):role?checks(owner!,role):undefined;
      for(const {target,actions,location} of app.uses){
        const external=typeof target==='string';
        const item=external?byArn.get(target):this.items.get(keyOf(target));
        if(!external&&!item){
          const missing=keyOf(target);
          issue(key,{...reference(target.stack,id,location+': missing '+missing),
            resource:missing,causedByStep:this.deleted.get(missing)},missing,key);
          continue;
        }
        if(!check)continue;
        const arn=external?target:item!.arn;
        for(const action of actions){
          const suffix=!external&&target.path?'/'+target.path:
            /^arn:[^:]+:s3:::[^/]+$/.test(arn)&&objectAction(action)?'/*':'';
          pending.push({origin:key,row:rowFor(stack),key,run:async()=>{
            const f=await check(action,arn+suffix,suffix?undefined:item?.tags);
            f.message=location+' ('+key+'): '+f.message;
            return f;
          }});
        }
      }
    }
    return {byArn,functions,items:this.items};
  }
  // @implements DI-080
  async finish(result:Pick<Result,"unchecked">){
    let previous=new Set<string>();
    for(const [i,tasks] of this.pending.entries()){
      const now=new Set<string>();
      const active=tasks.filter(t=>!t.key||(this.starts.get(t.key)??1)<=i+1);
      const findings=await Promise.all(active.map(t=>t.run()));
      for(const [j,f] of findings.entries()){
        const {row,missing,origin}=active[j];
        if(missing){
          const future=this.created.get(missing)?.find(n=>n>i+1);
          if(future)f.message+=' Created in step '+future+'.';
        }
        if(f.handler==='unchecked'){
          this.unchecked.add(active[j].origin+' '+f.action+': '+f.message.replace(/\x00/g,''));
          continue;
        }
        const signature=JSON.stringify([active[j].origin,f]);
        if(!previous.has(signature)&&!now.has(signature)){
          if(!origin.startsWith(row.stack+'/'))f.message=origin+': '+f.message;
          row.findings.push(f);
        }
        now.add(signature);
      }
      previous=now;
    }
    result.unchecked=[...this.unchecked].sort();
  }
}
