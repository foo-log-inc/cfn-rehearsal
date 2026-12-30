import {dirname,resolve} from 'node:path';
import type {Doc,Environment,Evaluation} from './model.js';
import type {Finding} from './generated/types.js';
import {readInput,template,type Operation} from './plan.js';
import {references,uncertain,unknown} from './template.js';

// @implements DI-082
export const stackType='AWS::CloudFormation::Stack';
// @implements DI-082
export type ChildOutputs=Map<string,Record<string,string>|undefined>;

// @implements DI-082
export const childKey=(stack:string,id:string)=>stack+'/'+id;

// Share dependency order and relative paths between discovery and rehearsal.
// @implements DI-082
export async function children<T extends Evaluation>(op:Operation,env:Environment,expanded:Doc,initial:T,
    render:(outputs:ChildOutputs)=>T, findings:Finding[],
    visit:(child:Operation,id:string,active:T)=>Promise<Record<string,string>|undefined>) {
  const resources=initial.template.Resources;
  const ids=Object.keys(resources).filter(id=>resources[id].Type===stackType);
  if(!ids.length)return initial;
  const outputs:ChildOutputs=new Map();
  const visiting=new Set<string>();
  const stack=op.input.stack;
  let active=initial;
  async function load(id:string) {
    if(outputs.has(id))return;
    if(visiting.has(id))throw Error('Circular nested stack reference: '+id);
    visiting.add(id);
    const deps=new Set<string>();
    const seen=new Set<string>();
    function follow(name:string) {
      if(!resources[name] || seen.has(name))return;
      seen.add(name);
      if(resources[name].Type===stackType)deps.add(name);
      else references(expanded.Resources[name].Properties,follow);
    }
    references(expanded.Resources[id].Properties,follow);
    for(const dep of deps)await load(dep);
    if(deps.size)active=render(outputs);
    const props=active.template.Resources[id].Properties??{};
    const url=props.TemplateURL;
    outputs.set(id,undefined);
    if(typeof url!=='string'||!url||uncertain(url)||/^[a-z][a-z0-9+.-]*:/i.test(url)){
      findings.push({check:'template',logicalId:id,severity:'warning',message:'Unsupported nested TemplateURL: '+id});
      return;
    }
    const file=resolve(op.file?dirname(op.file):'.',url);
    if(op.ancestors?.includes(file)||file===op.file)throw Error('Circular nested template: '+file);
    const unknownMap=typeof props.Parameters==='string' && uncertain(props.Parameters);
    if(unknownMap)findings.push({check:'parameter',logicalId:id,severity:'warning',
      message:'Unresolved nested stack parameters: '+id});
    const child:Operation={input:{stack:childKey(stack,id),role:props.RoleARN,template:file,parameters:unknownMap?{}:props.Parameters??{},
      tags:Object.fromEntries((props.Tags??[]).map((t:Doc)=>[t.Key,t.Value]))},
      source:{Resources:{}},file,ancestors:op.file?[...op.ancestors??[],op.file]:[],parent:stack};
    try {
      const cache=op.files??=new Map();
      child.hashes=op.hashes??=new Map();
      const cached=cache.get(file);
      if(cached){
        child.source=cached.source;
        child.hashes.set(child.input.stack,cached.hash);
      }else{
        const {text,hash}=readInput(file);
        child.hashes.set(child.input.stack,hash);
        child.source=template(text,url);
        cache.set(file,{source:child.source,hash});
      }
      if(unknownMap && 'template' in child.input)
        child.input.parameters=Object.fromEntries(Object.keys(child.source.Parameters??{}).map(key=>[key,unknown]));
      child.files=cache;
    } catch(error) { child.error=String(error); }
    const physical=env.stacks[stack]?.resources.find(r=>r.logical_id===id && r.type===stackType)?.physical_id;
    if(physical && !uncertain(physical) && !env.stacks[child.input.stack] &&
       !env.absent_stacks?.includes(child.input.stack)){
      findings.push({check:'template',logicalId:id,severity:'warning',message:'Missing nested stack state: '+id});
      return;
    }
    outputs.set(id,await visit(child,id,active));
    visiting.delete(id);
  }
  for(const id of ids)await load(id);
  return render(outputs);
}
