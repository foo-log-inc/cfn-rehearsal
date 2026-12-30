import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import type {Doc} from './model.js';
import type {Operation} from './plan.js';

// @implements DI-078
export type Reference={stack:string;id:string;path?:string};
// @implements DI-078
type Declaration={target:Reference|string;actions:string[];location:string};
// @implements DI-078
export type Application={runsAs:Reference|string;uses:Declaration[]};
// @implements DI-079
export type Dependency={stack:string;requires:string;reason:string};
// @implements DI-078
export const keyOf=({stack,id}:Reference)=>stack+'/'+id;

// @implements DI-078 DI-098
export function applications(plan:Doc,base:string,selected?:Set<string>):Application[]{
  const names=plan.names??{};
  if(typeof names!=='object'||Array.isArray(names)||Object.values(names).some(n=>typeof n!=='string'||!n||n.includes('/')))
    throw Error('Invalid stack names');
  function reference(value:string,where:string,path=false):Reference{
    if(typeof value!=='string'||!(/^[^/\s]+\/[A-Za-z][A-Za-z0-9]*(?:\/\S+)?$/).test(value))
      throw Error(where+': expected stack/logicalId');
    const [alias,id,...parts]=value.split('/');
    if(parts.length&&!path)throw Error(where+': unexpected path');
    return {stack:Object.hasOwn(names,alias)?names[alias]:alias,id,path:parts.join('/')};
  }
  const cache=new Map<string,Declaration[]>();
  function parse(file:string){
    if(typeof file!=='string'||!file)throw Error('Invalid application source');
    const saved=cache.get(file);
    if(saved)return saved;
    const declarations:Declaration[]=[];
    const lines=readFileSync(resolve(base,file),'utf8').split(/\r?\n/).map(line=>
      /(@(?:resources?|actions?)(?::|\s|$))\s*(.*)/i.exec(line.replace(/\s*(?:\*\/\}?|-->|"""|''')\s*$/,'').trim()));
    for(let i=0;i<lines.length;i++){
      const line=lines[i];
      if(!line)continue;
      const mark=line[1].trim(),value=line[2],location=file+':'+(i+1);
      if(/^@action/i.test(mark)){
        if(/^[\w-]+:[A-Za-z*]/.test(value))throw Error(location+': unpaired @actions');
        continue;
      }
      if(!/^(?:arn:|[^/\s]+\/[A-Za-z])/.test(value)&&!(mark==='@resource'&&lines[i+1]?.[1].trim()==='@actions'))continue;
      if(mark!=='@resource'||/\s/.test(value))throw Error(location+': invalid declaration');
      const target=value.startsWith('arn:')?value:reference(value,location,true);
      if(typeof target==='string'&&!/^arn:[^:]+:[^:]+:[^:]*:[^:]*:.+$/.test(target))throw Error(location+': invalid ARN');
      const next=lines[++i];
      if(!next)throw Error(location+': expected @actions on the next line');
      if(next[1].trim()!=='@actions')throw Error(file+':'+(i+1)+': invalid @actions');
      const actions=next[2].split(',').map(s=>s.trim());
      if(actions.some(a=>!/^[a-zA-Z0-9-]+:[a-zA-Z][a-zA-Z0-9]*$/.test(a)))throw Error(file+':'+(i+1)+': invalid action');
      declarations.push({target,actions,location});
    }
    if(!declarations.length)throw Error(file+': no application declarations');
    cache.set(file,declarations);
    return declarations;
  }
  if(plan.apps!==undefined&&!Array.isArray(plan.apps))throw Error('Expected an apps array');
  return (plan.apps??[]).flatMap((app:Doc)=>{
    const value=app?.runsAs;
    const runsAs:Reference|string=typeof value==='string' && value.startsWith('arn:')?value:reference(value,'runsAs');
    if(typeof runsAs==='string'){
      if(!/^arn:[^:\s]+:iam::\d{12}:role\/(?:[^/\s]+\/)*[\w+=,.@-]+$/.test(runsAs))throw Error('runsAs: expected an IAM role ARN');
    }else if(selected&&!selected.has(runsAs.stack))return [];
    if(!Array.isArray(app?.sources)||!app.sources.length)throw Error('Expected application sources');
    return [{runsAs,uses:app.sources.flatMap(parse)}];
  });
}

// @implements DI-079
export function schedule(steps:Operation[][],apps:Application[],automatic:boolean){
  const ops=steps.flat(),dependencies:Dependency[]=[];
  const seen=new Set<string>();
  function add(stack:string,requires:string,reason:string){
    if(stack===requires)return;
    const key=JSON.stringify([stack,requires,reason]);
    if(!seen.has(key)){seen.add(key);dependencies.push({stack,requires,reason});}
  }
  const producers=new Map<string,string>();
  function name(v:any,op:Operation):string|undefined{
    if(typeof v==='string')return v;
    if(v?.Ref){
      if(v.Ref==='AWS::StackName')return op.input.stack;
      const p=('parameters' in op.input?op.input.parameters?.[v.Ref]:undefined)??op.source.Parameters?.[v.Ref]?.Default;
      if(typeof p==='string')return p;
    }
    const sub=v?.['Fn::Sub'];
    if(typeof sub==='string'){
      const result=sub.replace(/\$\{([^}]+)\}/g,(token:string,Ref:string)=>name({Ref},op)??token);
      if(!/\$\{(?!AWS::)/.test(result))return result;
    }
  }
  for(const op of ops)for(const out of Object.values<Doc>(op.source.Outputs??{})){
    const key=name(out?.Export?.Name,op);
    if(key)producers.set(key,op.input.stack);
  }
  for(const op of ops){
    const stack=op.input.stack;
    for(const ref of Object.values(op.outputs??{}))add(stack,ref.stack,'output '+ref.key);
    function visit(v:any){
      if(!v||typeof v!=='object')return;
      const key=name(v['Fn::ImportValue'],op);
      if(key&&producers.has(key))add(stack,producers.get(key)!,'Fn::ImportValue '+key);
      for(const child of Object.values(v))visit(child);
    }
    visit(op.source);
  }
  for(const {runsAs,uses} of apps)for(const {target,location} of uses)
    if(typeof runsAs!=='string'&&typeof target!=='string')add(runsAs.stack,target.stack,'application '+location);
  if(!automatic)return {steps,dependencies};
  const left=new Map(ops.map(op=>[op.input.stack,op]));
  const ordered:Operation[][]=[];
  const edges=new Map<string,Set<string>>();
  for(const {stack,requires} of dependencies){
    if(!edges.has(stack))edges.set(stack,new Set());
    edges.get(stack)!.add(requires);
  }
  while(left.size){
    const ready=[...left.keys()].filter(k=>![...edges.get(k)??[]].some(dep=>left.has(dep)));
    if(!ready.length){
      const path:string[]=[];
      let k=left.keys().next().value!;
      while(!path.includes(k)){
        path.push(k);
        k=[...edges.get(k)!].find(d=>left.has(d))!;
      }
      throw Error('Dependency cycle: '+[...path.slice(path.indexOf(k)),k].join(' -> ')+'. Use steps to set the deployment order.');
    }
    ordered.push(ready.map(k=>left.get(k)!));
    for(const k of ready)left.delete(k);
  }
  return {steps:ordered,dependencies};
}
