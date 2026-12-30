import {createHash} from 'node:crypto';
import {schemas} from './generated/schemas.js';
import {applications,schedule,type Application,type Dependency} from './declarations.js';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { parseDocument, isMap, isSeq, isScalar, isAlias, visit } from 'yaml';
import type { Doc, Environment, StackInput } from './model.js';
import type { Plan, RunArgs, RunOptions } from './generated/types.js';

// @implements DI-001
export interface Operation {
  file?: string;
  files?: Map<string,{source:Doc;hash:string}>;
  hashes?: Map<string,string>;
  ancestors?: string[];
  parent?: string;
  input: StackInput;
  source: Doc;
  error?: string;
  outputs?: Record<string,{stack:string;key:string}>;
}
// @implements DI-001
export type Rollout = {planHash?:string; acceptedDataLoss?:Plan['acceptedDataLoss']; acceptedDrift?:Plan['acceptedDrift']; stackNames?:string[]; role?:string; steps:Operation[][]; apps?:Application[]; dependencies?:Dependency[]; errors:string[]};
// @implements DI-055
export const object = (v: unknown): v is Doc => v !== null && typeof v === 'object' && !Array.isArray(v);

// @implements DI-055 DI-092
function parseFailure(text:string,offset:number,reason:string,source:string):never{
  const prefix=text.slice(0,offset);
  const line=prefix.split('\n').length,column=offset-prefix.lastIndexOf('\n');
  const error=Error(source+' line '+line+' column '+column+': '+reason);
  error.name='';
  throw error;
}

// @implements DI-055 DI-092
function yaml(text:string,source:string){
  const document=parseDocument(text,{logLevel:'silent',prettyErrors:false});
  const error=document.errors[0];
  if(error)parseFailure(text,error.pos[0],'Invalid YAML: '+error.code.replaceAll('_',' ').toLowerCase(),source);
  return document;
}

// @implements DI-024 DI-092
export function jsonInput(text:string,source:string){
  try{return JSON.parse(text);}
  catch(error){
    const message=(error as SyntaxError).message;
    const position=/at position (\d+) \(line \d+ column \d+\)$/.exec(message);
    // V8 omits the offset for unexpected tokens. Skip complete strings and JSON tokens.
    const invalid=position?undefined:/^(?:\s+|[{}[\],:]|true|false|null|-?\d+(?:\.\d+)?(?:[Ee][+-]?\d+)?|"(?:[^"\\]|\\.)*")*/.exec(text);
    parseFailure(text,position?Number(position[1]):invalid![0].length,'Invalid JSON',source);
  }
}

// @implements DI-055
export function template(text: string,source='template'): Doc {
  const document = yaml(text,source);
  function convert(node: any): any {
    let value: any;
    if (isMap(node)) value = Object.fromEntries(node.items.map(({key,value}) => [String(key),convert(value)]));
    else if (isSeq(node)) value = node.items.map(convert);
    else if (isScalar(node)) value = node.value;
    else if (node == null) return null;
    else parseFailure(text,node.range[0],'Unsupported YAML node',source);
    if (!node.tag?.startsWith('!')) return value;
    const key = node.tag.slice(1);
    if (key === 'GetAtt' && typeof value === 'string') {
      const dot = value.indexOf('.');
      if (dot < 1) throw Error('Invalid GetAtt');
      value = [value.slice(0,dot),value.slice(dot+1)];
    }
    return {[key === 'Ref' || key === 'Condition' ? key : 'Fn::'+key]: value};
  }
  const result = convert(document.contents);
  if (!object(result) || !object(result.Resources)) throw Error('Expected a Resources mapping');
  return result;
}

// @implements DI-089 DI-055
export function readInput(path:string){
  const bytes=readFileSync(path);
  return {text:bytes.toString(),hash:createHash('sha256').update(bytes).digest('hex')};
}

// @implements DI-001 DI-002 DI-054
export function readPlan(args: RunArgs, options: RunOptions, currentOnly=false,filter?:string[]): Rollout {
  let planHash:string|undefined;
  const errors: string[] = [];
  const steps: Operation[][] = [];
  const names=new Set<string>();
  try {
    const file = args.plan && resolve(args.plan);
    const input=file?readInput(file):undefined;
    planHash=input?.hash;
    const raw=input?yaml(input.text,args.plan!):undefined;
    const load=()=>{
      try{return raw!.toJS();}
      catch{
        visit(raw!,{Alias(_,node){
          if(isAlias(node)&&!node.resolve(raw!))parseFailure(input!.text,node.range![0],'Unresolved YAML alias',args.plan!);
        }});
        parseFailure(input!.text,0,'Invalid YAML reference',args.plan!);
      }
    };
    const plan = raw ? load() : {steps:[{stacks:[{
      stack:options.stack,template:options.template,role:options.role,capabilities:options.capability,
      parameters:Object.fromEntries((options.param ?? []).map(s=>[s.slice(0,s.indexOf('=')),s.slice(s.indexOf('=')+1)]))
    }]}]};
    for(const key of Object.keys(plan??{}))if(!Object.hasOwn(schemas.Plan.properties,key))throw Error('Unknown plan key: '+key);
    const automatic=plan?.stacks!==undefined;
    if(automatic){
      if(plan.steps!==undefined)throw Error('Use either stacks or steps');
      plan.steps=[{stacks:plan.stacks}];
    }
    if (!Array.isArray(plan?.steps) || !plan.steps.length) throw Error('Expected a nonempty steps array');
    if (plan.role !== undefined && typeof plan.role !== 'string') errors.push('Expected a role ARN');
    const validCapabilities=(v:unknown)=>v===undefined || (Array.isArray(v) && v.every(c=>schemas.Plan.properties.capabilities.items.enum.includes(c)));
    if(!validCapabilities(plan.capabilities))throw Error('Invalid plan capabilities');
    for (const [i,step] of plan.steps.entries()) {
      const prefix = 'Step '+(i+1)+': ';
      const ops: Operation[] = [];
      const seen = new Set<string>();
      if (!Array.isArray(step?.stacks) || !step.stacks.length) {
        errors.push(prefix+'expected a nonempty stacks array');
        continue;
      }
      for (const item of step.stacks) {
        if (!object(item) || typeof item.stack !== 'string' || !item.stack) {
          errors.push(prefix+'missing stack name');
          continue;
        }
        names.add(item.stack);
        if(currentOnly)continue;
        if (seen.has(item.stack)) errors.push(prefix+'duplicate stack '+item.stack);
        seen.add(item.stack);
        const deleting = item.delete === true;
        if(automatic&&deleting)errors.push('Deletion requires explicit steps');
        const allowed = deleting ? ['stack','role','delete'] : ['stack','role','template','parameters','tags','capabilities'];
        if (Object.keys(item).some(key=>!allowed.includes(key)) ||
            item.role !== undefined && typeof item.role !== 'string' ||
            !deleting && ((raw && !validCapabilities(item.capabilities)) || typeof item.template !== 'string' || !item.template ||
             item.parameters !== undefined && !object(item.parameters) ||
             item.tags !== undefined && (!object(item.tags) || Object.values(item.tags).some(t=>typeof t !== 'string')))) {
          errors.push(prefix+'invalid stack definition for '+item.stack);
          continue;
        }
        if(!deleting && plan.capabilities!==undefined)item.capabilities??=plan.capabilities;
        const op: Operation = {input:item as StackInput, source:{Resources:{}}};
        if (!deleting) {
          for(const [parameter,value] of Object.entries(item.parameters??{})){
            if(!object(value) || !Object.hasOwn(value,'output'))continue;
            if(Object.keys(value).length!==1 || typeof value.output!=='string' || !/^[^/]+\/[^/]+$/.test(value.output)){
              errors.push(prefix+'invalid output reference for '+parameter);
              continue;
            }
            const [stack,key]=value.output.split('/');
            (op.outputs??={})[parameter]={stack,key};
          }
          let body: string;
          try {
            op.file=resolve(file ? dirname(file) : '.',item.template);
            const input=readInput(op.file);
            body=input.text;
            op.hashes=new Map([[item.stack,input.hash]]);
          } catch { errors.push(prefix+'cannot read template '+item.template); continue; }
          try { op.source = template(body,item.template); }
          catch (e) { op.error = String(e); }
        }
        ops.push(op);
      }
      steps.push(ops);
    }
    const {acceptedDrift,acceptedDataLoss}=plan;
    if(acceptedDataLoss!==undefined){
      if(!Array.isArray(acceptedDataLoss))throw Error('Expected an acceptedDataLoss array');
      const {required,properties}=schemas.Plan.properties.acceptedDataLoss.items;
      for(const [index,d] of acceptedDataLoss.entries()){
        if(!object(d)||Object.keys(d).length!==required.length||
          !required.every(k=>typeof d[k]==='string'&&d[k].trim())||
          d.stack.includes('*')||d.resource.includes('*')||!properties.change.enum.includes(d.change))
          throw Error('Invalid acceptedDataLoss entry at index '+index);
      }
    }
    if(acceptedDrift!==undefined){
      if(!Array.isArray(acceptedDrift))throw Error('Expected an acceptedDrift array');
      const {required}=schemas.Plan.properties.acceptedDrift.items;
      for(const [index,entry] of acceptedDrift.entries()){
        if(!object(entry)||Object.keys(entry).length!==required.length||
            !required.every(k=>typeof entry[k]==='string'&&entry[k].length>0))
          throw Error('Invalid acceptedDrift entry at index '+index);
        if(!names.has(entry.stack.split('/',1)[0]))throw Error('Unknown acceptedDrift stack: '+entry.stack);
      }
    }
    const selected=currentOnly&&filter?.length?new Set(filter):undefined;
    if(selected)for(const name of selected)if(!names.has(name))throw Error('Unknown plan stack: '+name);
    const apps=applications(plan,file?dirname(file):'.',selected);
    if(currentOnly)return {planHash,steps:[],stackNames:[...names].filter(name=>!selected||selected.has(name)),
      acceptedDrift,apps,errors};
    return {planHash,role:plan.role,...schedule(steps,apps,automatic),acceptedDataLoss,acceptedDrift,apps,errors};
  } catch (e) { return {planHash,steps, errors:[String(e)]}; }
}

// @implements DI-024
export function environment(data: Doc,source?:string): Environment {
  if (!data?.account || !data.region) throw Error('Snapshot requires account and region');
  const env: Environment = {account:data.account,region:data.region,partition:'aws', stacks:{}, exports:{}, roles:{}, managed_policies:{},
    ssm_parameters:[],schemas:{}, ...data};
  for (const [name,s] of Object.entries(env.stacks)) {
    if (typeof s.template === 'string') s.template = template(s.template,source??'template of stack '+name);
    s.parameters ??= {}; s.tags ??= {}; s.resources ??= []; s.exports ??= {};
  }
  for (const [key,value] of Object.entries(env.schemas)) if (typeof value === 'string') env.schemas[key]=jsonInput(value,source??'schema of '+key);
  return env;
}
