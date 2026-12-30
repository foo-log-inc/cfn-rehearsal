import {extensions} from './extensions.js';
import {childKey,stackType,type ChildOutputs} from './nested.js';
import type { Doc, Environment, Evaluation } from './model.js';
import { stackName, nameProperty, identityProperty, resourceIdentity, unknown, rootResourceId, type Operations, type Identity } from './names.js';

export {unknown};
// @implements DI-091
export const lostEquality=unknown+'\u0006';
// GetTemplate replaces each non-ASCII code point with a single question mark.
// @implements DI-013
export const templateText=(value:unknown)=>String(value).replace(/[^\x00-\x7f]/gu,'?');
// @implements DI-010
const omit = Symbol('NoValue');
// @implements DI-010
export const list = <T>(v: T | T[] | undefined): T[] => v == null ? [] : Array.isArray(v) ? v : [v];
// @implements DI-051
const subVars = /\$\{([^}]+)\}/g;
// @implements DI-013
export function uncertain(value: any): boolean {
  if (typeof value === 'string') return value.includes(unknown);
  return !!value && typeof value === 'object' && Object.values(value).some(uncertain);
}

// Source references retain parameter dependencies even if evaluation loses a value.
// @implements DI-014
export function references(node: any, visit: (id: string, attribute?: string, branch?: boolean|string) => void,
                           condition?: (name: string) => void, select?: (name:string)=>boolean|string,
                           branch:boolean|string=true): void {
  if (!node || typeof node !== 'object') return;
  for (const [key, value] of Object.entries<any>(node)) {
    if (key === 'Ref' && typeof value === 'string') visit(value,undefined,branch);
    else if (key === 'Fn::GetAtt') {
      const [name, attr] = typeof value === 'string' ? value.split(/\.(.*)/) : list(value);
      visit(name, attr,branch);
    } else if (key === 'Fn::Sub') {
      const [fmt, vars = {}] = list(value);
      for (const [, token] of String(fmt).matchAll(subVars)) {
        if (!token.startsWith('!') && !Object.hasOwn(vars, token)) {
          const [id, attr] = token.split(/\.(.*)/);
          visit(id, attr,branch);
        }
      }
    } else if (key === 'Condition' && typeof value === 'string') condition?.(value);
    else if (key === 'Fn::If') {
      condition?.(value?.[0]);
      if(select && branch!==false && Array.isArray(value)){
        const flag=select(value[0]);
        // Still visit unselected references for the undefined-name check.
        references(value[1],visit,condition,select,flag===false?false:flag===true?branch:unknown);
        references(value[2],visit,condition,select,flag===true?false:flag===false?branch:unknown);
        continue;
      }
    }
    references(value, visit, condition,select,branch);
  }
}

// @implements DI-014
type Context = { conditions:ReadonlyMap<string,boolean|string>; deployed:boolean; schemas:Environment['schemas']; source: Doc; inputs: Doc; tags: Doc; comparisons: Doc; outputs: Doc };
// @implements DI-014
export const contexts = new WeakMap<Evaluation, Context>();

// @implements DI-014 DI-055 DI-053 DI-052 DI-051 DI-048 DI-011 DI-010 DI-008 DI-007
export function evaluate(template: Doc, parameters: Doc, env: Environment, stack: string,
                         current: boolean, explicit?: Doc, tags?: Doc, operations?:Operations, children?:ChildOutputs): Evaluation {
  const findings: Evaluation['findings'] = [];
  if(template.Transform)template=extensions(template,parameters,env,stack,findings);
  const prior = env.stacks[stack];
  const deployed=current && !prior?.inputOrigins;
  const declarations = template.Parameters ?? {};
  const resources: Doc = template.Resources ?? {};
  const outputs: Doc = template.Outputs ?? {};
  const undecidedOutputs=new Set<string>();
  const ssmInputs=new Set<string>();
  const imports = new Set<string>(), ssm = new Set<string>();
  const exported: Doc = Object.create(null), outputSources: Doc = Object.create(null);
  const inputs: Doc = Object.create(null), params: Doc = Object.create(null);
  const seen = new Set<string>();
  let logicalId: string | undefined;
  function report(message: string, severity: 'error' | 'warning' = 'error',
                  check: 'parameter' | 'template' | 'reference' = 'template') {
    const key = [logicalId, check, message].join(':');
    if (!seen.has(key)) findings.push({ check, severity, message, ...(logicalId ? {logicalId} : {}) });
    seen.add(key);
  }
  if (!current) {
    const extra = Object.keys(explicit ?? parameters).filter(key =>
      !Object.hasOwn(declarations, key) && (explicit || !Object.hasOwn(prior?.parameters ?? {}, key)));
    if (extra.length) report('Undeclared parameters: ' + extra.join(', '), 'error', 'parameter');
  }
  for (const [key, def] of Object.entries<Doc>(declarations)) {
    const input=parameters[key]??def?.Default;
    const value=typeof input==='number' || typeof input==='boolean'?String(input):input;
    inputs[key] = value;
    const type = String(def?.Type ?? '');
    const masked=def?.NoEcho && value==='****' && !Object.hasOwn(explicit??{},key);
    const multiple=type==='CommaDelimitedList' || type.startsWith('List<');
    const parsed=multiple && typeof value==='string' ? value.split(',').map(v=>v.trim()) : value;
    const allowed=def?.AllowedValues;
    if(value!=null && Array.isArray(allowed)){
      if(masked || uncertain(value)){
        const previous=prior?.template?.Parameters?.[key]?.AllowedValues;
        const choices=new Set(allowed.map(String));
        if(!masked || !Array.isArray(previous) || previous.length!==allowed.length ||
            previous.some(item=>!choices.has(String(item))))
          report('Cannot check AllowedValues for '+key,'warning','parameter');
      }else{
        const choices=allowed.map(String);
        if(list(parsed).some(v=>!choices.includes(String(v))))
          report('Parameter '+key+' is outside AllowedValues','error','parameter');
      }
    }
    if (value == null) {
      report('Missing parameter ' + key, 'error', 'parameter');
      params[key] = unknown;
    } else if (uncertain(value)) {
      if(type.startsWith('AWS::SSM::Parameter::')){
        ssm.add(value);
        ssmInputs.add(value);
      }
      params[key] = value;
    } else if (masked) {
      params[key] = unknown;
    } else if (type.startsWith('AWS::SSM::Parameter::')) {
      ssm.add(String(value));
      ssmInputs.add(String(value));
      params[key] = type.endsWith('::Name') ? value : unknown;
    } else {
      params[key]=parsed;
    }
  }

  const unsupported = new Set<string>();
  for (const t of list(template.Transform)) if (t !== 'AWS::Serverless-2016-10-31') unsupported.add(String(t));
  function scan(node: any) {
    if (!node || typeof node !== 'object') return;
    for (const [key, v] of Object.entries(node)) {
      if (key === 'Fn::Transform' || key.startsWith('Fn::ForEach')) unsupported.add(key);
      scan(v);
    }
  }
  scan(template);
  const samIds: string[] = [];
  for (const [id, r] of Object.entries(resources)) {
    if (r?.SamType || typeof r?.Type === "string" && r.Type.startsWith('AWS::Serverless::')) samIds.push(id);
  }
  for (const feature of unsupported) report('Unsupported construct: ' + feature, 'warning');
  const dependsOn = (node: Doc, fn: (name: string) => void) => list(node?.DependsOn).forEach(fn);

  const pseudo: Doc = {'AWS::Region': env.region, 'AWS::AccountId': env.account, 'AWS::Partition': env.partition,
    'AWS::StackName': stackName(env,stack)??unknown, 'AWS::URLSuffix': env.partition === 'aws-cn' ? 'amazonaws.com.cn' : 'amazonaws.com',
    'AWS::NoValue': omit};
  const status = new Map<string, boolean | undefined>();
  const observed = new Map(prior?.resources?.map(r => [r.logical_id,r]));
  const conditions = new Map<string, boolean|string>();
  const identities = new Map<string, Identity>();
  let speculative = false;
  // Build the index once, only when a deployed expression cannot decide membership.
  let membership:Map<string,boolean|typeof unknown>|undefined;
  function observedCondition(name:string){
    if(!membership){
      membership=new Map();
      for(const [id,resource] of Object.entries(resources)){
        const key=resource?.Condition;
        if(!key)continue;
        const present=observed.has(id);
        membership.set(key,membership.has(key) && membership.get(key)!==present?unknown:present);
      }
    }
    return membership.get(name);
  }
  function condition(name: string): any {
    if (!conditions.has(name)) {
      conditions.set(name, unknown);
      const raw = template.Conditions?.[name];
      if (raw == null) report('Undefined condition: ' + name);
      const v = resolve(raw);
      const evidence=deployed && typeof v!=='boolean'?observedCondition(name):undefined;
      conditions.set(name,typeof v==='boolean'?v:evidence??(v===lostEquality?lostEquality:unknown));
    }
    return conditions.get(name);
  }
  function warnDeployed(name:string,flag:unknown){
    if(flag===lostEquality || membership?.get(name)===unknown)
      report('Undecidable deployed condition: '+name,'warning');
  }
  function ensureActive(id: string) {
    if (!speculative && status.get(id) === false) report('Reference to inactive resource: ' + id);
  }
  function ref(id: string, attr?: string): any {
    if (typeof id !== 'string') return unknown;
    if (!attr && Object.hasOwn(pseudo, id)) return pseudo[id];
    if (!attr && Object.hasOwn(params, id)) {
      const value=params[id];
      return typeof value==='string'?dynamic(value):value;
    }
    if (!Object.hasOwn(resources, id) || typeof resources[id]?.Type !== "string") return unknown;
    ensureActive(id);
    if (!identities.has(id)) {
      identities.set(id, { name: unknown, arn: unknown, ref:unknown });
      const r = resources[id];
      // Resolve identity fields only. Other properties may themselves reference this resource.
      const props = Object.fromEntries(Object.entries(r?.Properties ?? {})
        .filter(([k]) => identityProperty(r.Type,k)).map(([k,v]) => [k, resolve(v)]).filter(([,v]) => v !== omit));
      const body = {...r, Properties: props};
      identities.set(id,resourceIdentity(env,stack,id,body,operations?.get(id),observed));
    }
    const {name, arn, ref:physical} = identities.get(id)!;
    const type = resources[id]?.Type;
    if (attr) {
      if(type===stackType && attr.startsWith('Outputs.')){
        const key=attr.slice(8);
        const outputs=current?env.stacks[childKey(stack,id)]?.outputs:children?.get(id);
        if(outputs && !Object.hasOwn(outputs,key))report('Missing output '+id+'/'+key,'error','reference');
        else if(children && !outputs)report('Unresolved output '+id+'/'+key,'warning','reference');
        return outputs?.[key]??unknown;
      }
      if(type==="AWS::ApiGateway::RestApi" && attr==="RootResourceId")return rootResourceId;
      if(attr==='StreamArn'&&type==='AWS::DynamoDB::Table')return arn+'/stream/'+unknown;
      if (attr === "Arn" || attr === type?.split("::").at(-1) + "Arn") return arn;
      if (attr === 'QueueUrl') return physical;
      if (attr === 'Name' || attr === type?.split('::').at(-1) + 'Name') return name;
      return unknown;
    }
    return physical;
  }

  function dynamic(input: string) {
    return input.replace(/\{\{resolve:([^:}]+):([^:}]+)[^}]*\}\}/g, (token, service, name) => {
      if (service === 'ssm' || service === 'ssm-secure') {
        ssm.add(name);
        if(!/:\d+\}\}$/.test(token))return unknown+'\u0004';
      }
      return unknown;
    });
  }
  function resolve(node: any): any {
    if (typeof node === 'string') return dynamic(node);
    if (!node || typeof node !== 'object') return node;
    if (Array.isArray(node)) return node.map(resolve).filter(v => v !== omit);
    const keys = Object.keys(node);
    const op = keys.length === 1 ? keys[0] : '';
    const arg = node[op];
    if (op === 'Ref') return ref(arg);
    if (op === 'Condition' && typeof arg === 'string') return condition(arg);
    if (!op.startsWith('Fn::')) {
      return Object.fromEntries(keys.map(k => [k, resolve(node[k])]).filter(([,v]) => v !== omit));
    }
    if (op === 'Fn::GetAtt') {
      const [id, attr] = typeof arg === 'string' ? arg.split(/\.(.*)/) : list(arg);
      return ref(id, String(attr));
    }
    if (op === 'Fn::If') {
      const [name, yes, no] = list(arg);
      const flag = condition(name);
      if (typeof flag==='boolean') return resolve(flag ? yes : no);
      if(deployed)warnDeployed(name,flag);
      const prev = speculative;
      speculative = true;
      resolve(yes); resolve(no);
      speculative = prev;
      return unknown;
    }
    if (op === 'Fn::Sub') {
      const [text, vars = {}] = list(arg);
      const values = resolve(vars);
      return dynamic(String(text).replace(subVars, (_, token: string) => {
        if (token.startsWith('!')) return '${' + token.slice(1) + '}';
        if (Object.hasOwn(values, token)) return String(values[token]);
        const [id, attr] = token.split(/\.(.*)/);
        return String(ref(id, attr));
      }));
    }
    const v = resolve(arg);
    const [a, b, c, fallback] = list(v);
    switch (op) {
      case 'Fn::Equals':
        if(uncertain(v))return a===lostEquality||b===lostEquality?lostEquality:unknown;
        if(String(a)===String(b))return deployed && String(a).includes('?')?lostEquality:true;
        return deployed && templateText(a)===templateText(b)?lostEquality:false;
      case 'Fn::Not': return a===lostEquality?lostEquality:uncertain(a)?unknown:!a;
      case 'Fn::Or':
      case 'Fn::And': {
        const decisive = op === 'Fn::Or';
        if(list(v).includes(decisive))return decisive;
        if(list(v).includes(lostEquality))return lostEquality;
        return uncertain(v)?unknown:!decisive;
      }
      case 'Fn::Join': return Array.isArray(b) ? dynamic(b.join(a)) : unknown;
      case 'Fn::Split':
        if(deployed && String(a).includes('?'))return lostEquality;
        return uncertain(b) ? unknown : String(b).split(a);
      case 'Fn::Select':
        if(b===lostEquality)return lostEquality;
        if (uncertain(a) || b === unknown) return unknown;
        if (Array.isArray(b) && Number.isInteger(+a) && +a >= 0 && +a < b.length) return b[+a];
        report('Fn::Select index out of range: ' + a);
        return unknown;
      case 'Fn::FindInMap': {
        if (uncertain([a,b,c])) return unknown;
        const found = template.Mappings?.[a]?.[b]?.[c] ?? fallback?.DefaultValue;
        if (found === undefined) report('Missing mapping: ' + [a,b,c].join('.'));
        return resolve(found ?? unknown);
      }
      case 'Fn::ImportValue':
        if (uncertain(v)) {
          report('Cannot determine import name', 'warning', 'reference');
          return unknown;
        }
        imports.add(String(v));
        return env.exports[v]?.value ?? unknown;
      case 'Fn::Base64': return uncertain(v) ? unknown : Buffer.from(String(v)).toString('base64');
      case 'Fn::Length': return uncertain(v) ? unknown : v?.length ?? unknown;
      case 'Fn::ToJsonString': return uncertain(v) ? unknown : JSON.stringify(v);
      default: return unknown;
    }
  }

  const active: Doc = Object.create(null), renderedOutputs: Doc = Object.create(null);
  for (const [id, resource] of Object.entries(resources)) {
    const c = resource?.Condition ? condition(resource.Condition) : true;
    status.set(id, typeof c==='boolean' ? c : undefined);
  }
  if (!unsupported.size) {
    const edges=new Map<string,Map<string,boolean>>();
    let uncertainEdges=false;
    for(const [id,node] of [...Object.entries(resources),...Object.entries(outputs)]){
      logicalId=id;
      const source=resources[id]===node && status.get(id)!==false;
      const targets=new Map<string,boolean>();
      function check(name:string,_attr?:string,branch:boolean|string=true){
        if(status.has(name)){
          if(!source || branch===false || status.get(name)===false)return;
          if(id===name){
            report('Circular dependency: '+id+' -> '+id,'warning','reference');
            return;
          }
          const definite=branch===true && status.get(id)===true && status.get(name)===true;
          if(!definite)uncertainEdges=true;
          if(!targets.get(name))targets.set(name,definite);
        }else if(typeof name==='string' && !name.startsWith('AWS::') &&
          !Object.hasOwn(params,name) && !samIds.some(id=>name.startsWith(id))){
          report('Undefined reference: '+name);
        }
      }
      references(node,check,undefined,source?condition:undefined);
      dependsOn(node,name=>check(name));
      if(targets.size)edges.set(id,targets);
    }
    logicalId=undefined;
    // Traverse definite edges first so a speculative shortcut cannot hide a real cycle.
    function cycles(includeUnknown:boolean){
      const seen=new Set<string>(), path=new Map<string,number>();
      function walk(id:string){
        seen.add(id);
        path.set(id,path.size);
        for(const [next,definite] of edges.get(id)!){
          if(!includeUnknown && !definite)continue;
          if(path.has(next)){
            const cycle=[...path.keys()].slice(path.get(next)).concat(next);
            if(!includeUnknown || cycle.some((n,i)=>i>0 && !edges.get(cycle[i-1])!.get(n)))
              report('Circular dependency: '+cycle.join(' -> '),includeUnknown?'warning':'error','reference');
          }else if(edges.has(next) && !seen.has(next))walk(next);
        }
        path.delete(id);
      }
      for(const id of edges.keys())if(!seen.has(id))walk(id);
    }
    cycles(false);
    if(uncertainEdges)cycles(true);
  }
  for (const [id, node] of [...Object.entries(resources), ...Object.entries(outputs)]) {
    logicalId = id;
    const resource = Object.hasOwn(resources, id) && resources[id] === node;
    if (!node || typeof node !== 'object') { report('Invalid declaration: ' + id); continue; }
    const flag = node.Condition ? condition(node.Condition) : true;
    if (flag === false) continue;
    speculative = typeof flag!=='boolean';
    if (speculative) {
      if(current)warnDeployed(node.Condition,flag);
      else report('Undecidable condition: '+node.Condition,'warning');
      // With mixed evidence, retain only the observed members of the group.
      if (current && resource && !observed.has(id)) continue;
    }
    dependsOn(node, ensureActive);
    const rendered = resolve(node);
    if (resource) {
      const type = node.Type;
      if (!type || typeof type !== 'string') { report('Missing resource type'); continue; }
      if ((type.startsWith('Custom::') || type === 'AWS::CloudFormation::CustomResource') &&
          !/^arn:[^:]+:lambda:[^:]+:[^:]+:function:/.test(rendered.Properties?.ServiceToken ?? '')) {
        report('Unsupported custom resource service token', 'warning');
      }
      if(type==='AWS::IAM::Role'){
        const props=rendered.Properties??{};
        if(props.Policies!=null && !Array.isArray(props.Policies)){
          report('Expected a list of inline policies','warning');
          delete props.Policies;
        }
        if(props.ManagedPolicyArns!=null && (!Array.isArray(props.ManagedPolicyArns) ||
            props.ManagedPolicyArns.some((v:unknown)=>typeof v!=='string'))){
          report('Cannot resolve managed policy ARNs','warning');
          props.ManagedPolicyArns=list(props.ManagedPolicyArns).filter(v=>typeof v==='string');
        }
      }
      active[id] = rendered;
    } else {
      if(speculative)undecidedOutputs.add(id);
      renderedOutputs[id] = speculative ? {...rendered,Value:unknown} : rendered;
      const name = rendered.Export?.Name;
      if (name != null) {
        if (uncertain(name)) report('Cannot determine export name', 'warning');
        else {
          exported[name] = String(rendered.Value);
          outputSources[name] = node.Value;
        }
      }
    }
  }
  for(const [id,r] of Object.entries<Doc>(active)){
    if(!identities.has(id))identities.set(id,resourceIdentity(env,stack,id,r,operations?.get(id),observed));
    if(deployed && observed.has(id)){
      const key=nameProperty(r.Type);
      const value=r.Properties?.[key];
      if(typeof value==='string' && value.includes('?') && env.schemas[r.Type]?.createOnlyProperties?.includes('/properties/'+key)){
        const actual=identities.get(id)!.name;
        if(!uncertain(actual) && templateText(actual)===value)r.Properties[key]=actual;
      }
    }
  }
  const result = {identities,inlineTransform:unsupported.has('Fn::Transform'),template: {...template, Resources: active, Outputs: renderedOutputs}, findings,
    undecidedOutputs, ssmInputs, imports: [...imports], ssm: [...ssm], exports: exported};
  contexts.set(result, { conditions, deployed, schemas:env.schemas, source: template, inputs, tags: tags ?? prior?.tags ?? {},
    comparisons: prior?.ssm_equal ?? {}, outputs: outputSources });
  return result;
}
