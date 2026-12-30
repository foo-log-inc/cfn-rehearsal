import {childKey,stackType} from './nested.js';
import { isDeepStrictEqual as equal } from 'node:util';
import type { Change } from './generated/types.js';
import type { Doc, Environment, Evaluation } from './model.js';
import { contexts, lostEquality, references, templateText, uncertain, unknown } from './template.js';

// @implements DI-012
type Outcome = 'same' | 'changed' | 'unknown';
// @implements DI-076
type Candidate = Change & {possible?: Change[]; textOnly?:boolean};
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-rds-dbinstance.html
// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBInstance.html
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-autoscaling-autoscalinggroup.html
// https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_UpdateAutoScalingGroup.html
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatepolicy.html
// @implements DI-097
const scalingGroup='AWS::AutoScaling::AutoScalingGroup';
// @implements DI-097
const scalingFields=new Set(['LaunchTemplate','LaunchConfigurationName','VPCZoneIdentifier']);
// @implements DI-097
const inPlace=new Map([
  ['AWS::RDS::DBInstance',new Set(['BackupRetentionPeriod','PreferredMaintenanceWindow','AutoMinorVersionUpgrade','MultiAZ','DBParameterGroupName'])],
  [scalingGroup,scalingFields]
]);
// @implements DI-097
function replaceGroup(policy:any){
  const replacing=policy?.AutoScalingReplacingUpdate;
  if(policy===unknown || replacing===unknown)return 'unknown';
  const flag=replacing?.WillReplace;
  if(flag===true || flag==='true')return true;
  if(flag==null || flag===false || flag==='false')return false;
  return 'unknown';
}
// A pending Ref or GetAtt still supplies the property. Only an optional branch can omit it.
// @implements DI-097
function present(e:Evaluation,source:any):boolean{
  const choice=source?.['Fn::If'];
  if(!Array.isArray(choice))return source?.Ref!=='AWS::NoValue';
  const flag=contexts.get(e)!.conditions.get(choice[0]);
  return typeof flag==='boolean'?present(e,choice[flag?1:2]):present(e,choice[1])&&present(e,choice[2]);
}
// @implements DI-012
const attrs = ['Properties','Metadata','UpdatePolicy','DeletionPolicy','UpdateReplacePolicy'];
// @implements DI-013
const unversioned=(v:any):boolean=>typeof v==='string' ? v.includes(unknown+'\u0004') :
  !!v && typeof v==='object' && Object.values(v).some(unversioned);
// @implements DI-013
function sourceChild(raw:any,value:any,key:string){
  if(Array.isArray(raw) && Array.isArray(value) && value.length!==raw.length)return raw;
  return raw?.[key]??raw;
}
// @implements DI-076
const stronger = (a: Outcome, b: Outcome): Outcome =>
  a === 'changed' || b === 'changed' ? 'changed' : a === 'unknown' || b === 'unknown' ? 'unknown' : 'same';

// @implements DI-013
function context(e: Evaluation) {
  return contexts.get(e) ?? {source: e.template, inputs: {} as Doc, tags: {}, comparisons: {} as Doc, outputs: {} as Doc};
}

// @implements DI-013
function matchesTemplate(a:any,b:any):boolean {
  if(equal(a,b))return true;
  if(typeof a==='string' && typeof b==='string')
    return a===templateText(b);
  return !!a && !!b && typeof a==='object' && typeof b==='object' &&
    Array.isArray(a)===Array.isArray(b) && Object.keys(a).length===Object.keys(b).length &&
    Object.keys(a).every(key=>Object.hasOwn(b,key) && matchesTemplate(a[key],b[key]));
}

// @implements DI-012
function attribute(resource:Doc,key:string){
  const value=resource[key];
  if(key!=='Metadata'||!value||typeof value!=='object'||Array.isArray(value))return value;
  const {SamResourceId,...rest}=value;
  return Object.keys(rest).length?rest:undefined;
}

// @implements DI-013 DI-091
function literalSplit(expr:Doc){
  const literal=(v:unknown)=>typeof v==='string' && !v.includes('{{resolve:');
  const select=expr['Fn::Select'];
  if(select && !literal(select[0]) && typeof select[0]!=='number')return false;
  const split=(select?select[1]:expr)?.['Fn::Split'];
  return Array.isArray(split) && split.length===2 && split.every(literal) && Object.keys(expr).length===1;
}

// @implements DI-015 DI-014 DI-013
function compare(before: Evaluation, after: Evaluation, a: any, b: any, rawA: any, rawB: any, resource?:{id:string;other:boolean}): Outcome {
  if(resource && rawB && typeof rawB==='object' && contexts.get(before)?.deployed){
    if(literalSplit(rawB) && !uncertain(b)){
      // Text lost in unselected elements cannot change a known selection.
      if(equal(a,b))return 'same';
      if(equal(rawA,rawB)){
        if(a===lostEquality)return 'same';
      }else if(matchesTemplate(rawA,rawB)){
        (after.uncheckedText??=new Set()).add(resource.id);
        return 'unknown';
      }
    }
    // Compare known Base64 payloads before encoding, retaining the original expressions for dependencies.
    if(rawB['Fn::Base64']!==undefined && rawA?.['Fn::Base64']!==undefined &&
      typeof a==='string' && typeof b==='string' && a!==b && !uncertain(a) && !uncertain(b)){
      a=Buffer.from(a,'base64').toString();
      b=Buffer.from(b,'base64').toString();
    }
  }
  if(a===lostEquality && resource)(after.uncheckedText??=new Set()).add(resource.id);
  let substituted=false;
  function lostText(old:any,next:any){
    if(!contexts.get(before)?.deployed || !matchesTemplate(old,next))return false;
    substituted=true;
    return true;
  }
  if (!equal(a,b)) {
    if (a && b && typeof a==='object' && typeof b==='object' && Array.isArray(a)===Array.isArray(b)) {
      let result: Outcome='same';
      for(const key of new Set([...Object.keys(a),...Object.keys(b)])){
        if(!Object.hasOwn(a,key) || !Object.hasOwn(b,key))return 'changed';
        const diff=compare(before,after,a[key],b[key],sourceChild(rawA,a,key),sourceChild(rawB,b,key),resource);
        if(diff==='changed')return diff;
        result=stronger(result,diff);
      }
      return result;
    }
    if(typeof a!=='string' || typeof b!=='string' || !lostText(a,b)){
      // SAM stores unresolved managed policy names directly in the expanded template.
      if(a===rawA && b===rawB && typeof a==='string' && typeof b==='string'
        && a.startsWith(unknown) && b.startsWith(unknown) && a.length>unknown.length && b.length>unknown.length)
        return 'changed';
      if(!uncertain(a)&&!uncertain(b))return 'changed';
      if(resource)resource.other=true;
      return 'unknown';
    }
  } else if (!uncertain(a)) return 'same';
  if (!equal(rawA, rawB) && !lostText(rawA,rawB)) return 'changed';
  const prev = context(before), next = context(after);
  const params = new Set<string>(), conditions = new Set<string>();
  function collect(node: any) {
    references(node, id => {
      if (Object.hasOwn(next.inputs, id) || Object.hasOwn(prev.inputs, id)) params.add(id);
    }, id => {
      if (conditions.has(id)) return;
      conditions.add(id);
      collect(next.source.Conditions?.[id]);
    });
  }
  collect(rawB);
  for (const id of conditions) {
    const old=prev.source.Conditions?.[id], fresh=next.source.Conditions?.[id];
    if (!equal(old,fresh) && !lostText(old,fresh)) return 'changed';
  }
  const source = JSON.stringify(rawB) ?? '';
  if (source.includes('Fn::FindInMap') || conditions.size) {
    if (!equal(prev.source.Mappings,next.source.Mappings) && !lostText(prev.source.Mappings,next.source.Mappings)) return 'changed';
    collect(next.source.Mappings);
  }
  let outcome: Outcome = unversioned(b) ? 'unknown' : 'same';
  for (const id of params) {
    if(before.inputOrigins?.get(id)!==after.inputOrigins?.get(id)){
      outcome='unknown';
      continue;
    }
    const different=!equal(prev.inputs[id],next.inputs[id]);
    if (next.source.Parameters?.[id]?.Type?.startsWith('AWS::SSM::Parameter::Value')) {
      if(different){outcome='unknown';continue;}
      const same = next.comparisons[id];
      if (same === false) return 'changed';
      if (same !== true) outcome = 'unknown';
    } else if(different)return 'changed';
  }
  if(resource && outcome==='unknown')resource.other=true;
  if(substituted){
    if(resource)(after.uncheckedText??=new Set()).add(resource.id);
    return 'unknown';
  }
  return outcome;
}

// @implements DI-017
function dependency(input: any, known: Map<string, Candidate>, after: Evaluation): Outcome {
  let result: Outcome = 'same';
  references(input, (id, attribute) => {
    const projected=after.impacts?.get(attribute?id+'.'+attribute:id);
    if(projected){result=stronger(result,projected);return;}
    const target = known.get(id);
    if (!target) return;
    const alternatives = target.possible ?? [target];
    const impacts = alternatives.map(({change}): Outcome => {
      if (change === 'none') return 'same';
      if (change !== 'update') return 'changed';
      if (!attribute || ['Name', 'Arn', 'QueueUrl', target.type.split('::').at(-1) + 'Name'].includes(attribute)) return 'same';
      if(contexts.get(after)?.schemas[target.type]?.primaryIdentifier?.includes('/properties/'+attribute))return 'same';
      return 'unknown';
    });
    result = stronger(result, impacts.every(v => v === impacts[0]) ? impacts[0] : 'unknown');
  });
  return result;
}

// @implements DI-012
export function fieldChanged(before:Evaluation,after:Evaluation,known:Map<string,Candidate>,id:string,key:string){
  const prev=context(before).source.Resources[id]?.Properties?.[key];
  const next=context(after).source.Resources[id]?.Properties?.[key];
  const a=before.template.Resources[id]?.Properties?.[key];
  const b=after.template.Resources[id]?.Properties?.[key];
  const diff=compare(before,after,a,b,prev,next);
  if(diff==='changed')return true;
  const result=stronger(diff,dependency(next,known,after));
  return result==='unknown'?undefined:result==='changed';
}

// @implements DI-077
function projectValue(before:Evaluation,after:Evaluation,known:Map<string,Candidate>,
    previous:unknown,source:unknown,prior:unknown,value:unknown,recorded:unknown,undecided=false){
  const impact=dependency(source,known,after);
  const stable=!undecided && impact==='same' && equal(source,previous) &&
    compare(before,after,prior,value,previous,source)==='same';
  return {impact,stable,value:stable && recorded!=null?recorded:value};
}

// @implements DI-077
export function projectParameters(before:Evaluation,after:Evaluation,items:Candidate[],id:string,
    parameters:Doc,current?:import('./model.js').Stack){
  const known=new Map(items.map(c=>[c.logicalId,c]));
  const params=(t:Doc)=>t.Resources[id]?.Properties?.Parameters;
  const old=params(context(before).source),source=params(context(after).source);
  const origins=new Map<string,string>();
  const impacts=new Map<string,Outcome>();
  for(const [key,next] of Object.entries(parameters)){
    const {stable,value,impact}=projectValue(before,after,known,sourceChild(old,params(before.template),key),
      sourceChild(source,parameters,key),params(before.template)?.[key],next,current?.parameters[key]);
    parameters[key]=value;
    if(impact!=='same')impacts.set(key,impact);
    if(uncertain(value)){
      const prior=current?.inputOrigins?.get(key);
      if(!stable)origins.set(key,String(Number(prior??0)+1));
      else if(prior)origins.set(key,prior);
    }
  }
  return {origins,impacts};
}

// @implements DI-077
export function projectOutputs(before:Evaluation,after:Evaluation,items:Candidate[],deployed?:Record<string,string>,published?:Record<string,string>){
  const known=new Map(items.map(c=>[c.logicalId,c]));
  const values:Record<string,string>={};
  const exports={...after.exports};
  const changedUnknownOutputs=new Set<string>();
  for(const [key,out] of Object.entries<Doc>(after.template.Outputs??{})){
    const source=context(after).source.Outputs?.[key]?.Value;
    const previous=context(before).source.Outputs?.[key]?.Value;
    const prior=before.template.Outputs?.[key]?.Value;
    const recorded=deployed?.[key] ?? (out.Export?.Name!=null ? published?.[out.Export.Name] : undefined);
    if(contexts.get(before)?.deployed && !equal(prior,out.Value) && matchesTemplate(prior,out.Value)){
      (after.undecidedOutputs??=new Set()).add(key);
      if(out.Export?.Name!=null)(after.ambiguousExports??=new Set()).add(out.Export.Name);
    }
    const {stable,value,impact}=projectValue(before,after,known,previous,source,prior,out.Value,recorded,after.undecidedOutputs?.has(key));
    (after.impacts??=new Map()).set('Outputs.'+key,after.undecidedOutputs?.has(key)?'unknown':impact);
    values[key]=value==null?unknown:String(value);
    if(!stable && uncertain(values[key]))changedUnknownOutputs.add(key);
    if(out.Export?.Name!=null && Object.hasOwn(after.exports,out.Export.Name))
      exports[out.Export.Name]=values[key];
  }
  return {outputs:values,exports,changedUnknownOutputs,undecidedOutputs:after.undecidedOutputs};
}

// @implements DI-022 DI-021
export function exportChange(name: string, before: Evaluation, after: Evaluation, changes: Change[]): Outcome {
  const old = context(before).outputs[name], fresh = context(after).outputs[name];
  const known = new Map(changes.map(c => [c.logicalId, c]));
  const diff = compare(before, after, before.exports[name], after.exports[name], old, fresh);
  if (after.exports[name] === undefined) return 'changed';
  const unresolved = uncertain(before.exports[name]) || uncertain(after.exports[name]);
  return stronger(unresolved && diff === 'changed' ? 'unknown' : diff, dependency(fresh,known,after));
}

// @implements DI-016
function atPath(resource: Doc, path: string): any {
  const keys = path.split('/').slice(1).map(s => s.replaceAll('~1','/').replaceAll('~0','~'));
  if (keys[0] === 'properties') keys[0] = 'Properties';
  if (resource.SamType === 'AWS::Serverless::StateMachine' || resource.Type === 'AWS::Serverless::StateMachine') {
    if (keys[1] === 'StateMachineName' && !Object.hasOwn(resource.Properties ?? {}, keys[1])) keys[1] = 'Name';
    if (keys[1] === 'StateMachineType' && !Object.hasOwn(resource.Properties ?? {}, keys[1])) keys[1] = 'Type';
  }
  function walk(node: any, i: number): any {
    if (i === keys.length || node == null) return node;
    if (node['Fn::If'])return node;
    if (keys[i] === '*') return Object.values(node).map(value => walk(value, i+1));
    return walk(node[keys[i]], i+1);
  }
  return walk(resource, 0);
}

// Only compare the mutable remainder if an uncertain immutable field may be replaced.
// @implements DI-016
function mutablePart(value:any,paths:string[][]):any {
  if(!paths.length || !value || typeof value!=='object')return value;
  const out:Doc=Array.isArray(value)?[]:{};
  for(const [key,item] of Object.entries(value)){
    const matches=paths.filter(p=>p[0]===key || p[0]==='*');
    if(!matches.some(p=>p.length===1))out[key]=mutablePart(item,matches.map(p=>p.slice(1)));
  }
  return out;
}

// @implements DI-018
function outcome(id: string, r: Doc, kind: Change['change'], reason?: string): Change {
  const change: Change = {logicalId:id, type:r.Type, change:kind, handlers:[]};
  if (reason) change.reason = reason;
  if (kind === 'create' || kind === 'replace') change.handlers.push('create');
  if (kind === 'update') change.handlers.push('update');
  if (kind === 'replace' || kind === 'delete') {
    const policy = (kind === 'delete' ? r.DeletionPolicy : r.UpdateReplacePolicy) ?? 'Delete';
    change.oldPolicy = policy;
    if (policy !== 'Retain' && !(kind === 'delete' && policy === 'RetainExceptOnCreate')) change.handlers.push('delete');
  }
  if (r.Type === 'AWS::CDK::Metadata') change.handlers = [];
  return change;
}

// @implements DI-076 DI-017 DI-012 DI-009
export function changes(before: Evaluation, after: Evaluation, env: Environment, stack: string, nestedChanges?:Set<string>): Candidate[] {
  const old: Doc = before.template.Resources ?? {}, fresh: Doc = after.template.Resources ?? {};
  const previous = context(before), next = context(after);
  const tagChange = !equal(previous.tags, next.tags);
  const results = new Map<string, Candidate>();
  const revise = new Map<string, () => Candidate>();
  const dependents = new Map<string, Set<string>>();
  for (const id of new Set([...Object.keys(old), ...Object.keys(fresh)])) {
    const a = old[id], b = fresh[id];
    if (!a || !b) {
      results.set(id, outcome(id, b ?? a, b ? 'create' : 'delete'));
      continue;
    }
    if (a.Type !== b.Type) {
      const message = stack + ': cannot change ' + id + ' from ' + a.Type + ' to ' + b.Type;
      after.findings.push({check:'template', severity:'error', logicalId:id, message});
      results.set(id, outcome(id, b, 'invalid', message));
      continue;
    }
    const rawA = previous.source.Resources[id], rawB = next.source.Resources[id];
    const schema = env.schemas[b.Type];
    const noUpdate = schema?.handlers && !schema.handlers.update;
    const tagged = tagChange && schema?.tagging?.taggable !== false;
    // A remote URL and a local path may refer to the same template.
    const props=(r:Doc)=>b.Type===stackType ? {...r.Properties,TemplateURL:undefined} : r.Properties??{};
    const ambiguity={id,other:false};
    const prop = b.Type===stackType && nestedChanges?.has(childKey(stack,id))?'changed':
      compare(before,after,props(a),props(b),props(rawA),props(rawB),ambiguity);
    const metadata = attrs.slice(1).reduce<Outcome>((acc, key) =>
      stronger(acc, compare(before,after,attribute(a,key),attribute(b,key),attribute(rawA,key),attribute(rawB,key),ambiguity)), 'same');
    const replacing=b.Type===scalingGroup && replaceGroup(b.UpdatePolicy);
    const paths = ['createOnlyProperties','conditionalCreateOnlyProperties'].flatMap(field =>
      (schema?.[field] ?? []).map((path: string) => describe(path,field==='conditionalCreateOnlyProperties')));
    function describe(path:string,conditional:boolean){
      const source=atPath(rawB,path);
      return {path,source,conditional,
        diff:compare(before,after,atPath(a,path),atPath(b,path),atPath(rawA,path),source,ambiguity)};
    }
    if(replacing){
      const triggers=replacing===true?[...scalingFields,'PlacementGroup']:scalingFields;
      for(const key of triggers){
        const path='/properties/'+key;
        const field=paths.find(f=>f.path===path);
        if(!field)paths.push(describe(path,replacing==='unknown'));
        else if(replacing===true)field.conditional=false;
      }
    }
    for (const key of attrs) references(attribute(rawB,key), name => {
      if (!dependents.has(name)) dependents.set(name, new Set());
      dependents.get(name)!.add(id);
    });
    results.set(id, outcome(id,b,'none'));
    revise.set(id, () => {
      let textOnly=!ambiguity.other && !!after.uncheckedText?.has(id);
      function impact(source:any){
        const delta=dependency(source,results,after);
        if(delta!=='same')textOnly=false;
        return delta;
      }
      const properties = stronger(tagged ? 'changed' : prop, impact(props(rawB)));
      let any = stronger(properties, metadata);
      for (const key of attrs.slice(1)) any = stronger(any, impact(attribute(rawB,key)));
      let mustReplace = false, mayReplace = false, conditional = false;
      let reason = tagged ? 'Stack tags changed' : 'Resource attributes or inputs changed';
      const causes=new Set<string>();
      for (const field of paths) {
        const delta = stronger(field.diff, impact(field.source));
        if (delta === 'same') continue;
        any = stronger(any, delta);
        const key=field.path.slice('/properties/'.length);
        if(field.conditional && !replacing && inPlace.get(b.Type)?.has(key) &&
            b.Properties?.[key]!=null &&
            present(after,field.source) && (key!=='MultiAZ' ||
              (!/^aurora/i.test(b.Properties.Engine) && !uncertain(b.Properties.Engine) &&
               !b.Properties.DBClusterIdentifier && fieldChanged(before,after,results,id,'AvailabilityZone')===false)))continue;
        if (delta === 'changed' && !field.conditional) mustReplace = true;
        if (field.conditional) conditional = true;
        mayReplace = true;
        causes.add(field.path);
      }
      if(causes.size)reason='Change at '+[...causes].join(', ');
      if (noUpdate && properties !== 'same') {
        if (properties === 'changed') mustReplace = true;
        mayReplace = true;
        reason = 'No update handler';
      }
      if (mustReplace) return outcome(id,b,'replace',reason);
      if (any === 'same') return outcome(id,b,'none');
      const update=outcome(id,b,'update',reason);
      if(noUpdate)update.handlers=[];
      if (any === 'changed' && !mayReplace) return update;
      const possible: Change[] = [];
      if (any === 'unknown') possible.push(outcome(id,b,'none'));
      let mayUpdate=!mayReplace || metadata!=='same' || (!noUpdate && (conditional || any==='changed'));
      if(!mayUpdate && !noUpdate){
        const fixed=paths.map(p=>p.path.split('/').slice(2));
        const mutable=(r:Doc)=>mutablePart(r.Properties??{},fixed);
        const source=mutable(rawB);
        mayUpdate=compare(before,after,mutable(a),mutable(b),mutable(rawA),source,ambiguity)!=='same' ||
          dependency(source,results,after)!=='same';
      }
      if(mayUpdate)possible.push(update);
      if (mayReplace) possible.push(outcome(id,b,'replace',reason));
      return {...possible.at(-1)!, possible, ...(textOnly && any==='unknown'?{textOnly}:{})};
    });
  }
  // Recheck only the dependents of an operation whose possible effects changed.
  const pending = new Set(revise.keys());
  for (const id of pending) {
    pending.delete(id);
    const updated = revise.get(id)!();
    const initial = results.get(id)!;
    if (initial.change === updated.change && initial.textOnly===updated.textOnly && equal(initial.possible, updated.possible)) continue;
    results.set(id, updated);
    for (const child of dependents.get(id) ?? []) if (child !== id) pending.add(child);
  }
  return [...results.values()];
}
