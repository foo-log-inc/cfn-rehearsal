import {hash} from 'node:crypto';
import {inflateRawSync} from 'node:zlib';
import {cp,mkdtemp,rm,mkdir,readFile,writeFile,rename} from 'node:fs/promises';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {parseArgs} from 'node:util';

// @implements DI-024
const schemasURL='https://schema.cloudformation.us-east-1.amazonaws.com/CloudformationSchema.zip';
// @implements DI-029
const servicesURL='https://servicereference.us-east-1.amazonaws.com/';
// @implements DI-029
const upstream='https://api.github.com/repos/cdklabs/awscdk-service-spec';
// @implements DI-029
const source='sources/ArnTemplates/arn-templates.json';

// @implements DI-024
class Unavailable extends Error {}
// Store validators and payload together so an interrupted refresh cannot pair different versions.
// @implements DI-024
export async function download(url,dir='.cache'){
  const file=resolve(dir,encodeURIComponent(url));
  const cached=await readFile(file).catch(e=>{if(e.code!=='ENOENT')throw e;});
  const split=cached?.indexOf(10);
  const meta=cached && JSON.parse(cached.subarray(0,split));
  let data,headers;
  try{
    const response=await fetch(url,{redirect:'error',headers:meta?.etag?{'If-None-Match':meta.etag}:{}});
    if(response.status===304 && meta)return {...meta,data:cached.subarray(split+1)};
    if(!response.ok)throw Error('HTTP '+response.status);
    headers=response.headers;
    data=Buffer.from(await response.arrayBuffer());
  }catch(error){
    throw new Unavailable(url+' '+error.message);
  }
  const info={etag:headers.get('etag'),modified:headers.get('last-modified')};
  await mkdir(dir,{recursive:true});
  const temp=file+'.'+process.pid;
  await writeFile(temp,Buffer.concat([Buffer.from(JSON.stringify(info)+'\n'),data]));
  await rename(temp,file);
  return {...info,data};
}

// Read the central directory, including entries with data descriptors. Never extract paths.
// @implements DI-024
export function readSchemas(zip){
  const end=zip.lastIndexOf(Buffer.from('PK\x05\x06'));
  if(end<0)throw Error('Missing ZIP directory');
  const schemas=new Map();
  let p=zip.readUInt32LE(end+16);
  for(let i=0;i<zip.readUInt16LE(end+10);i++){
    if(zip.readUInt32LE(p)!==0x02014b50)throw Error('Invalid ZIP directory');
    const method=zip.readUInt16LE(p+10),size=zip.readUInt32LE(p+20),length=zip.readUInt16LE(p+28);
    const offset=zip.readUInt32LE(p+42);
    const name=zip.toString('utf8',p+46,p+46+length);
    p+=46+length+zip.readUInt16LE(p+30)+zip.readUInt16LE(p+32);
    if(!name.endsWith('.json'))continue;
    if(zip.readUInt32LE(offset)!==0x04034b50 || ![0,8].includes(method))throw Error('Unsupported ZIP entry');
    const start=offset+30+zip.readUInt16LE(offset+26)+zip.readUInt16LE(offset+28);
    const bytes=zip.subarray(start,start+size);
    const schema=JSON.parse((method===8?inflateRawSync(bytes):bytes).toString('utf8'));
    if(!schema.typeName || schemas.has(schema.typeName))throw Error('Missing or duplicate type in '+name);
    schemas.set(schema.typeName,schema);
  }
  if(!schemas.size)throw Error('No CloudFormation schemas');
  return schemas;
}

// @implements DI-029
async function github(path){
  const token=process.env.GITHUB_TOKEN;
  let response;
  try{
    response=await fetch(upstream+path,{redirect:'error',headers:token?{Authorization:'Bearer '+token}:{}});
  }catch{
    throw Error('CDK source: request failed');
  }
  if(!response.ok)throw Error('CDK source: HTTP '+response.status);
  return response.json();
}
// @implements DI-029
export async function templates(update,request=github,dir='.'){
  const {download_url}=await request('/contents/'+source);
  const url=new URL(download_url);
  if(url.origin!=='https://media.githubusercontent.com')throw Error('Unexpected CDK media origin');
  const response=await fetch(url,{redirect:'error'});
  if(!response.ok)throw Error('CDK media: HTTP '+response.status);
  const bytes=Buffer.from(await response.arrayBuffer());
  const current=await readFile(resolve(dir,'src/arn-templates.json'));
  if(bytes.equals(current))return;
  const data=JSON.parse(bytes.toString('utf8'));
  if(!data||Array.isArray(data)||!Object.keys(data).length ||
      !Object.values(data).every(v=>typeof v==='string'&&v.startsWith('arn:')))
    throw Error('Unexpected ARN template data');
  if(!update){
    const previous=JSON.parse(current);
    const types=Object.keys({...previous,...data}).filter(type=>data[type]!==previous[type]).sort();
    return {bytes,types};
  }
  const [{sha}]=await request('/commits?path='+source+'&per_page=1');
  if(!/^[0-9a-f]{40}$/.test(sha))throw Error('Missing CDK source revision');
  const notice=await readFile(resolve(dir,'NOTICE'),'utf8');
  const previous=notice.match(/awscdk-service-spec\/blob\/([a-f0-9]{40})\/sources\/ArnTemplates/)[1];
  // The vendored JSON is unmodified. Its source revision lives in the attribution and design.
  const edits=new Map([[resolve(dir,'src/arn-templates.json'),bytes]]);
  for(const file of ['NOTICE','spec/design.yaml','docs/judgment.md']){
    const path=resolve(dir,file);
    const text=file==='NOTICE'?notice:await readFile(path,'utf8');
    if(!text.includes(previous))throw Error('Missing source revision in '+file);
    edits.set(path,text.replaceAll(previous,sha));
  }
  for(const [path,body] of edits)await writeFile(path,body);
  return 'Updated CDK ARN templates to '+sha;
}

// @implements DI-028
export function hasPath(schema,path){
  function visit(node,parts,seen){
    if(!parts.length)return true;
    if(!node || seen.has(node))return false;
    const next=new Set(seen).add(node);
    if(node.$ref?.startsWith('#/')){
      const target=node.$ref.slice(2).split('/').reduce((o,k)=>o?.[k.replaceAll('~1','/').replaceAll('~0','~')],schema);
      if(visit(target,parts,next))return true;
    }
    if(Object.hasOwn(node.properties??{},parts[0]) && visit(node.properties[parts[0]],parts.slice(1),new Set()))return true;
    return [node.items,...node.allOf??[],...node.anyOf??[],...node.oneOf??[]].some(n=>n && visit(n,parts,next));
  }
  return visit(schema,path.split('=')[0].split('.'),new Set());
}

// @implements DI-028
const rumType='AWS::ApplicationSignals::ServiceLevelObjective';
// @implements DI-028
const rumActions=['rum:GetAppMonitor','rum:BatchGetRumMetricDefinitions'];
// @implements DI-028
const mapped=(m,type,action)=>m.propertyMap.has(type+'/'+action) ||
  m.propertyMap.has(type+'/'+action.split(':')[0]+':*') ||
  (action==='iam:PassRole' && Object.hasOwn(m.passTo,type)) ||
  (type===rumType && rumActions.includes(action));

// @implements DI-028
export function checkMappings(m,schemas){
  const errors=new Set();
  function check(type,action,paths){
    const schema=schemas.get(type);
    if(!schema){errors.add('Missing type '+type);return;}
    const actions=Object.values(schema.handlers??{}).flatMap(h=>h.permissions??[]);
    if(!actions.map(a=>m.handlerAliases.get(a)??a).some(a=>m.iamPattern(action,a,'i')||m.iamPattern(a,action,'i')))
      errors.add('Missing operation '+type+' '+action);
    for(const path of paths){
      // UpdatePolicy is a resource attribute outside the registry property tree.
      if(path==='UpdatePolicy.CodeDeployLambdaAliasUpdate')continue;
      if(!hasPath(schema,path))errors.add('Missing property '+type+' '+path+' for '+action);
    }
  }
  for(const [key,paths] of m.propertyMap){
    const [type,action]=key.split('/');
    check(type,action,paths);
  }
  for(const [type,[, ...paths]] of Object.entries(m.passTo))check(type,'iam:PassRole',paths);
  for(const action of rumActions)check(rumType,action,['Sli.SliMetric','RequestBasedSli.RequestBasedSliMetric']
    .flatMap(p=>['MetricSource','KeyAttributes','CompositeSliConfig'].map(k=>p+'.'+k)));
  for(const type of m.verifiedTargets)if(!schemas.has(type))errors.add('Missing type '+type);
  return errors;
}

// @implements DI-084
const unknown='\0*';
// @implements DI-084
const account='123456789012',role='arn:aws:iam::'+account+':role/Demo';
// @implements DI-084
const policy={name:'deny',document:{Version:'2012-10-17',Statement:[{Effect:'Deny',Action:'*',Resource:'*'}]}};
// @implements DI-029
export function indexService(service,index){
  const formats=new Map((service.Resources??[]).map(r=>[r.Name,r.ARNFormats]));
  for(const action of service.Actions){
    const resources=action.Resources??[];
    const patterns=resources.flatMap(r=>formats.get(r.Name)??[]).map(f=>f.replace('${Partition}','aws'));
    index.set((service.Name+':'+action.Name).toLowerCase(),{patterns,hasResources:resources.length>0});
  }
}
// @implements DI-029
const matches=(entry,arn,overlap)=>entry.patterns.some(pattern=>overlap(arn,pattern));

// @implements DI-031
export function simulator(index,overlap,onFallback){
  return async ({ActionNames,ResourceArns,ContextEntries})=>({
    EvaluationResults:ActionNames.map(EvalActionName=>{
      let EvalDecision='explicitDeny';
      if(ContextEntries===undefined){
        const entry=index.get(EvalActionName.toLowerCase());
        EvalDecision=!entry||matches(entry,ResourceArns[0],overlap)?'allowed':'implicitDeny';
        if(EvalDecision==='implicitDeny' && entry?.hasResources)onFallback?.(EvalActionName);
      }
      return {EvalActionName,EvalDecision};
    }),
  });
}
// @implements DI-028
function forms(schema){
  const tags=value=>({Tags:[{Key:'Test',Value:value}]});
  const all=v=>{
    const props=Object.fromEntries(Object.keys(schema.properties??{}).map(k=>[k,k==='Tags'?tags(v).Tags:v]));
    if(schema.typeName==='AWS::Lambda::Function')props.Code={S3Bucket:v,S3Key:v,S3ObjectVersion:v};
    return props;
  };
  const names=v=>Object.fromEntries(Object.keys(schema.properties??{}).filter(k=>k.endsWith('Name')).map(k=>[k,v]));
  return [
    ['empty',{},{}],['name',names('old'),names('new')],['add tags',{},tags('v')],
    ['remove tags',tags('v'),{}],['tag reference',{},tags(unknown)],
    ['all properties',all('old'),all('new')],['all references',all('old'),all(unknown)],
  ];
}

// @implements DI-084
function summarize(rows,includeArn){
  const byAction=new Map();
  for(const {action,necessity,severity,resource} of rows){
    if(!action)continue;
    if(!byAction.has(action))byAction.set(action,new Set());
    byAction.get(action).add(necessity+'/'+severity+(includeArn?' '+(resource??'') : ''));
  }
  return new Map([...byAction].map(([key,set])=>[key,[...set].sort().join(',')]));
}

// @implements DI-084
export async function exercise(m,schemas,base,index=new Map(),includeArn=false){
  const fallbacks=new Set();
  const baseSimulate=simulator(index,m.resourcePatternsOverlap);
  const errors=new Set(),targets=new Set(),changes=new Map();
  let count=0;
  for(const [type,schema] of schemas){
    const env={account,partition:'aws',region:'us-east-1',exports:{},ssm_parameters:[],managed_policies:{},
      schemas:{[type]:schema},stacks:{s:{template:{Resources:{}},parameters:{},tags:{},exports:{},role,
        resources:[{logical_id:'Unit',type,physical_id:'demo'}]}},
      roles:{Demo:{arn:role,trust:{},managed_policy_arns:[],policies:[policy]}}};
    const simulate=simulator(index,m.resourcePatternsOverlap,action=>fallbacks.add(type+' '+action.toLowerCase()));
    const cases=forms(schema);
    for(const handler of ['create','update','delete']){
      for(const [label,x,y] of cases){
        const where=[type,handler,label].join(' ');
        const resource=Properties=>{
          const value={Type:type,Properties};
          if(type==='AWS::Lambda::Alias' && label.startsWith('all ')){
            const name=Properties.FunctionName;
            value.UpdatePolicy={CodeDeployLambdaAliasUpdate:{
              ApplicationName:name,DeploymentGroupName:name,
            }};
          }
          return value;
        };
        const input={env,role,stack:'s',change:{logicalId:'Unit',type,change:handler,handlers:[handler]},
          simulate,localRoles:new Map(),fieldChanged:k=>JSON.stringify(x[k])!==JSON.stringify(y[k]),
          before:handler==='create'?undefined:resource(x),
          after:handler==='delete'?undefined:resource(y)};
        let rows;
        try{rows=await m.permissions(input);}
        catch(error){errors.add(where+' threw '+error.message);continue;}
        const actions=summarize(rows,includeArn);
        count+=actions.size;
        for(const {action,necessity,resource} of rows){
          if(!action)continue;
          if(necessity==='NOT_REQUIRED' && !mapped(m,type,action))
            errors.add(where+' unexpected NOT_REQUIRED '+action);
          if(resource?.startsWith('arn:'))targets.add(JSON.stringify([type,action,resource]));
        }
        if(rows.some(r=>r.necessity==='REQUIRED'||r.necessity==='POSSIBLE') && rows.every(r=>r.severity==='none'))
          errors.add(where+' passed despite denial: '+[...actions.keys()].join(', '));
        if(!base)continue;
        let old;
        try{old=summarize(await base.permissions({...input,simulate:baseSimulate}),includeArn);}
        catch(error){old=new Map([['exception',error.message]]);}
        for(const action of new Set([...old.keys(),...actions.keys()])){
          const from=old.get(action),to=actions.get(action);
          if(from===to)continue;
          const key=type+' '+action;
          if(!changes.has(key))changes.set(key,[]);
          changes.get(key).push({handler,label,from:from??'absent',to:to??'absent'});
        }
      }
    }
  }
  return {errors,targets,changes,count,fallbacks:fallbacks.size};
}

// @implements DI-027
export function checkAliases(aliases,schemas,index){
  const missing=new Set(aliases.keys()),errors=new Set();
  for(const schema of schemas.values()){
    for(const handler of Object.values(schema.handlers??{})){
      for(const action of handler.permissions??[])missing.delete(action);
    }
    if(!missing.size)break;
  }
  for(const action of missing)errors.add('Missing schema alias '+action);
  for(const [source,target] of aliases){
    if(index.has(source.toLowerCase()))errors.add('Alias is now an IAM action '+source);
    if(!index.has(target.toLowerCase()))errors.add('Missing resource action '+target);
  }
  return errors;
}

// Identify service prefixes required by handwritten rules.
// @implements DI-081
export function references(m,sourceText){
  const prefixes=new Set(['iam','rum']);
  const operations=new Set();
  for(const key of m.propertyMap.keys()){
    const action=key.split('/')[1];
    prefixes.add(action.split(':')[0].toLowerCase());
    if(!/[*?]/.test(action))operations.add(action);
  }
  for(const [,s] of sourceText.matchAll(/['"]([a-z0-9-]+:[A-Za-z][A-Za-z0-9]*(?: [a-z0-9-]+:[A-Za-z][A-Za-z0-9]*)*)['"]/g)){
    for(const action of s.split(' ')){
      prefixes.add(action.split(':')[0]);
      operations.add(action);
    }
  }
  return {prefixes,operations};
}

// @implements DI-029
export function checkTargets(index,prefixes,targets,operations,overlap){
  const errors=new Set(),differences=new Set(),absent=new Map(),missing=new Set();
  for(const action of operations){
    if(index.has(action.toLowerCase()))continue;
    errors.add('Missing resource action '+action);
    missing.add(action.toLowerCase());
  }
  for(const key of targets){
    const [type,action,arn]=JSON.parse(key);
    const [svc,name]=action.toLowerCase().split(':');
    if(!prefixes.has(svc) || /[*?]/.test(name))continue;
    const entry=index.get(action.toLowerCase());
    if(!entry){
      if(missing.has(action.toLowerCase()))continue;
      const pair=type+' '+action;
      if(!absent.has(pair))absent.set(pair,[]);
      if(arn)absent.get(pair).push(arn);
    }else if(!matches(entry,arn,overlap)){
      differences.add([type,action,arn,'no matching ARN format'].join(' '));
    }
  }
  return {errors,differences,absent};
}

// Return the first wildcard position for which no probe has the required ARN shape.
// @implements DI-031
export function uncoveredProbe(action,arn,probeTargets){
  const env={region:'us-east-1',account:'123456789012'};
  const variable=/\$\{[^}]*\}/g;
  const [scheme,partition,service,region,account,...rest]=arn.split(':');
  const sample=rest.join(':').replace(variable,'nn');
  const from=sample.search(/[/:]/)+1;
  const pieces=arn.split(variable);
  const escape=s=>s.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
  const format=new RegExp('^'+pieces.map(escape).join('[^/:]+')+'$');
  const prefixes=[];
  for(const r of new Set([region.replace(variable,env.region),'*']))
    for(const a of new Set([account.replace(variable,env.account),'*']))
      prefixes.push([scheme,partition,service,r,a].join(':')+':');
  function missing(path){
    for(const prefix of prefixes){
      const pattern=prefix+path;
      const candidates=probeTargets(env,action,pattern);
      // Undefined keeps the warning without an IAM probe.
      if(candidates!==undefined && !candidates.some(candidate=>format.test(candidate)))return pattern;
    }
  }
  const exact=missing(sample);
  if(exact||!from)return exact;
  for(let i=from;i<=sample.length;i++){
    const pattern=sample.slice(0,i)+'*';
    const miss=missing(pattern);
    if(miss)return miss;
  }
  // Replace one or two disjoint spans, including cuts inside a segment.
  const cuts=[];
  for(let i=from;i<=sample.length;i++)cuts.push(i);
  for(const i of cuts)for(const j of cuts){
    if(j<=i||j===sample.length)continue;
    const head=sample.slice(0,i)+'*';
    const pattern=head+sample.slice(j);
    const miss=missing(pattern);
    if(miss)return miss;
    for(const a of cuts)if(a>j)for(const b of cuts)if(b>a){
      const pair=head+sample.slice(j,a)+'*'+sample.slice(b);
      const gap=missing(pair);
      if(gap)return gap;
    }
  }
}

// @implements DI-093
const baseline=new URL('./reviewed-type-hashes.txt',import.meta.url);
// @implements DI-093
const typeId=type=>hash('sha256',type).slice(0,12);

// @implements DI-093
export async function updateReviewedTypes(get=download,file=baseline){
  const schemas=readSchemas((await get(schemasURL)).data);
  await writeFile(file,[...schemas.keys()].map(typeId).sort().join('\n')+'\n');
}

// @implements DI-093
export function inventory(schemas,stateful,excludedTypes,reviewed){
  const missingExclusions=[...excludedTypes].filter(type=>!schemas.has(type)).sort();
  const notReviewed=[],newTypes=[];
  let classified=0,excluded=0;
  for(const type of schemas.keys()){
    if(stateful.has(type))classified++;
    else if(excludedTypes.has(type))excluded++;
    else notReviewed.push(type);
    if(!reviewed.has(typeId(type)))newTypes.push(type);
  }
  return {classified,excluded,notReviewed:notReviewed.sort(),newTypes:newTypes.sort(),missingExclusions};
}

// @implements DI-084 DI-037 DI-027
export function handlerInventory(m,schemas){
  const services=new Set(),excluded=new Map(),unknown=new Map();
  for(const schema of schemas.values())for(const handler of Object.values(schema.handlers??{})){
    for(const action of handler.permissions??[]){
      const kind=m.handlerAction(action);
      if(kind==='valid')services.add(action.split(':')[0].toLowerCase());
      else{
        const counts=kind==='excluded'?excluded:unknown;
        counts.set(action,(counts.get(action)??0)+1);
      }
    }
  }
  const unchecked=[...services].filter(service=>!m.endpoints.has(service)).sort();
  return {excluded:Object.fromEntries(excluded),unknown:Object.fromEntries(unknown),reviewed:services.size-unchecked.length,unchecked};
}

// @implements DI-084 DI-093
export async function check(m,base,sourceText,get=download,weekly){
  const zip=await get(schemasURL);
  const schemas=readSchemas(zip.data);
  const errors=checkMappings(m,schemas);
  const {stateful,excludedTypes}=await import('../dist/data-loss.js');
  for(const type of stateful)if(!schemas.has(type))errors.add('Missing type '+type);
  const reviewed=new Set((await readFile(baseline,'utf8')).trim().split(/\r?\n/));
  const {prefixes:required,operations}=references(m,sourceText);
  const prefixes=new Set(required),unlisted=new Set();
  const catalog=JSON.parse((await get(servicesURL)).data);
  const urls=new Map(catalog.map(item=>[item.service.toLowerCase(),item.url]));
  const index=new Map();
  for(const type of [...m.verifiedTargets,'AWS::CloudWatch::Dashboard','AWS::Route53::RecordSet',
      'AWS::Lambda::Version','AWS::ApplicationSignals::ServiceLevelObjective']){
    const handlers=schemas.get(type)?.handlers;
    for(const name of ['create','update','delete']){
      for(const action of handlers?.[name]?.permissions??[]){
        const prefix=action.split(':')[0].toLowerCase();
        prefixes.add(prefix);
        if(!urls.has(prefix) && !required.has(prefix))unlisted.add(JSON.stringify([type,action]));
      }
    }
  }
  for(const prefix of required)if(!urls.has(prefix))errors.add('Missing service '+prefix);
  const queue=urls.entries(),coverage=new Map();
  async function scan(){
    for(const [prefix,link] of queue){
      const url=new URL(link,servicesURL);
      if(url.origin!==new URL(servicesURL).origin)throw Error('Unexpected service origin for '+prefix);
      const service=JSON.parse((await get(url.href)).data);
      if(service.Name.toLowerCase()!==prefix)throw Error('Unexpected service for '+prefix);
      if(weekly)for(const resource of service.Resources??[])for(const arn of resource.ARNFormats??[]){
        const serviceName=arn.split(':')[2];
        if(!weekly.formats.has(serviceName))weekly.formats.set(serviceName,new Set());
        weekly.formats.get(serviceName).add(arn);
      }
      const entries=new Map();
      indexService(service,entries);
      for(const [action,entry] of entries){
        if(prefixes.has(prefix))index.set(action,entry);
        for(const format of entry.patterns){
          const svc=format.split(':',3)[2];
          if(!svc||svc.includes('$')||svc.toLowerCase()===prefix)continue;
          if(!coverage.has(format))coverage.set(format,uncoveredProbe(action,format,m.probeTargets));
          const pattern=coverage.get(format);
          if(pattern)errors.add('Uncovered ARN probe '+action+' '+format+' at '+pattern);
        }
      }
    }
  }
  await Promise.all(Array.from({length:Math.min(8,urls.size)},scan));
  for(const error of checkAliases(m.handlerAliases,schemas,index))errors.add(error);
  if(weekly)Object.assign(weekly,{schemas,index});
  const run=await exercise(m,schemas,base,index);
  for(const key of unlisted)run.targets.add(key);
  const result=checkTargets(index,prefixes,run.targets,operations,m.resourcePatternsOverlap);
  for(const error of run.errors)errors.add(error);
  for(const error of result.errors)errors.add(error);
  return {...inventory(schemas,stateful,excludedTypes,reviewed),fallbacks:run.fallbacks,version:zip.modified||zip.etag,types:schemas.size,operations:run.count,
    handlers:handlerInventory(m,schemas),absentSchemaOperations:Object.fromEntries(result.absent),
    errors:[...errors].sort(),arnDifferences:[...result.differences].sort(),changes:Object.fromEntries(run.changes)};
}

// @implements DI-084
export function report(result,json){
  if(json)return JSON.stringify(result);
  const {version,types,operations,errors,arnDifferences,changes}=result;
  const lines=['AWS data '+version+' | '+types+' types | '+operations+' action cases',
    errors.length+' failures, '+arnDifferences.length+' ARN differences, '+Object.keys(changes).length+' changed pairs',
    result.fallbacks+' type/action pairs fell back to * despite having resource types',
    Object.keys(result.absentSchemaOperations).length+' schema operations are absent from the service reference'];
  if(result.handlers){
    const {excluded,unknown,reviewed,unchecked}=result.handlers;
    lines.push('Excluded handler actions: '+JSON.stringify(excluded),'Unrecognized handler actions: '+JSON.stringify(unknown),
      'Service endpoints: '+reviewed+' reviewed, '+unchecked.length+' not reviewed');
  }
  lines.push('Stateful types: '+result.classified+' classified, '+result.excluded+' excluded, '+result.notReviewed.length+' not reviewed');
  if(result.newTypes.length)lines.push('New public types: '+result.newTypes.join(', '));
  if(result.missingExclusions?.length)lines.push('Missing excluded types: '+result.missingExclusions.join(', '));
  const details=[...errors,...arnDifferences.map(d=>'ARN: '+d),
    ...Object.entries(changes).map(([key,cases])=>key+' '+cases.map(c=>c.handler+'/'+c.label+' '+c.from+' -> '+c.to).join('; '))];
  return lines.concat(details.slice(0,50)).join('\n');
}

// @implements DI-029 DI-084
export async function compareTemplates({types,bytes},{schemas,index,formats}){
  await mkdir('build',{recursive:true});
  const dir=await mkdtemp(resolve('build','.arn-check-'));
  try{
    // Use the compiled resolvers and permission rules with only the data file changed.
    await cp('dist',dir,{recursive:true,filter:path=>!path.endsWith('arn-templates.json')});
    await writeFile(resolve(dir,'arn-templates.json'),bytes);
    const load=(root,name)=>import(pathToFileURL(resolve(root,name+'.js')));
    const [current,candidate,oldNames,newNames]=await Promise.all(['permissions','names'].flatMap(
      name=>['dist',dir].map(root=>load(root,name))));
    const subset=new Map(types.filter(type=>schemas.has(type)).map(type=>[type,schemas.get(type)]));
    const run=await exercise(candidate,subset,current,index,true);
    const problems=[...run.errors];
    const env={account,partition:'aws',region:'us-east-1',stacks:{s:{resources:[{logical_id:'Unit',physical_id:'demo'}]}}};
    const shape=arn=>arn.replace(/\$\{([^}]+)\}/g,(_,name)=>
      ({Partition:'aws',Region:env.region,Account:account,AccountId:account}[name]??'demo'));
    for(const type of types){
      const arn=mod=>mod.resourceIdentity(env,'s','Unit',{Type:type,Properties:{}}).arn;
      const before=arn(oldNames),after=arn(newNames);
      const refs=[...formats.get(after.split(':')[2]??before.split(':')[2])??[]];
      const match=refs.find(ref=>shape(ref)===after);
      const decisions=[...run.changes].filter(([key])=>key.startsWith(type+' ')).map(
        ([key,cases])=>key+' '+cases.map(c=>c.from+' -> '+c.to).join(', '));
      if(before!==after||decisions.length||!match){
        const reference=match??refs.filter(ref=>shape(ref)===before).join(', ');
        problems.push(type+' '+before+' -> '+after+' | Service Reference: '+
          (reference||refs.join(', ')||'unavailable')+(match?'':' (no match)')+
          (decisions.length?' | changed decisions: '+decisions.join(', '):''));
      }
    }
    return problems;
  }finally{await rm(dir,{recursive:true,force:true});}
}

// @implements DI-029
export async function finish(result,options,notify=templates,log=console.log,weekly){
  let status=result.errors.length || result.arnDifferences.length?1:0;
  if(!options.json)log(report(result,false));
  let notice;
  try{
    const candidate=await notify(false);
    if(candidate){
      notice='New CDK ARN templates available: '+candidate.types.join(', ');
      if(options['fail-on-update']){
        const problems=await compareTemplates(candidate,weekly);
        if(problems.length){
          status=1;
          notice+='\n'+problems.join('\n')+'\nReview the Service Reference, then run npm run update:arn-templates and correct mismatched formats.';
        }else notice+='\nDecisions and ARNs unchanged.';
      }
    }
  }catch(error){
    if(options['fail-on-update'])status=1;
    notice='CDK ARN template check unavailable: '+error.message.replace(/[\r\n]+/g,' ');
  }
  if(options.json)log(report({...result,notice},true));
  else if(notice)log(notice);
  return status;
}

// @implements DI-084
async function main(){
  const {values}=parseArgs({options:{json:{type:'boolean'},base:{type:'string'},update:{type:'boolean'},'update-reviewed-types':{type:'boolean'},'fail-on-update':{type:'boolean'}}});
  if(values['update-reviewed-types'])return updateReviewedTypes();
  if(values.update){console.log(await templates(true)??'ARN templates are current');return;}
  const load=dir=>import(pathToFileURL(resolve(dir,'permissions.js')));
  const m=await load('dist');
  const base=values.base?await load(values.base):undefined;
  const sourceText=await readFile('dist/resource-actions.js','utf8');
  let result;
  const weekly=values['fail-on-update']?{formats:new Map()}:undefined;
  try{result=await check(m,base,sourceText,download,weekly);}
  catch(error){
    if(!(error instanceof Unavailable))throw error;
    console.error('AWS data unavailable: '+error.message);
    process.exitCode=2;
    return;
  }
  process.exitCode=await finish(result,values,templates,console.log,weekly);
}
// @implements DI-084
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href)await main();
