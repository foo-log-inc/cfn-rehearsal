import {test} from 'node:test';
import assert from 'node:assert/strict';
import {deflateRawSync} from 'node:zlib';
import {mkdtemp,readFile,rm,writeFile,mkdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import * as rules from '../dist/permissions.js';
import {uncoveredProbe,check,checkAliases,checkMappings,checkTargets,download,exercise,finish,hasPath,readSchemas,report,indexService,simulator,templates} from '../scripts/aws-data.mjs';

const type='AWS::Logs::LogGroup';
const fixture={
  typeName:type,properties:{LogGroupName:{},KmsKeyId:{},Rules:{type:'array',items:{$ref:'#/definitions/Rule'}}},
  definitions:{Rule:{properties:{Name:{}}}},
  handlers:{create:{permissions:['logs:CreateLogGroup','logs:AssociateKmsKey']}},
};
const schemas=new Map([[type,fixture]]);
const mapping={...rules,handlerAliases:new Map(),propertyMap:new Map([[type+'/logs:AssociateKmsKey',['KmsKeyId']]]),
  passTo:{},verifiedTargets:new Set([type])};

function archive(schema,method=8){
  const name=Buffer.from('../sample.json');
  const original=Buffer.from(JSON.stringify(schema));
  const data=method===8?deflateRawSync(original):original;
  const local=Buffer.alloc(30),central=Buffer.alloc(46),end=Buffer.alloc(22);
  local.writeUInt32LE(0x04034b50);
  local.writeUInt16LE(name.length,26);
  central.writeUInt32LE(0x02014b50);
  central.writeUInt16LE(method,10);
  central.writeUInt32LE(data.length,20);
  central.writeUInt32LE(original.length,24);
  central.writeUInt16LE(name.length,28);
  end.writeUInt32LE(0x06054b50);
  end.writeUInt16LE(1,10);
  end.writeUInt32LE(local.length+name.length+data.length,16);
  return Buffer.concat([local,name,data,central,name,end]);
}

// @verifies FR-010-02
test('read registry JSON in memory and follow nested references',()=>{
  for(const method of [0,8])assert.deepEqual(readSchemas(archive(fixture,method)),schemas);
  assert.throws(()=>readSchemas(Buffer.from('bad zip')),/ZIP/);
  assert.ok(hasPath(fixture,'Rules.Name=example'));
  assert.ok(!hasPath(fixture,'Rules.Missing'));
  const invalid={...mapping,verifiedTargets:new Set([type,'AWS::Example::MissingTarget']),
    propertyMap:new Map([[type+'/logs:Missing',['Bad']],['AWS::Example::MissingMapping/logs:Write',[]]])};
  const failures=[...checkMappings(invalid,schemas)].join('\n');
  assert.match(failures,/Missing type AWS::Example::MissingTarget/);
  assert.match(failures,/Missing type AWS::Example::MissingMapping/);
  assert.match(failures,/Missing operation AWS::Logs::LogGroup logs:Missing/);
  assert.match(failures,/Missing property AWS::Logs::LogGroup Bad/);
});

// @verifies DI-031-01
test('allow applicability probes, deny evaluations and keep base differences informational',async()=>{
  const simulate=simulator(new Map(),rules.resourcePatternsOverlap);
  for(const [extra,decision] of [[{},'allowed'],[{ContextEntries:[]},'explicitDeny']]){
    const result=await simulate({ActionNames:['logs:CreateLogGroup'],...extra});
    assert.equal(result.EvaluationResults[0].EvalDecision,decision);
  }
  const {changes,errors,targets}=await exercise(mapping,schemas,{permissions:async()=>[]});
  assert.equal(errors.size,0);
  assert.ok(changes.has(type+' logs:CreateLogGroup'));
  assert.ok([...targets].some(t=>t.includes(':log-group:')));
  const broken={...mapping,permissions:async input=>{
    if(input.change.change==='delete')throw Error('example');
    return [{action:'logs:Bad',necessity:'NOT_REQUIRED',severity:'none'},
      {action:'logs:CreateLogGroup',necessity:'REQUIRED',severity:'none'}];
  }};
  const failed=[...(await exercise(broken,schemas)).errors].join('\n');
  assert.match(failed,/unexpected NOT_REQUIRED/);
  assert.match(failed,/passed despite denial/);
  assert.match(failed,/delete empty threw example/);
});

// @verifies DI-029-01
test('match only ARN formats linked to the operation',async()=>{
  const service={Name:'logs',ServiceName:'CloudWatch Logs',Actions:[{Name:'List'},{Name:'Write',Resources:[{Name:'stream'}]}],
    Resources:[{Name:'stream',ARNFormats:['arn:'+'$'+'{Partition}:logs:*:*:log-group:*:log-stream:*']},
      {Name:'group',ARNFormats:['arn:aws:logs:*:*:log-group:*']}]};
  const arn='arn:aws:logs:us-east-1:123456789012:log-group:demo';
  const index=new Map();
  indexService(service,index);
  const stream=arn+':log-stream:one';
  const fallback=[];
  const simulate=simulator(index,rules.resourcePatternsOverlap,a=>fallback.push(a));
  const request={ActionNames:['logs:WRITE','logs:List','logs:Unknown'],ResourceArns:[arn]};
  const decisions=async r=>(await simulate(r)).EvaluationResults.map(v=>v.EvalDecision);
  assert.deepEqual(await decisions(request),['implicitDeny','implicitDeny','allowed']);
  assert.deepEqual(await decisions({...request,ResourceArns:[stream]}),['allowed','implicitDeny','allowed']);
  assert.deepEqual(await decisions({...request,ContextEntries:[]}),Array(3).fill('explicitDeny'));
  assert.deepEqual(fallback,['logs:WRITE']);
  const targets=[['logs:Write',arn],['logs:Write',stream],['other:Write',arn]].map(([a,r])=>JSON.stringify([type,a,r]));
  const {errors,differences}=checkTargets(index,new Set(['logs']),targets,['logs:Old'],rules.resourcePatternsOverlap);
  assert.equal(errors.size,1);
  assert.deepEqual([...differences],[type+' logs:Write '+arn+' no matching ARN format']);
});

// @verifies DI-031-01
test('cover cross-service ARN formats at every wildcard position',()=>{
  const id='${Id}';
  for(const [service,paths] of [
    ['elasticloadbalancing',['app','net'].map(kind=>'loadbalancer/'+kind+'/'+id+'/'+id)],
    ['kafka',['group','topic','transactional-id'].map(kind=>kind+'/'+id+'/'+id+'/'+id)],
    ['wisdom',['ai-agent/'+id+'/'+id+':'+id]],
    ['route53-recovery-control',['routingcontrol','safetyrule'].map(kind=>'controlpanel/'+id+'/'+kind+'/'+id)],
    ['wafv2',['${Scope}/webacl/'+id+'/'+id]],
    ['apigateway',['/restapis/'+id+'/stages/'+id]],
  ])for(const path of paths)assert.equal(uncoveredProbe('other:Use','arn:aws:'+service+':${Region}:${Account}:'+path,rules.probeTargets),undefined,path);
});

// @verifies DI-046-01
test('detect unsupported interior and paired wildcards unless the warning is retained',()=>{
  for(const service of ['elasticloadbalancing','route53-recovery-control','apigateway','kafka','wisdom','wafv2']){
    assert.equal(rules.probePaths(service,'kind/*/name'),undefined);
    assert.equal(rules.probePaths(service,'kind/*/*'),undefined);
    assert.ok(rules.probePaths(service,'kind/*').includes('kind/x'));
    assert.deepEqual(rules.probePaths(service,'kind/name'),['kind/name']);
  }
  for(const missing of ['kind/*/nn','kind/*/*']){
    const prefix='arn:aws:example:us-east-1:123456789012:';
    const check=answer=>uncoveredProbe('other:Use',prefix+'kind/${Id}/${Name}',(_,action,pattern)=>
      pattern===prefix+missing?answer:[prefix+'kind/n/n']);
    assert.equal(check(['kind/n']),prefix+missing);
    assert.equal(check(undefined),undefined);
  }
});

// @verifies DI-031-01
test('check empty region and account fields with literal and wildcard inputs',()=>{
  for(const arn of ['arn:aws:iam::${Account}:role/${Name}','arn:aws:s3:::${Bucket}',
      'arn:aws:apigateway:${Region}::/restapis/${Id}/stages/${Name}'])
    assert.equal(uncoveredProbe('other:Use',arn,rules.probeTargets),undefined);
  assert.equal(uncoveredProbe('other:Use','arn:aws:example:::kind/${Id}',rules.probeTargets),
    'arn:aws:example::*:kind/nn');
});

// @verifies DI-031-01
test('check probes even for services not used by the template',async()=>{
  const result=await check(mapping,null,'',async url=>{
    if(url.endsWith('.zip'))return {data:archive(fixture)};
    if(url.endsWith('/'))return {data:JSON.stringify(['unused','iam','rum','logs'].map(service=>({service,url:'/v1/'+service})))};
    const Name=url.split('/').at(-1);
    const Actions=Name==='unused'?[{Name:'Use',Resources:[{Name:'new'}]}]:[];
    return {data:JSON.stringify({Name,Actions,Resources:[{Name:'new',ARNFormats:['arn:aws:other:${Region}:${Account}:thing/fixed/${Id}']}]})};
  });
  assert.ok(result.errors.some(error=>error.startsWith('Uncovered ARN probe unused:use arn:aws:other:${Region}:${Account}:thing/fixed/${Id} at arn:aws:other:us-east-1:123456789012:thing/*')));
});

// @verifies DI-084-01
test('scan all services and report counts with bounded text and full JSON',async()=>{
  const requested=[];
  const weekly={formats:new Map()};
  const result=await check(mapping,null,"add(role,'logs','logs:CreateLogGroup')",async url=>{
    if(url.endsWith('.zip'))return {data:archive(fixture),etag:'fixture'};
    if(url.endsWith('/'))return {data:JSON.stringify(['logs','unused','iam','rum'].map(service=>({service,url:'/v1/'+service})))};
    const prefix=url.split('/').at(-1);
    requested.push(prefix);
    return {data:JSON.stringify({Name:prefix,ServiceName:'Example',Actions:[{Name:'CreateLogGroup',Resources:[{Name:'other'}]},{Name:'AssociateKmsKey'}],Resources:[{Name:'other',ARNFormats:['arn:aws:other:${Region}:${Account}:thing/${Id}']}]})};
  },weekly);
  assert.ok(weekly.formats.get('other').has('arn:aws:other:${Region}:${Account}:thing/${Id}'));
  assert.equal(weekly.schemas.get(type).typeName,type);
  assert.deepEqual(requested.sort(),['iam','logs','rum','unused']);
  assert.equal(result.version,'fixture');
  assert.equal(result.types,1);
  assert.deepEqual(result.arnDifferences,[]);
  assert.equal(result.fallbacks,1);
  assert.match(report(result,false),/1 type\/action pairs fell back/);
  result.errors=Array.from({length:51},(_,i)=>'error '+i);
  assert.match(report(result,false),/error 49$/);
  assert.deepEqual(JSON.parse(report(result,true)),result);
});

// @verifies DI-084-01
test('reuse a cached response only after the server confirms the ETag',async t=>{
  const dir=await mkdtemp(join(tmpdir(),'aws-data-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  let version='one';
  t.mock.method(globalThis,'fetch',async(url,{headers})=>headers['If-None-Match']===version?
    new Response(null,{status:304}):new Response(version,{headers:{ETag:version}}));
  for(const value of ['one','one','two']){
    version=value;
    const {data,etag}=await download('https://example.invalid/test',dir);
    assert.equal(etag,value);
    assert.equal(data.toString(),value);
  }
});

// @verifies DI-029-01
test('compare LFS bytes and request the source revision only for a changed update',async t=>{
  const dir=await mkdtemp(join(tmpdir(),'aws-cdk-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const old='a'.repeat(40),sha='b'.repeat(40);
  for(const name of ['src','spec','docs'])await mkdir(join(dir,name));
  const files=['NOTICE','spec/design.yaml','docs/judgment.md'];
  for(const name of files)await writeFile(join(dir,name),'awscdk-service-spec/blob/'+old+'/sources/ArnTemplates');
  const data=JSON.stringify({'AWS::Example::Unit':'arn:aws:example:::unit'});
  let reads=0;
  const media='https://media.githubusercontent.com/example/file.json';
  const pointer='version https://git-lfs.github.com/spec/v1\noid sha256:'+'1'.repeat(64)+'\nsize '+data.length+'\n';
  const request=async path=>{
    if(path.startsWith('/commits?')){reads++;return [{sha}];}
    assert.equal(path,'/contents/sources/ArnTemplates/arn-templates.json');
    return {content:Buffer.from(pointer).toString('base64'),download_url:media};
  };
  t.mock.method(globalThis,'fetch',async(url,options)=>{
    assert.equal(url.href,media);
    assert.equal(options.redirect,'error');
    return new Response(data);
  });
  const local=join(dir,'src/arn-templates.json');
  await writeFile(local,data);
  assert.equal(await templates(false,request,dir),undefined);
  assert.equal(await templates(true,request,dir),undefined);
  await assert.rejects(templates(false,async()=>({download_url:'https://example.org/templates'}),dir),/origin/);
  await writeFile(local,'{}');
  assert.deepEqual((await templates(false,request,dir)).types,['AWS::Example::Unit']);
  assert.equal(await readFile(local,'utf8'),'{}');
  assert.equal(reads,0);
  await templates(true,request,dir);
  assert.equal(await readFile(local,'utf8'),data);
  for(const name of files)assert.ok((await readFile(join(dir,name),'utf8')).includes(sha));
  assert.equal(reads,1);
});

// @verifies DI-029-01
test('report unprobed mismatches without counting substitutions in the base version',async()=>{
  const index=new Map();
  indexService({Name:'logs',Actions:[{Name:'CreateLogGroup',Resources:[{Name:'other'}]}],
    Resources:[{Name:'other',ARNFormats:['arn:aws:other:*:*:thing/*']}]},index);
  const current={...mapping,permissions:async()=>[{
    action:'logs:CreateLogGroup',resource:'arn:aws:logs:us-east-1:123456789012:log-group:demo',
    necessity:'REQUIRED',severity:'error',
  }]};
  const run=await exercise(current,schemas,mapping,index);
  assert.equal(run.fallbacks,0);
  const result=checkTargets(index,new Set(['logs']),run.targets,[],rules.resourcePatternsOverlap);
  assert.equal(result.differences.size,1);
  assert.match([...result.differences][0],/logs:CreateLogGroup .* no matching ARN format/);
});

// @verifies DI-084-01
test('report schema-only gaps by pair with all ARNs, but fail on handwritten gaps',async()=>{
  const schema={...fixture,handlers:{create:{permissions:['logs:Old','logs:Other','missing:Create']}}};
  const get=async url=>{
    if(url.endsWith('.zip'))return {data:archive(schema),etag:'fixture'};
    if(url.endsWith('/'))return {data:JSON.stringify(['logs','iam','rum'].map(service=>({service,url:'/v1/'+service})))};
    return {data:JSON.stringify({Name:url.split('/').at(-1),Actions:[]})};
  };
  const model={...mapping,propertyMap:new Map([[type+'/logs:*',[]]]),
    permissions:async()=>['one','two'].map(id=>({action:'logs:Old',resource:'arn:aws:logs:::group:'+id}))};
  const result=await check(model,null,'',get);
  assert.deepEqual(result.errors.filter(e=>!e.startsWith('Missing type ')),[]);
  assert.deepEqual(result.arnDifferences,[]);
  assert.match(report(result,false),/2 schema operations are absent/);
  assert.doesNotMatch(report(result,false),/logs:Old|missing:Create/);
  assert.deepEqual(JSON.parse(report(result,true)).absentSchemaOperations,{
    [type+' logs:Old']:['arn:aws:logs:::group:one','arn:aws:logs:::group:two'],
    [type+' missing:Create']:[],
  });
  model.propertyMap.set(type+'/logs:Old',[]);
  model.propertyMap.set(type+'/missing:*',[]);
  const strict=await check(model,null,"'logs:Other'",get);
  assert.ok(strict.errors.includes('Missing resource action logs:Old'));
  assert.ok(strict.errors.includes('Missing resource action logs:Other'));
  assert.ok(strict.errors.includes('Missing service missing'));
  assert.deepEqual(strict.absentSchemaOperations,{});
});

// @verifies DI-027-01
test('retire aliases when the schema or IAM catalog changes',()=>{
  const aliases=new Map([['logs:CreateLogGroup','logs:Create']]);
  const index=new Map([['logs:create',{}]]);
  assert.equal(checkAliases(aliases,schemas,index).size,0);
  assert.equal(checkMappings({...mapping,handlerAliases:aliases,propertyMap:new Map([[type+'/logs:Create',[]]])},schemas)
    .has('Missing operation '+type+' logs:Create'),false);
  assert.deepEqual([...checkAliases(aliases,new Map(),new Map([['logs:createloggroup',{}]]))],[
    'Missing schema alias logs:CreateLogGroup','Alias is now an IAM action logs:CreateLogGroup',
    'Missing resource action logs:Create',
  ]);
});

// @verifies DI-084-01
test('preserve comparison results on GitHub errors and fail only scheduled updates',async()=>{
  const result={classified:1,excluded:0,notReviewed:[],newTypes:[],version:'fixture',types:1,operations:2,errors:[],arnDifferences:[],changes:{},fallbacks:0,absentSchemaOperations:{}};
  for(const scheduled of [true,false]){
    const opts={'fail-on-update':scheduled};
    const lines=[];
    const log=line=>lines.push(line);
    const failed=async()=>{throw Error('HTTP 403\nAPI unavailable');};
    assert.equal(await finish(result,opts,failed,log),Number(scheduled));
    assert.match(lines[0],/^AWS data fixture/);
    assert.match(lines[1],/HTTP 403 API unavailable/);
    assert.equal(await finish({...result,errors:['bad']},opts,failed,log),1);
    assert.equal(await finish(result,opts,async()=>({types:[],bytes:'{}'}),log,{schemas:new Map(),index:new Map(),formats:new Map()}),0);
    assert.equal(await finish(result,opts,async()=>undefined,log),0);
    assert.equal(await finish(result,{...opts,json:true},failed,log),Number(scheduled));
    assert.equal(JSON.parse(lines.at(-1)).operations,2);
  }
});

// @verifies DI-084-01
test('send optional credentials only to GitHub API requests',async t=>{
  const dir=await mkdtemp(join(tmpdir(),'aws-token-'));
  const previous=process.env.GITHUB_TOKEN;
  t.after(async()=>{
    if(previous===undefined)delete process.env.GITHUB_TOKEN;
    else process.env.GITHUB_TOKEN=previous;
    await rm(dir,{recursive:true,force:true});
  });
  await mkdir(join(dir,'src'));
  await writeFile(join(dir,'src/arn-templates.json'),'{}');
  const media='https://media.githubusercontent.com/example/data';
  const aws='https://aws.example.invalid/';
  const calls=[];
  t.mock.method(globalThis,'fetch',async(url,options)=>{
    const api=new URL(url).origin==='https://api.github.com';
    const authorization=new Headers(options.headers).get('authorization');
    calls.push([api,authorization!==null]);
    if(authorization)assert.ok(authorization==='Bearer '+process.env.GITHUB_TOKEN);
    if(api)return Response.json({download_url:media});
    return new Response('{}');
  });
  for(const present of [false,true]){
    if(present)process.env.GITHUB_TOKEN='example-only';
    else delete process.env.GITHUB_TOKEN;
    await templates(false,undefined,dir);
    await download(aws,dir);
    assert.deepEqual(calls.splice(0),[[true,present],[false,false],[false,false]]);
  }
});

// @verifies DI-084-01 DI-029-01 FR-010-02
test('weekly ARN comparison distinguishes renamed variables, changed paths and reference conflicts',async()=>{
  const type='AWS::DirectoryService::MicrosoftAD';
  const base=JSON.parse(await readFile('src/arn-templates.json','utf8'));
  const result={classified:1,excluded:0,notReviewed:[],newTypes:[],version:'fixture',types:1,operations:1,errors:[],arnDifferences:[],changes:{},fallbacks:0,absentSchemaOperations:{}};
  const weekly={schemas:new Map([[type,{typeName:type,properties:{},handlers:{}}]]),index:new Map(),
    formats:new Map([['ds',new Set([base[type]])]])};
  const run=async value=>{
    const lines=[];
    const candidate={types:[type],bytes:JSON.stringify({...base,[type]:value})};
    const status=await finish(result,{'fail-on-update':true},async()=>candidate,line=>lines.push(line),weekly);
    return {status,text:lines.join('\n')};
  };
  const renamed=await run(base[type].replace('DirectoryId','Id'));
  assert.equal(renamed.status,0,renamed.text);
  assert.match(renamed.text,/MicrosoftAD\nDecisions and ARNs unchanged/);
  const changed=await run(base[type].replace('directory/','new/'));
  assert.equal(changed.status,1);
  assert.match(changed.text,/directory\/demo -> .*new\/demo .*Service Reference: .*directory\//);
  assert.match(changed.text,/npm run update:arn-templates/);
  weekly.formats.set('ds',new Set([base[type].replace('directory/','other/')]));
  const mismatch=await run(base[type].replace('DirectoryId','NewId'));
  assert.equal(mismatch.status,1);
  assert.match(mismatch.text,/no match/);
});

// @verifies DI-029-01 FR-010-02
test('effective ARN paths follow the service reference for changed CDK shapes',async()=>{
  const {resourceIdentity}=await import('../dist/names.js');
  const env={region:'us-east-1',account:'123456789012',partition:'aws',
    stacks:{s:{resources:[{logical_id:'R',physical_id:'id'}]}}};
  for(const [Type,service,path] of [
    ['AWS::DirectoryService::MicrosoftAD','ds','directory/id'],
    ['AWS::RAM::Permission','ram','permission/id'],
    ['AWS::IoTWireless::WirelessDeviceImportTask','iotwireless','ImportTask/id']
  ])assert.equal(resourceIdentity(env,'s','R',{Type,Properties:{}}).arn,'arn:aws:'+service+':us-east-1:123456789012:'+path);
});

// @verifies DI-029-01 FR-010-02
test('reject corrupt CDK responses and surface failed service downloads',async t=>{
  const dir=await mkdtemp(join(tmpdir(),'failed-data-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const request=async()=>({download_url:'https://media.githubusercontent.com/example/file.json'});
  let response;
  t.mock.method(globalThis,'fetch',async()=>response());
  response=()=>new Response('no',{status:503});
  await assert.rejects(templates(false,request),/CDK media: HTTP 503/);
  await assert.rejects(templates(false),/CDK source: HTTP 503/);
  await assert.rejects(download('https://example.invalid/schemas',dir),/HTTP 503/);
  response=()=>{throw Error('offline');};
  await assert.rejects(templates(false),/CDK source: request failed/);
  for(const data of ['{','[]','{}','{"bad":2}']){
    response=()=>new Response(data);
    await assert.rejects(templates(false,request),/JSON|Unexpected ARN/);
  }
});

// @verifies DI-093-01
test('stateful inventory classifies every public name and reports only additions',async t=>{
  const {stateful,excludedTypes}=await import('../dist/data-loss.js');
  assert.equal(stateful.size,179);
  assert.equal(excludedTypes.size,86);
  for(const type of ['AWS::MediaTailor::Channel','AWS::EMRContainers::VirtualCluster']){
    assert.ok(!excludedTypes.has(type));
    assert.ok(!stateful.has(type));
  }
  assert.equal(stateful.intersection(excludedTypes).size,0);
  assert.ok(!stateful.has('AWS::CloudFormation::Stack'));
  for(const name of ['AWS::EC2::Instance','AWS::Cloud9::EnvironmentEC2','AWS::Location::Tracker'])assert.ok(stateful.has(name));
  assert.ok(stateful.has('AWS::S3::Bucket')&&stateful.has('AWS::CloudHSM::Cluster'));
  const candidate='AWS::New::Unfamiliar';
  const result=await check(mapping,null,'',async url=>{
    if(url.endsWith('.zip'))return {data:archive({...fixture,typeName:candidate})};
    if(url.endsWith('/'))return {data:'[]'};
    return {data:JSON.stringify({Actions:[]})};
  });
  assert.ok(result.errors.includes('Missing type AWS::S3::Bucket'));
  assert.deepEqual(result.notReviewed,[candidate]);
  assert.deepEqual(result.newTypes,[candidate]);
  assert.match(report(result,false),/Stateful types: 0 classified, 0 excluded, 1 not reviewed/);
  assert.ok(result.missingExclusions.includes('AWS::EC2::RouteTable'));
  assert.match(report(result,false),/Missing excluded types: .*AWS::EC2::RouteTable/);
  const known=await check(mapping,null,'',async url=>{
    if(url.endsWith('.zip'))return {data:archive({...fixture,typeName:'AWS::EC2::RouteTable'})};
    if(url.endsWith('/'))return {data:'[]'};
    return {data:JSON.stringify({Actions:[]})};
  });
  assert.deepEqual(known.notReviewed,[]);
  assert.deepEqual(known.newTypes,[]);
  assert.equal(known.excluded,1);
  assert.ok(!known.missingExclusions.includes('AWS::EC2::RouteTable'));
  assert.match(report(result,false),/New public types: AWS::New::Unfamiliar/);
  const {inventory,updateReviewedTypes}=await import('../scripts/aws-data.mjs');
  const dir=await mkdtemp(join(tmpdir(),'review-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const file=join(dir,'baseline.txt');
  await updateReviewedTypes(async()=>({data:archive({...fixture,typeName:candidate})}),file);
  const value=await readFile(file,'utf8');
  assert.match(value,/^[0-9a-f]{12}\n$/);
  const types=['AWS::S3::Bucket','AWS::EC2::RouteTable',candidate];
  const reviewed=new Set((await readFile('scripts/reviewed-type-hashes.txt','utf8')).trim().split('\n'));
  reviewed.add(value.trim());
  const snapshot=inventory(new Set(types),stateful,excludedTypes,reviewed);
  assert.equal(snapshot.classified,1);
  assert.equal(snapshot.excluded,1);
  assert.deepEqual(snapshot.newTypes,[]);
  assert.deepEqual(snapshot.notReviewed,[candidate]);
  assert.doesNotMatch(report({...result,...snapshot},false),/AWS::New::Unfamiliar/);
  assert.deepEqual(JSON.parse(report({...result,...snapshot},true)).notReviewed,[candidate]);
});

// @verifies DI-027-01
test('count all handler occurrences, including read and list, across every public type',async()=>{
  const {handlerInventory}=await import('../scripts/aws-data.mjs');
  const action='vpc-lattice:AssociateViaAWSService-EventsAndStates';
  const inputs=new Map([['AWS::Events::Connection',{handlers:{create:{permissions:[action]},update:{permissions:[action]}}}],
    ['AWS::Logs::LogGroup',{handlers:{read:{permissions:['s3:REST.PUT.OBJECT','iam:ListRoles']}}}],
    ['AWS::Logs::AccountPolicy',{handlers:{list:{permissions:['s3:REST.PUT.OBJECT','bad']}}}],
    ['AWS::CloudFormation::ResourceDefaultVersion',{handlers:{delete:{permissions:['']}}}]]);
  assert.deepEqual(handlerInventory(rules,inputs),{excluded:{'s3:REST.PUT.OBJECT':2,'':1},unknown:{bad:1},reviewed:1,unchecked:['vpc-lattice']});
});

// @verifies DI-093-02 DI-094-01
test('the guide lists every covered operation and excludes reviewed configuration types',async()=>{
  const {dataLoss,stateful,excludedTypes}=await import('../dist/data-loss.js');
  const additions=JSON.parse(await readFile('src/stateful-additions.json','utf8'));
  const guide=await readFile('docs/guide.md','utf8');
  const rows=guide.split('\n').filter(line=>line.includes('| `AWS::'));
  assert.deepEqual(rows,[...stateful].sort().map(type=>{
    const operations=additions[type]?.operations;
    const covered=['delete','replace'].filter(op=>!operations||operations[op]);
    return '| '+type.split('::')[1]+' | `'+type+'` | '+covered.join(', ')+' |';
  }));
  assert.ok(stateful.has('AWS::KinesisFirehose::DeliveryStream'));
  const result={summary:{}},findings=[];
  const changes=[...excludedTypes].flatMap(type=>['delete','replace'].map(change=>({type,logicalId:'Unit',change,handlers:['delete']})));
  const check=dataLoss([],result);
  check.check({stack:'app',changes,findings},1);
  check.finish();
  assert.deepEqual(findings,[]);
  assert.equal(result.unchecked,undefined);
});

// @verifies DI-093-02 DI-094-01
test('deletion distinguishes cascading loss, preserved data and unknown effects',async()=>{
  const {dataLoss}=await import('../dist/data-loss.js');
  const blocked=['AWS::Lightsail::Domain'];
  const excluded=[
    'AWS::DMS::ReplicationInstance',
    'AWS::MSK::Channel',
    'AWS::S3::AccessGrantsInstance'
  ];
  const unknown=[
    'AWS::Route53::CidrCollection',
    'AWS::Panorama::ApplicationInstance',
    'AWS::ResourceExplorer2::Index',
    'AWS::Connect::Workspace',
    'AWS::CloudFront::TrustStore',
    'AWS::ElasticLoadBalancingV2::TrustStore',
    'AWS::WorkSpacesWeb::TrustStore',
    'AWS::SageMaker::CodeRepository',
    'AWS::KinesisVideo::SignalingChannel',
    'AWS::MediaPackage::Channel',
    'AWS::MediaPackageV2::Channel',
    'AWS::NetworkManager::ContextStore',
    'AWS::SES::MailManagerAddonInstance'
  ];
  for(const type of [...blocked,...excluded,...unknown]){
    const result={summary:{}},findings=[];
    const check=dataLoss([],result);
    check.check({stack:'app',changes:[{type,logicalId:'Unit',change:'delete',handlers:['delete']}],findings},1);
    check.finish();
    assert.deepEqual(findings.map(f=>f.severity),blocked.includes(type)?['error']:[],type);
    assert.deepEqual(result.unchecked,unknown.includes(type)?['app: stored data not reviewed for delete Unit ('+type+')']:undefined,type);
  }
});
