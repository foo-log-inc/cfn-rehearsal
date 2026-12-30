import {runInNewContext} from 'node:vm';
import {dataLoss} from '../dist/data-loss.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluate, references, unknown } from '../dist/template.js';
import { changes, exportChange, projectOutputs, projectParameters } from '../dist/changes.js';

import { Ledger, outputValues, roleReferences, summarizeSteps } from '../dist/ledger.js';
import { collisionName, overlaps, resourceIdentity } from '../dist/names.js';

const kind = 'Example::Store::Entry';
function environment(schema = {}) {
  return {region:'us-west-2', account:'123456789012', partition:'aws', exports:{},
    stacks:{sample:{parameters:{}, tags:{}, resources:[]}},
    schemas:{[kind]:{handlers:{update:{}}, ...schema}}};
}
const resource = (Properties = {}, extra = {}) => ({Type:kind, Properties, ...extra});
const doc = (Resources, extra = {}) => ({Resources, ...extra});
function diff(a, b, env = environment(), options = {}) {
  const before = evaluate(a, options.old ?? {}, env, 'sample', true);
  const after = evaluate(b, options.next ?? {}, env, 'sample', false, options.explicit, options.tags);
  const results = changes(before, after, env, 'sample');
  const kinds = Object.fromEntries(results.map(c => [c.logicalId,c.change]));
  return {before, after, results, kinds};
}

// @verifies DI-008-01 DI-007-01
test('parameters distinguish obsolete inherited values, defaults and explicit keys', () => {
  const env = environment();
  env.stacks.sample.parameters = {Removed:'old', Existing:'value', Secret:'****'};
  const template = doc({X:resource({a:{Ref:'Existing'},b:{Ref:'Defaulted'},c:{Ref:'Secret'}})}, {
    Parameters:{Existing:{Type:'String'}, Defaulted:{Default:'fresh'}, Secret:{NoEcho:true},
      Required:{Type:'String'}, Choice:{AllowedValues:['valid']}}
  });
  const explicit = {Other:1, Another:2, Choice:'invalid'};
  const e = evaluate(template, {...env.stacks.sample.parameters,...explicit}, env,'sample',false,explicit);
  assert.deepEqual(e.template.Resources.X.Properties,{a:'value',b:'fresh',c:'\0*'});
  assert.equal(e.findings.length,3);
  assert.match(e.findings[0].message,/Other, Another/);
  assert.ok(!e.findings.some(f => f.message.includes('Removed')));
});

// @verifies DI-012-01 DI-009-01
test('tag changes target taggable types and metadata alone does not require replacement', () => {
  const env = environment({handlers:{create:{}}});
  env.stacks.sample.tags = {Site:'blue'};
  env.schemas.Fixed = {tagging:{taggable:false}};
  const source = doc({A:resource(), B:{Type:'Fixed'}});
  assert.deepEqual(diff(source,source,env).kinds, {A:'none',B:'none'});
  assert.deepEqual(diff(source,source,env,{tags:{}}).kinds, {A:'replace',B:'none'});
  const newDoc = doc({A:resource({}, {Metadata:{Marker:'new'}}),B:resource()});
  const out = diff(source,newDoc,env);
  assert.deepEqual(out.kinds, {A:'update',B:'invalid'});
  assert.equal(out.after.findings[0].check,'template');
});

// @verifies DI-011-01 DI-010-01
test('condition flips and indeterminate membership use observed current resources', () => {
  const t = doc({A:resource({}, {Condition:'On'}), B:resource({}, {Condition:'Off'}), C:resource()}, {
    Parameters:{Mode:{NoEcho:true}},
    Conditions:{On:{'Fn::Equals':[{Ref:'Mode'},'yes']},Off:{'Fn::Not':[{Condition:'On'}]}}
  });
  assert.deepEqual(diff(t,t,environment(),{old:{Mode:'no'},next:{Mode:'yes'}}).kinds,
    {A:'create',B:'delete',C:'none'});
  const env = environment();
  env.stacks.sample.resources.push({logical_id:'B',type:kind,physical_id:'b'});
  const out = diff(t,t,env,{old:{Mode:'****'},next:{Mode:'****'}});
  assert.deepEqual(out.kinds,{A:'create',B:'none',C:'none'});
  assert.equal(out.after.findings.filter(f => f.severity === 'warning').length,2);
});

// @verifies DI-014-01 DI-013-01
test('equal unknown expressions depend on nested conditions and used parameters only', () => {
  const t = doc({X:resource({name:{'Fn::If':['Nested',{'Fn::Sub':['${token}',{token:{Ref:'Value'}}]},'x']}})},{
    Parameters:{Unused:{},Value:{},Secret:{NoEcho:true}},
    Conditions:{Hidden:{'Fn::Equals':[{Ref:'Secret'},'s']},Nested:{Condition:'Hidden'}}
  });
  const old = {Unused:'first',Value:'a',Secret:'****'};
  assert.equal(diff(t,t,environment(),{old,next:{...old,Unused:'second'}}).kinds.X,'none');
  assert.equal(diff(t,t,environment(),{old,next:{...old,Value:'b'}}).kinds.X,'update');
});

// @verifies DI-076-01 DI-016-01 DI-015-01
test('SSM and conditional paths distinguish definite from possible replacements', () => {
  const env = environment({createOnlyProperties:['/properties/Items/*/Key'],conditionalCreateOnlyProperties:['/properties/Mode']});
  const make = (value, Mode='a') => doc({A:resource({Items:[{Key:'constant'},{Key:value}],Mode})}, {
    Parameters:{Key:{Type:'AWS::SSM::Parameter::Value<String>',Default:'/example/key'}}
  });
  const t = make({Ref:'Key'});
  const compare = () => diff(t,t,env).results[0];
  env.stacks.sample.ssm_equal = {Key:true};
  assert.equal(compare().change,'none');
  env.stacks.sample.ssm_equal.Key = false;
  assert.equal(compare().change,'replace');
  env.stacks.sample.ssm_equal.Key = null;
  assert.deepEqual(compare().possible.map(x=>x.change),['none','replace']);
  const dynamic = make('{{resolve:ssm:/example/fresh}}');
  assert.deepEqual(diff(dynamic,dynamic,env).results[0].possible.map(x=>x.change),['none','replace']);
  assert.equal(diff(make('one'),make('two'),env).kinds.A,'replace');
  assert.deepEqual(diff(make('one'),make('one','b'),env).results[0].possible.map(x=>x.change), ['update','replace']);
});

// @verifies DI-022-01 DI-017-01
test('replacement propagates transitively through stable names while updates preserve references', () => {
  const env = environment({createOnlyProperties:['/properties/Key']});
  const t = (key,value) => doc({
    Leaf:resource({Key:{Ref:'Middle'}}),Middle:resource({Key:{Ref:'Root'}}),Root:resource({Key:key,Value:value})
  },{Outputs:{Link:{Value:{Ref:'Root'},Export:{Name:'link'}}}});
  const a = t('x',1);
  const updated = diff(a,t('x',2),env);
  assert.deepEqual(updated.kinds, {Leaf:'none',Middle:'none',Root:'update'});
  assert.equal(exportChange('link',updated.before,updated.after,updated.results),'same');
  const replaced = diff(a,t('y',1),env);
  assert.deepEqual(replaced.kinds,{Leaf:'replace',Middle:'replace',Root:'replace'});
  assert.equal(exportChange('link',replaced.before,replaced.after,replaced.results),'changed');
});

// @verifies DI-018-01 FR-017-02
test('deletion and replacement use separate retention rules', () => {
  const env = environment({createOnlyProperties:['/properties/Key']});
  for (const p of ['Retain','RetainExceptOnCreate','Snapshot']) {
    const t = key => doc({X:resource({Key:key},{DeletionPolicy:p,UpdateReplacePolicy:p})});
    assert.deepEqual(diff(t('a'),doc({}),env).results[0].handlers,p==='Snapshot'?['delete']:[]);
    assert.deepEqual(diff(t('a'),t('b'),env).results[0].handlers,p==='Retain'?['create']:['create','delete']);
  }
});

// @verifies DI-055-01 DI-053-01 DI-052-01 DI-051-01 DI-048-01
test('unknown IDs include unselected branches but inactive targets only affect selected branches', () => {
  const t = doc({
    Disabled:resource({}, {Condition:'Off'}),
    Valid:resource({A:{'Fn::If':['Off',{Ref:'Disabled'},'ok']}}),
    Invalid:resource({B:{'Fn::If':['Off',{Ref:'Absent'},'ok']}},{DependsOn:'Disabled'}),
    Index:resource({C:{'Fn::Select':[3,['first']]}}),
    Meta:{Type:'AWS::CDK::Metadata'}
  },{Conditions:{Off:false}});
  const out = diff(doc({}),t);
  assert.deepEqual(out.after.findings.map(f => f.logicalId),['Invalid','Invalid','Index']);
  assert.deepEqual(out.results.find(c => c.logicalId==='Meta').handlers,[]);
  const extended = diff(doc({}),{...t,Transform:'AWS::LanguageExtensions'}).after;
  assert.ok(!extended.findings.some(f=>f.message.includes('Unsupported')));
  assert.ok(extended.findings.some(f=>f.message.includes('Undefined')));
});

// @verifies DI-022-01 DI-016-01
test('SAM machine fields use the original path and unstable outputs depend on updates', () => {
  const Type = 'AWS::StepFunctions::StateMachine';
  const env = environment();
  env.schemas[Type] = {createOnlyProperties:['/properties/StateMachineName'],handlers:{update:{}}};
  const make = (Name, Input) => doc({
    Machine:{Type,SamType:'AWS::Serverless::StateMachine',Properties:{Name,Input}}
  }, {Outputs:{Machine:{Value:{'Fn::GetAtt':['Machine','RevisionId']},Export:{Name:'revision'}}}});
  const a = make('one',1);
  assert.equal(diff(a,make('two',1),env).kinds.Machine,'replace');
  const update = diff(a,make('one',2),env);
  assert.equal(update.kinds.Machine,'update');
  assert.equal(exportChange('revision',update.before,update.after,update.results),'unknown');
});

// @verifies DI-076-01
test('a definite mutable change still requires an update candidate with an uncertain immutable field',()=>{
  const env=environment({createOnlyProperties:['/properties/Key']});
  const make=Color=>doc({Item:resource({Key:'{{resolve:ssm:/key}}',Color})});
  assert.deepEqual(diff(make('red'),make('blue'),env).results[0].possible.map(c=>c.change),['update','replace']);
});

// @verifies DI-013-01 DI-015-01
test('masked values and different SSM names alone cannot establish a definite change',()=>{
  const make=Color=>doc({Item:resource({Nested:{Secret:{Ref:'Value'},Color}})},{Parameters:{Value:{NoEcho:true}}});
  const opts={old:{Value:'****'},next:{Value:'new'},explicit:{Value:'new'}};
  assert.deepEqual(diff(make('red'),make('red'),environment(),opts).results[0].possible?.map(c=>c.change),['none','update']);
  assert.equal(diff(make('red'),make('blue'),environment(),opts).results[0].possible,undefined);
  const t=make('red');
  t.Parameters.Value={Type:'AWS::SSM::Parameter::Value<String>'};
  assert.deepEqual(diff(t,t,environment(),{old:{Value:'/a'},next:{Value:'/b'}}).results[0].possible?.map(c=>c.change),['none','update']);
});

// @verifies DI-013-01
test('scalar parameter numbers compare as deployed strings',()=>{
  const t=doc({Item:resource({Port:{Ref:'Port'}})},{Parameters:{Port:{Type:'Number'}}});
  assert.equal(diff(t,t,environment(),{old:{Port:'5432'},next:{Port:5432}}).kinds.Item,'none');
});

// @verifies DI-017-01
test('an attribute-only change on a type without update never requests an update handler',()=>{
  const env=environment({handlers:{create:{}}});
  const result=diff(doc({A:resource()}),doc({A:resource({}, {Metadata:{Category:'new'},DeletionPolicy:'Retain'})}),env);
  assert.deepEqual(result.results[0].handlers,[]);
});

// @verifies DI-039-01
test('unknown alias and version references cannot become policy wildcards',()=>{
  for(const Type of ['AWS::Lambda::Alias','AWS::Lambda::Version']){
    const t=doc({Item:{Type},Consumer:resource({Target:{Ref:'Item'}})});
    assert.equal(diff(t,t).after.template.Resources.Consumer.Properties.Target,'\0*');
  }
});

// @verifies DI-077-01
test('Ref uses the deployed physical ID, including ARN and generated group IDs',()=>{
  const env=environment();
  for(const [Type,physical_id] of [['AWS::ElasticLoadBalancingV2::TargetGroup','arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/demo/abc'],['AWS::EC2::SecurityGroup','sg-234']]){
    env.stacks.sample.resources=[{logical_id:'Item',type:Type,physical_id}];
    const t=doc({Item:{Type,Properties:{GroupName:'friendly'}},Consumer:resource({Id:{Ref:'Item'}})});
    assert.equal(diff(t,t,env).after.template.Resources.Consumer.Properties.Id,physical_id);
  }
});

// @verifies DI-013-01
test('changed mappings and conditions distinguish equal unresolved expressions',()=>{
  const make=(value,flag)=>doc({X:resource({Data:{'Fn::If':['Gate',{'Fn::FindInMap':['Map','Row','Key']},'off']}})},{
    Parameters:{Token:{NoEcho:true}},Conditions:{Gate:{'Fn::Equals':[{Ref:'Token'},flag]}},
    Mappings:{Map:{Row:{Key:value}}}
  });
  const opts={old:{Token:'****'},next:{Token:'****'}};
  const a=make('old','x');
  for(const b of [make('new','x'),make('old','y')])assert.equal(diff(a,b,environment(),opts).kinds.X,'update');
});

// @verifies DI-052-01
test('inactive targets are conclusive only on a selected branch',()=>{
  const input=condition=>doc({Off:resource({}, {Condition:'Never'}),
    Source:resource({Name:{'Fn::If':['Use',{Ref:'Off'},'safe']}})},
    {Conditions:{Never:false,Use:condition}});
  for(const [condition,expected] of [[true,1],[false,0],[{'Fn::Equals':[{Ref:'AWS::StackId'},'x']},0]]){
    const findings=diff(doc({}),input(condition)).after.findings;
    assert.equal(findings.filter(f=>f.message.includes('inactive')).length,expected);
  }
});

// @verifies DI-076-01
test('two uncertain leaves in a nested list can independently require an update or replacement',()=>{
  const t=doc({A:resource({Items:[{Key:'{{resolve:ssm:/key}}',Label:'{{resolve:ssm:/label}}'}]})});
  const env=environment({createOnlyProperties:['/properties/Items/*/Key']});
  assert.deepEqual(diff(t,t,env).results[0].possible.map(c=>c.change),['none','update','replace']);
});


// @verifies DI-077-01
test('Ref, output parameters, imports and the next deployment share the same identity',()=>{
  const cases=[
    // Type, name property, deployed Ref, explicit creation, renamed replacement, automatic replacement
    ['AWS::S3::Bucket','BucketName','old','first','new','sample-Item-\0*\u0001'],
    ['AWS::IAM::ManagedPolicy','ManagedPolicyName','arn:aws:iam::123456789012:policy/old',
      'arn:aws:iam::123456789012:policy/first','arn:aws:iam::123456789012:policy/new','arn:aws:iam::123456789012:policy/sample-Item-\0*\u0001'],
    ['AWS::SNS::Topic','TopicName','arn:aws:sns:us-west-2:123456789012:old',
      'arn:aws:sns:us-west-2:123456789012:first','arn:aws:sns:us-west-2:123456789012:new','arn:aws:sns:us-west-2:123456789012:sample-Item-\0*\u0001'],
    ['AWS::StepFunctions::StateMachine','StateMachineName','arn:aws:states:us-west-2:123456789012:stateMachine:old',
      'arn:aws:states:us-west-2:123456789012:stateMachine:first','arn:aws:states:us-west-2:123456789012:stateMachine:new',
      'arn:aws:states:us-west-2:123456789012:stateMachine:sample-Item-\0*\u0001'],
    ['AWS::SQS::Queue','QueueName','https://sqs.us-west-2.amazonaws.com/123456789012/old',
      'https://sqs.us-west-2.amazonaws.com/123456789012/first','https://sqs.us-west-2.amazonaws.com/123456789012/new',
      'https://sqs.us-west-2.amazonaws.com/123456789012/sample-Item-\0*\u0001'],
    ['AWS::EC2::SecurityGroup','GroupName','sg-123','\0*\u0002[sample:Item]','\0*\u0002[sample:Item]','\0*\u0002[sample:Item]']
  ];
  for(const [Type,key,physical_id,first,renamed,automatic] of cases){
    for(const [change,name,expected] of [['none','old',physical_id],['update','old',physical_id],
      ['create','first',first],['replace','new',renamed],['replace',undefined,automatic]]){
      const env={...environment(),roles:{},managed_policies:{},ssm_parameters:[]};
      const make=value=>doc({Item:{Type,Properties:value?{[key]:value}:{}},Consumer:resource({Target:{Ref:'Item'}})},
        {Outputs:{Out:{Value:{Ref:'Item'},Export:{Name:'Public'}}}});
      const state=env.stacks.sample;
      state.template=change==='create'?doc({}):make('old');
      if(change!=='create')state.resources=[{logical_id:'Item',type:Type,physical_id}];
      const ledger=new Ledger(env);
      const before=evaluate(state.template,{},env,'sample',true);
      const template=make(name);
      const after=evaluate(template,{},env,'sample',false,{},{},new Map([['Item',[change]]]));
      const items=[{logicalId:'Item',type:Type,change,handlers:change==='replace'?['create','delete']:[]}];
      const next={template,parameters:{},...projectOutputs(before,after,items)};
      ledger.apply([{stack:'sample',changes:items,before,after,next}],1);
      const imported=evaluate(doc({Read:resource({Value:{'Fn::ImportValue':'Public'}})}),{},env,'other',false);
      const args=ledger.parameters({input:{template:'file'},outputs:{Arg:{stack:'sample',key:'Out'}}},[]);
      const label=[Type,change,name].join(' ');
      assert.equal(after.template.Resources.Consumer.Properties.Target,expected,label);
      assert.equal(next.resources[0].physical_id,expected,label);
      assert.equal(next.outputs.Out,expected,label);
      assert.equal(imported.template.Resources.Read.Properties.Value,expected,label);
      assert.equal(args.Arg,expected,label);
    }
  }
});

// @verifies DI-019-01
test('composite identifiers need known components and ordinary wildcards compare literally',()=>{
  const keys=['/properties/UserPoolId','/properties/GroupName'];
  const composite=collisionName({Type:'AWS::Cognito::UserPoolGroup',Properties:{UserPoolId:'\0*',GroupName:'admin'}},
    {primaryIdentifier:keys,createOnlyProperties:keys});
  assert.ok(overlaps(composite.name,composite.name));
  assert.equal(overlaps('sg-\0*\u0002','sg-\0*\u0002'),false);
  assert.equal(overlaps('sample-A-\0*\u0001','sample-A-\0*\u0001'),true);
  assert.equal(overlaps('sample-A-\0*\u0001','sample-B-\0*\u0001'),false);
  assert.equal(overlaps('\0*\u0002[sample:A]','\0*\u0002[sample:A]'),true);
  assert.equal(overlaps('\0*\u0002[sample:A]','\0*\u0002[sample:B]'),false);
  const [change]=diff(doc({X:resource({Resource:'app-*'})}),doc({X:resource({Resource:'web-*'})})).results;
  assert.equal(change.change,'update');
  assert.equal(change.possible,undefined);
});

// @verifies DI-076-01
test('ambiguous replacement keeps only identity fields shared by all outcomes',()=>{
  const env=environment();
  const Type='AWS::IAM::Role';
  env.stacks.sample.resources=[{type:Type,logical_id:'R',physical_id:'Worker',arn:'arn:aws:iam::123456789012:role/old/Worker'}];
  const template=doc({R:{Type,Properties:{RoleName:'Worker',Path:'/new/'}}});
  const result=evaluate(template,{},env,'sample',false,{},{},new Map([['R',['update','replace']]]));
  assert.deepEqual(result.identities.get('R'),{name:'Worker',ref:'Worker',arn:'\0*'});
});

// @verifies DI-008-01
test('AllowedValues checks SSM keys and distinguishes inherited masks from unknown inputs',()=>{
  const env=environment();
  const run=(def,value,explicit={})=>evaluate(doc({},{Parameters:{Input:def}}),{Input:value},env,'sample',false,explicit)
    .findings.map(f=>f.severity);
  const ssm={Type:'AWS::SSM::Parameter::Value<String>',AllowedValues:['/key']};
  assert.deepEqual(run(ssm,'/bad'),['error']);
  assert.deepEqual(run(ssm,'/key'),[]);
  const text={Type:'String',AllowedValues:['blue','green']};
  assert.deepEqual(run(text,'\0*'),['warning']);
  const hidden={...text,NoEcho:true};
  env.stacks.sample.template={Parameters:{Input:hidden}};
  assert.deepEqual(run(hidden,'****'),[]);
  assert.deepEqual(run({...hidden,AllowedValues:['green','blue']},'****'),[]);
  assert.deepEqual(run({...hidden,AllowedValues:['red']},'****'),['warning']);
  assert.deepEqual(run(hidden,'****',{Input:'****'}),['error']);
});

// @verifies DI-076-01
test('dynamic reference uncertainty',async suite=>{
  for(const [label,make] of [['Sub',v=>({'Fn::Sub':'{{resolve:ssm:/app/${Stage}/key'+v+'}}'})],
    ['Join',v=>({'Fn::Join':['',['{{resolve:ssm:/app/',{Ref:'Stage'},'/key'+v+'}}']]})]]){
    await suite.test('unversioned dynamic references built with '+label+' are uncertain',()=>{
      for(const suffix of ['',':2']){
        const t=doc({A:resource({Key:make(suffix)})},{Parameters:{Stage:{Default:'dev'}}});
        assert.equal(diff(t,t).results[0].change,suffix?'none':'update');
      }
    });
  }
});

// @verifies DI-016-01
test('immutable SSM paths',async suite=>{
  for(const nested of [false,true])await suite.test('immutable SSM changes survive '+(nested?'a conditional parent':'an omitted array entry'),()=>{
    const env=environment({createOnlyProperties:[nested?'/properties/Config/Key':'/properties/Items/*/Key']});
    env.stacks.sample.ssm_equal={Input:false};
    const item={Key:{Ref:'Input'}};
    const properties=nested?{Config:{'Fn::If':['Use',item,{Ref:'AWS::NoValue'}]}}:
      {Items:[{'Fn::If':['Use',{Ref:'AWS::NoValue'},item]},{Key:'stable'},item,{Key:'constant'}]};
    const t=doc({A:resource(properties)},{Conditions:{Use:true},Parameters:{Input:{Type:'AWS::SSM::Parameter::Value<String>',Default:'/id'}}});
    const next=structuredClone(t);
    if(!nested)next.Resources.A.Properties.Items[3].Key='{{resolve:ssm:/later}}';
    const result=diff(t,next,env).results[0];
    assert.equal(result.change,'replace');
    assert.equal(result.possible,undefined);
  });
});

// @verifies DI-029-01 DI-077-01
test('identity uses recorded ARNs, template variables and scoped service patterns',()=>{
  const env=environment();
  const arn=(Type,Properties,physical_id)=>{
    env.stacks.sample.resources=physical_id?[{logical_id:'Unit',type:Type,physical_id}]:[];
    return resourceIdentity(env,'sample','Unit',{Type,Properties}).arn;
  };
  const prefix='arn:aws:elasticloadbalancing:us-west-2:123456789012:';
  const lb=prefix+'loadbalancer/app/front/abc';
  assert.equal(arn('AWS::ElasticLoadBalancingV2::LoadBalancer',{},lb),lb);
  assert.equal(arn('AWS::ElasticLoadBalancingV2::LoadBalancer',{Name:'front',Type:'network'}),prefix+'loadbalancer/net/front/\0*');
  assert.equal(arn('AWS::ElasticLoadBalancingV2::Listener',{LoadBalancerArn:lb}),prefix+'listener/app/front/abc/\0*');
  assert.equal(arn('AWS::ElasticLoadBalancingV2::TargetGroup',{Name:'tasks'}),prefix+'targetgroup/tasks/\0*');
  assert.equal(arn('AWS::ECS::Service',{Cluster:'arn:aws:ecs:us-west-2:123456789012:cluster/blue',ServiceName:'api'}),
    'arn:aws:ecs:us-west-2:123456789012:service/blue/api');
  assert.equal(arn('AWS::IAM::InstanceProfile',{InstanceProfileName:'Worker',Path:'/jobs/'}),
    'arn:aws:iam::123456789012:instance-profile/jobs/Worker');
  assert.equal(arn('AWS::SSM::Parameter',{Name:'/jobs/queue'}),'arn:aws:ssm:us-west-2:123456789012:parameter/jobs/queue');
  assert.equal(arn('AWS::EC2::SecurityGroup',{GroupName:'web'},'sg-123'),'arn:aws:ec2:us-west-2:123456789012:security-group/sg-123');
  const regional=(service,path)=>'arn:aws:'+service+':us-west-2:123456789012:'+path;
  const rule='AWS::Events::Rule';
  assert.equal(arn(rule,{Name:'r1',EventBusName:regional('events','event-bus/bus1')}),regional('events','rule/bus1/r1'));
  assert.equal(arn(rule,{},'bus1|r1'),regional('events','rule/bus1/r1'));
  assert.equal(arn(rule,{Name:'r1',EventBusName:'default'}),regional('events','rule/r1'));
  assert.equal(arn('AWS::DynamoDB::GlobalTable',{TableName:'t1'},'x|y'),regional('dynamodb','table/t1'));
  assert.equal(arn('AWS::DynamoDB::GlobalTable',{},'x|y'),regional('dynamodb','table/\0*'));
  assert.equal(arn('AWS::RDS::DBInstance',{DBInstanceIdentifier:'db1'}),regional('rds','db:db1'));
  assert.equal(arn('AWS::RDS::DBCluster',{DBClusterIdentifier:'db2'}),regional('rds','cluster:db2'));
  assert.equal(arn('AWS::ECS::TaskDefinition',{Family:'jobs'}),regional('ecs','task-definition/jobs:\0*'));
  for(const FunctionName of ['fn',regional('lambda','function:fn')])
    assert.equal(arn('AWS::Lambda::Alias',{FunctionName,Name:'live'}),regional('lambda','function:fn:live'));
  assert.equal(arn('AWS::Lambda::LayerVersion',{LayerName:'lib'}),regional('lambda','layer:lib:\0*'));
  assert.equal(arn('AWS::Scheduler::Schedule',{Name:'s',GroupName:'g'}),regional('scheduler','schedule/g/s'));
  assert.equal(arn('AWS::AutoScaling::AutoScalingGroup',{AutoScalingGroupName:'web'}),
    regional('autoscaling','autoScalingGroup:\0*:autoScalingGroupName/web'));
});

// @verifies DI-013-01 DI-017-01 DI-022-01
test('only deployed question marks can represent lost non-ASCII literals',()=>{
  const make=Description=>doc({X:resource({Description})});
  const old=make('a??'),next=make('a日本');
  const first=diff(old,next);
  assert.deepEqual(first.results[0].possible.map(c=>c.change),['none','update']);
  assert.deepEqual([...first.after.uncheckedText],['X']);
  assert.equal(diff(old,make('b日本')).kinds.X,'update');
  assert.equal(diff(old,make('a?')).kinds.X,'update');
  assert.equal(diff(old,old).after.uncheckedText,undefined);
  assert.equal(diff(next,next).after.uncheckedText,undefined);
  assert.equal(diff(make([{nested:'??'}]),make([{nested:'😀—'}])).kinds.X,'update');
  const sub=text=>make({'Fn::Sub':text+'-${AWS::Region}'});
  assert.equal(diff(sub('?'),sub('日')).kinds.X,'update');
  const unresolved=text=>doc({X:resource({Description:{'Fn::Sub':text+'-${Secret}'}})},
    {Parameters:{Secret:{NoEcho:true}}});
  const masked={Secret:'****'};
  const raw=diff(unresolved('?'),unresolved('日'),environment(),{old:masked,next:masked});
  assert.equal(raw.kinds.X,'update');
  assert.deepEqual([...raw.after.uncheckedText],['X']);
  const env=environment();
  env.stacks.sample.inputOrigins=new Map();
  assert.equal(diff(old,next,env).kinds.X,'update');
});

// @verifies DI-012-01
test('ignore only the SAM build resource ID on either side',()=>{
  const make=Metadata=>doc({X:resource({},Metadata?{Metadata}:{})});
  const built=make({SamResourceId:'X'});
  assert.equal(diff(built,make()).kinds.X,'none');
  assert.equal(diff(make(),built).kinds.X,'none');
  assert.equal(diff(built,make({SamResourceId:'Y'})).kinds.X,'none');
  assert.equal(diff(built,make({SamResourceId:'X',Other:1})).kinds.X,'update');
  assert.equal(built.Resources.X.Metadata.SamResourceId,'X');
});

// @verifies DI-017-01
test('in-place updates preserve primary identifier exports',()=>{
  const env=environment({primaryIdentifier:['/properties/FunctionARN']});
  const make=Code=>doc({Unit:resource({Code})},{Outputs:{Id:{Value:{'Fn::GetAtt':['Unit','FunctionARN']},Export:{Name:'out'}}}});
  const {before,after,results}=diff(make('a'),make('b'),env);
  assert.equal(exportChange('out',before,after,results),'same');
});

// @verifies DI-082-01
test('expand conditions, policies and nested loops in current and proposed templates',()=>{
  const template={Transform:'AWS::LanguageExtensions',Parameters:{Ids:{Type:'CommaDelimitedList',Default:'A,B'}},
    Mappings:{Defaults:{X:{Keep:'Retain'}}},
    Conditions:{Pair:{'Fn::Equals':[{'Fn::Length':{Ref:'Ids'}},2]}},
    Resources:{'Fn::ForEach::Outer':['Id',{Ref:'Ids'},{'R${Id}':resource({
      'Fn::ForEach::Inner':['K',['One','Two'],{'Data&{K}':{'Fn::ToJsonString':{id:'${Id}',k:'${K}'}}}]
    },{DeletionPolicy:{'Fn::If':['Pair','Retain','Delete']},
       UpdateReplacePolicy:{'Fn::FindInMap':['Defaults','X','Other',{DefaultValue:'Delete'}]}})}]}};
  const {before,after,kinds}=diff(template,template);
  assert.deepEqual(kinds,{RA:'none',RB:'none'});
  for(const side of [before,after]){
    assert.deepEqual(side.findings,[]);
    const r=side.template.Resources.RB;
    assert.equal(r.Properties.DataTwo,'{"id":"B","k":"Two"}');
    assert.equal(r.DeletionPolicy,'Retain');
    assert.equal(r.UpdateReplacePolicy,'Delete');
  }
});

// @verifies DI-082-01
test('resolve bare ForEach identifiers and sanitize ampersand substitutions in keys and values',()=>{
  const t={Transform:'AWS::LanguageExtensions',Resources:{
    'Fn::ForEach::Subnets':['CIDR',['10.0.0.0/24'],{'Subnet&{CIDR}':resource({CidrBlock:{Ref:'CIDR'},Label:'&{CIDR}'})}]
  }};
  const {after}=diff(t,t);
  assert.deepEqual(after.findings,[]);
  assert.deepEqual(after.template.Resources.Subnet1000024.Properties,{CidrBlock:'10.0.0.0/24',Label:'1000024'});
});

// @verifies DI-082-01
test('match sanitized loop keys in Ref, GetAtt and nested Sub tokens',()=>{
  const t={Transform:'AWS::LanguageExtensions',Resources:{
    'Fn::ForEach::Queue':['N',['a-1'],{
      'Q&{N}':{Type:'AWS::SQS::Queue',Properties:{QueueName:'queue-${N}'}},
      'Use&{N}':resource({Id:{Ref:'Q&{N}'},Arn:{'Fn::GetAtt':['Q&{N}','Arn']},Sub:{'Fn::Sub':'${Q&{N}.Arn}'}})
    }]
  }};
  const {after}=diff(t,t);
  assert.deepEqual(after.findings,[]);
  const p=after.template.Resources.Usea1.Properties;
  assert.match(p.Id,/queue-a-1$/);
  assert.match(p.Arn,/:queue-a-1$/);
  assert.equal(p.Sub,p.Arn);
});

// @verifies DI-013-01
test('GetTemplate text loss preserves changes to If and FindInMap inputs',()=>{
  const make=(prod,stg)=>doc({
    Branch:resource({Description:{'Fn::If':['IsProd',prod,stg]}}),
    Lookup:resource({Description:{'Fn::FindInMap':['Names',{Ref:'Env'},'Label']}})
  },{
    Parameters:{Env:{Default:'prod'}},
    Conditions:{IsProd:{'Fn::Equals':[{Ref:'Env'},'prod']}},
    Mappings:{Names:{prod:{Label:prod},stg:{Label:stg}}}
  });
  const old=make('??','??'),next=make('本番','検証');
  assert.deepEqual(diff(old,next).kinds,{Branch:'update',Lookup:'update'});
  const changed=diff(old,next,environment(),{old:{Env:'prod'},next:{Env:'stg'}});
  assert.deepEqual(changed.kinds,{Branch:'update',Lookup:'update'});
  assert.equal(changed.after.uncheckedText,undefined);
  const direct=doc({X:resource({Description:{Ref:'P'}})},{Parameters:{P:{Type:'String'}}});
  assert.equal(diff(direct,direct,environment(),{old:{P:'??'},next:{P:'本番'}}).kinds.X,'update');
});

// @verifies DI-016-01 DI-076-01 FR-017-02
test('schema mutability and value certainty determine all possible changes',()=>{
  const template=Key=>doc({X:resource({Key})});
  for(const [field,definite,uncertain] of [
    ['createOnlyProperties',['replace'],['none','replace']],
    ['conditionalCreateOnlyProperties',['update','replace'],['none','update','replace']],
    [undefined,['update'],['none','update']]
  ]){
    const env=environment(field?{[field]:['/properties/Key']}:{});
    for(const [next,expected] of [['a',['none']],['b',definite],[{Ref:'AWS::StackId'},uncertain]]){
      const {results:[change]}=diff(template('a'),template(next),env);
      assert.deepEqual((change.possible??[change]).map(c=>c.change),expected,JSON.stringify({field,next}));
    }
  }
});

// @verifies DI-011-01 DI-051-01 DI-053-01
test('condition lists short-circuit unknown operands and malformed declarations stay local',()=>{
  const env=environment(),missing={Ref:'AWS::StackId'};
  const result=evaluate(doc({Broken:42,Kept:resource({
    either:{'Fn::Or':[true,missing]},both:{'Fn::And':[false,missing]},
    all:{'Fn::And':[true,true]},maybe:{'Fn::Or':[false,missing]},
    mapped:{'Fn::FindInMap':['Missing','A','B']},
    absent:{'Fn::FindInMap':[missing,'A','B']},
    base64:{'Fn::Base64':'ok'},secret:{'Fn::Base64':missing},
    select:{'Fn::Select':[missing,['x']]},length:{'Fn::Length':missing},
    json:{'Fn::ToJsonString':missing},url:{Ref:'AWS::URLSuffix'},literal:{'Fn::Sub':'${!Token}'}
  }),Unknown:resource({},{Condition:'Missing'})},{Outputs:{Out:{Value:'v',Export:{Name:missing}}}}),
    {},{...env,partition:'aws-cn'},'sample',false);
  const p=result.template.Resources.Kept.Properties;
  assert.deepEqual([p.either,p.both,p.all,p.base64,p.url,p.literal],[true,false,true,'b2s=','amazonaws.com.cn','${Token}']);
  for(const key of ['maybe','mapped','absent','secret','select','length','json'])assert.equal(p[key],'\0*',key);
  const messages=result.findings.map(f=>f.message).join(' ');
  for(const msg of ['Invalid declaration','Undefined condition','Missing mapping','Cannot determine export name'])
    assert.ok(messages.includes(msg),messages);
});

// @verifies DI-051-01 DI-029-01
test('resolve dotted GetAtt syntax for a queue URL and DynamoDB stream',()=>{
  const source=doc({Q:{Type:'AWS::SQS::Queue',Properties:{QueueName:'work'}},
    Table:{Type:'AWS::DynamoDB::Table',Properties:{TableName:'users'}},
    Use:resource({Queue:{'Fn::GetAtt':'Q.QueueUrl'},Stream:{'Fn::GetAtt':['Table','StreamArn']}})});
  const evaluated=evaluate(source,{},environment(),'sample',false);
  assert.match(evaluated.template.Resources.Use.Properties.Queue,/work/);
  assert.match(evaluated.template.Resources.Use.Properties.Stream,/table\/users\/stream\//);
});

// @verifies DI-016-01
test('SAM state machine Type maps to the immutable StateMachineType schema path',()=>{
  const Type='AWS::Serverless::StateMachine';
  const make=mode=>doc({State:{Type,Properties:{Type:mode}}});
  const env=environment();
  env.schemas[Type]={handlers:{update:{}},createOnlyProperties:['/properties/StateMachineType']};
  assert.equal(diff(make('STANDARD'),make('EXPRESS'),env).kinds.State,'replace');
});

// @verifies DI-013-01 DI-012-01 DI-077-01 DI-021-01
test('absent outputs, invalid intrinsics and secure SSM references remain distinguishable',()=>{
  const env=environment();
  const empty=evaluate({}, {},env,'sample',true);
  delete empty.template.Outputs;
  assert.deepEqual(outputValues(empty),{});
  assert.deepEqual(projectOutputs(empty,empty,[]).outputs,{});
  const invalid=doc({Sam:{Type:'AWS::Serverless::Function'},X:resource({
    implicit:{Ref:'SamRole'},bad:{Ref:12},join:{'Fn::Join':['-']},
    length:{'Fn::Length':42},other:{'Fn::Bogus':1},secret:'{{resolve:ssm-secure:db:2}}'
  }),Custom:{Type:'Custom::Check'}},{Outputs:{Missing:{}}});
  const next=evaluate(invalid,{},env,'sample',false);
  assert.deepEqual(next.ssm,['db']);
  assert.ok(next.findings.some(f=>f.message.includes('service token')));
  assert.ok(!next.findings.some(f=>f.message.includes('Undefined reference: SamRole')));
  for(const k of ['bad','join','length','other'])assert.equal(next.template.Resources.X.Properties[k],'\0*',k);
  assert.deepEqual(outputValues(next),{Missing:'\0*'});
  assert.deepEqual(projectOutputs(empty,next,[]).outputs,{Missing:'\0*'});
  delete empty.template.Resources;
  assert.equal(changes(empty,next,env,'sample').length,3);
  assert.equal(changes(next,empty,env,'sample').length,3);
  empty.exports.X=next.exports.X='\0*';
  assert.equal(exportChange('X',empty,next,[]),'same');
  const exported=id=>evaluate(doc({},{Outputs:{Out:{Value:{Ref:id},Export:{Name:'X'}}}}),{},env,'sample',false);
  assert.equal(exportChange('X',exported('A'),exported('B'),[]),'unknown');
  empty.exports.X='\0*old';
  next.exports.X='\0*new';
  assert.equal(exportChange('X',empty,next,[]),'unknown');
});

// @verifies DI-013-01 DI-015-01
test('reused conditions and omitted state machine properties preserve replacement alternatives',()=>{
  const Type='AWS::Serverless::StateMachine';
  const env=environment();
  env.schemas[Type]={createOnlyProperties:['/properties/StateMachineName','/properties/StateMachineType']};
  const base=doc({Job:{Type}});
  assert.equal(diff(base,base,env).kinds.Job,'none');
  const unresolved=doc({Job:{Type,Properties:{Name:{Ref:'Missing'}}}});
  assert.deepEqual(diff(base,unresolved,env).results[0].possible.map(x=>x.change),['update','replace']);
  const masked=doc({Job:{Type,Properties:{Ref:'Masked'}}},{Parameters:{Masked:{NoEcho:true}}});
  assert.equal(diff(base,masked,env,{next:{Masked:'****'}}).results[0].possible[0].change,'none');
  const next=doc({Job:{Type,Properties:{Name:{Ref:'Param'}}}},{Parameters:{Param:{NoEcho:true}}});
  const old=doc({Job:{Type,Properties:{Name:'a'}}});
  assert.equal(diff(old,next,env,{next:{Param:'****'}}).kinds.Job,'replace');
  const condition={'Fn::If':['Flag','a','b']};
  const same=doc({X:resource({Value:{'Fn::If':['Outer',condition,condition]}})},
    {Conditions:{Outer:{Ref:'Unknown'},Flag:{Ref:'Unknown'}}});
  assert.equal(diff(same,same).kinds.X,'none');
});

// @verifies DI-021-01 DI-034-01
test('a failed proposal marks prior exports uncertain and an unchanged SSM value preserves comparisons',()=>{
  const env={...environment(),roles:{},managed_policies:{},ssm_parameters:['/app']};
  const Parameters={Input:{Type:'AWS::SSM::Parameter::Value<String>',Default:'/app'}};
  const state=env.stacks.sample;
  Object.assign(state,{template:doc({},{Parameters}),ssm_equal:{Input:true},exports:{Key:'old'}});
  env.exports.Key={value:'old',importers:[]};
  const ledger=new Ledger(env);
  ledger.apply([{stack:'sample',invalid:true,before:{},after:{}}],1);
  assert.equal(env.exports.Key.value,'\0*');
  assert.equal(ledger.unknown('sample'),true);
  const make=Description=>doc({P:{Type:'AWS::SSM::Parameter',Properties:{Name:'/app',Value:'same',Description}}},{Parameters});
  const {before,after,results}=diff(make('old'),make('new'),env);
  const next={template:make('new'),parameters:{}};
  ledger.apply([{stack:'writer',before,after,changes:results,next}],2);
  assert.equal(state.ssm_equal.Input,true);
  assert.equal(next.ssm_equal.Input,null);
});

// @verifies DI-019-01 DI-020-01
test('tentative names warn on reuse and malformed templates retain observed physical claims',()=>{
  for(const malformed of [false,true]){
    const env={...environment({createOnlyProperties:['/properties/Name']}),roles:{},managed_policies:{},ssm_parameters:[]};
    const template=doc({X:resource({Name:'sample'})});
    const state=env.stacks.sample;
    state.template=malformed?doc({Broken:{Type:42}},{Parameters:{Bad:{Type:42}}}):template;
    state.resources=[{logical_id:'X',type:kind,physical_id:'physical'}];
    const ledger=new Ledger(env);
    if(malformed)env.schemas[kind].primaryIdentifier=['/properties/Name'];
    const {before,after}=diff(malformed?doc({}):template,malformed?doc({X:resource({Name:'physical'})}):template,env);
    const findings=[];
    ledger.check([{stack:'sample',before,after,findings,changes:[{logicalId:'X',type:kind,
      change:malformed?'create':'replace',handlers:['create']}]}]);
    assert.ok(findings.some(f=>f.check==='name'&&f.severity===(malformed?'error':'warning')),JSON.stringify(findings));
  }
});

// @verifies DI-034-01
test('role updates preserve unrelated inline and managed policies',()=>{
  const env={...environment(),roles:{},managed_policies:{},ssm_parameters:[]};
  const ledger=new Ledger(env);
  const role={Type:'AWS::IAM::Role',Properties:{RoleName:'Role',Policies:[{PolicyName:'New',PolicyDocument:{}}]}};
  const managed={Type:'AWS::IAM::ManagedPolicy',Properties:{ManagedPolicyName:'Extra',Roles:['Role'],PolicyDocument:{}}};
  const {before,after,results}=diff(doc({}),doc({Role:role,Managed:managed}),env);
  env.roles.Role={arn:after.identities.get('Role').arn,policies:[{name:'Other'},{name:'New'}],managed_policy_arns:['keep']};
  ledger.apply([{stack:'sample',before,after,changes:results}],1);
  assert.deepEqual(env.roles.Role.policies.map(p=>p.name),['New','Other']);
  assert.deepEqual(env.roles.Role.managed_policy_arns,['keep',after.identities.get('Managed').arn]);
});

// @verifies DI-016-01 DI-017-01
test('omitted properties leave no mutable delta when an immutable reference is uncertain',()=>{
  const env=environment({createOnlyProperties:['/properties/Name']});
  const before=doc({Source:resource({Value:'old'}),Item:{Type:kind}});
  const next=doc({Source:resource({Value:'new'}),Item:resource({Name:{
    'Fn::If':['UseName',{'Fn::GetAtt':['Source','Value']},{Ref:'AWS::NoValue'}]}})},
    {Conditions:{UseName:false}});
  const item=diff(before,next,env).results.find(c=>c.logicalId==='Item');
  assert.deepEqual(item.possible.map(c=>c.change),['none','replace']);
});

// @verifies DI-011-01 DI-010-01 DI-091-01
test('deployed evidence resolves shared conditions in expressions and outputs, never on later steps',()=>{
  const template=doc({
    X:resource({Branch:{'Fn::If':['Prod','yes','no']}}),
    A:resource({},{Condition:'Prod'}),B:resource({},{Condition:'Prod'})
  },{
    Parameters:{Env:{Type:'String'}},
    Conditions:{Prod:{'Fn::Equals':[{Ref:'Env'},'??']},
      Other:{'Fn::Not':[{Condition:'Prod'}]},
      Either:{'Fn::Or':[{Condition:'Prod'},false]},
      Both:{'Fn::And':[true,{Condition:'Prod'}]}},
    Outputs:Object.fromEntries(['Prod','Other','Either','Both'].map(Condition=>[Condition,{Condition,Value:'active'}]))
  });
  for(const present of [true,false]){
    const env=environment();
    if(present)env.stacks.sample.resources=['A','B'].map(logical_id=>({logical_id,type:kind,physical_id:logical_id}));
    const {template:actual,findings}=evaluate(template,{Env:'本番'},env,'sample',true);
    assert.deepEqual(findings,[]);
    assert.equal(actual.Resources.X.Properties.Branch,present?'yes':'no');
    assert.deepEqual(Object.keys(actual.Outputs),present?['Prod','Either','Both']:['Other']);
    assert.deepEqual(Object.keys(actual.Resources),present?['X','A','B']:['X']);
  }
  const env=environment();
  const exact=doc({X:resource({Branch:{'Fn::If':['Prod','yes','no']}})},{
    Conditions:{Prod:{'Fn::Equals':['本番','検証']}}});
  for(const current of [false,true]){
    if(current)env.stacks.sample.inputOrigins=new Map();
    const out=evaluate(exact,{},env,'sample',current);
    assert.equal(out.template.Resources.X.Properties.Branch,'no');
    assert.deepEqual(out.findings,[]);
  }
});

// @verifies DI-091-01 DI-017-01 DI-013-01
test('a second unknown or an uncertain dependency keeps the update visible despite text loss',()=>{
  for(const dependency of [false,true]){
    const make=(Description,Version)=>doc({
      Source:resource({Version}),
      X:resource({Description,Value:dependency?{'Fn::GetAtt':['Source','Token']}:{Ref:'Secret'}})
    },{Parameters:{Secret:{Type:'String',NoEcho:true}}});
    const candidate=diff(make('??','old'),make('本番','new'),environment(),{old:{Secret:'****'},next:{Secret:'value'}}).results.find(c=>c.logicalId==='X');
    assert.deepEqual(candidate.possible.map(c=>c.change),['none','update']);
    assert.ok(!candidate.textOnly);
  }
});

// @verifies DI-091-01 DI-019-01
test('a physical name cannot restore a different GetTemplate question-mark pattern',()=>{
  const Type='AWS::CloudWatch::Alarm',env=environment();
  env.schemas[Type]={createOnlyProperties:['/properties/AlarmName']};
  env.stacks.sample.resources=[{logical_id:'Alarm',type:Type,physical_id:'b日'}];
  const make=AlarmName=>doc({Alarm:{Type,Properties:{AlarmName}}});
  const {before,after,results}=diff(make('a?'),make('a日'),env);
  assert.equal(before.template.Resources.Alarm.Properties.AlarmName,'a?');
  assert.ok(after.uncheckedText.has('Alarm'));
  assert.deepEqual(results[0].possible.map(c=>c.change),['none','replace']);
});

// @verifies DI-011-01 DI-091-01
test('only unresolved text loss propagates warnings through boolean conditions and outputs',()=>{
  const Conditions={
    Loss:{'Fn::Equals':[{Ref:'Env'},'??']},Masked:{'Fn::Equals':[{Ref:'Secret'},'']},
    Alias:{Condition:'Loss'},Not:{'Fn::Not':[{Condition:'Alias'}]},
    And:{'Fn::And':[true,{Condition:'Not'}]},Or:{'Fn::Or':[false,{Condition:'And'}]},
    Decided:{'Fn::And':[false,{Condition:'Loss'}]},
    Ordinary:{'Fn::Or':[{Condition:'Decided'},{Condition:'Masked'}]}
  };
  const template=doc({X:resource(Object.fromEntries(Object.keys(Conditions).map(k=>[k,{'Fn::If':[k,'a','b']}])))},{
    Conditions,Parameters:{Env:{Type:'String'},Secret:{Type:'String',NoEcho:true}},
    Outputs:{A:{Condition:'Or',Value:'a'},B:{Condition:'Ordinary',Value:'b'}}
  });
  const out=evaluate(template,{Env:'本番',Secret:'****'},environment(),'sample',true);
  assert.deepEqual(out.findings.map(f=>[f.logicalId,f.message]),['Loss','Alias','Not','And','Or','Or']
    .map((name,i)=>[i===5?'A':'X','Undecidable deployed condition: '+name]));
  assert.equal(out.template.Resources.X.Properties.Decided,'b');
});

// @verifies DI-011-01 DI-091-01
test('mixed membership still warns when the condition depends on a masked parameter',()=>{
  const env=environment();
  env.stacks.sample.resources=[{logical_id:'A',type:kind,physical_id:'a'}];
  const member=resource({},{Condition:'Masked'});
  const result=evaluate(doc({A:member,B:member},{Parameters:{S:{NoEcho:true}},
    Conditions:{Masked:{'Fn::Equals':[{Ref:'S'},'x']}}}),{S:'****'},env,'sample',true);
  assert.deepEqual(Object.keys(result.template.Resources),['A']);
  assert.ok(result.findings.some(f=>f.message==='Undecidable deployed condition: Masked'));
});

// @verifies DI-091-01 DI-011-01 DI-094-01
test('lossy deployed comparisons preserve changes or warn across 6400 condition combinations',()=>{
  const sources=['literal','Ref','FindInMap','Sub','Join','If','Select','Split'];
  const wrappers=['direct','Not','And','Or','Condition'];
  const sites=['resource','immutable','mutable','output','omit'];
  const edits=['none','parameter','literal','mapping'];
  const env=environment({createOnlyProperties:['/properties/immutable']});
  const Type='AWS::Logs::LogGroup';
  env.schemas[Type]=env.schemas[kind];
  const observed=['X','Y'].map(logical_id=>({logical_id,type:Type}));
  const old={Env:'prd',Label:'aa'};
  let count=0;
  for(const left of sources)for(const right of sources)for(const wrapper of wrappers)
    for(const site of sites)for(const edit of edits){
      function make(a,b,c,delimiter,changed){
        const literal=changed&&edit==='literal'?a:b;
        const map=changed&&edit==='mapping'?c:a;
        const operand=(source,value)=>{
          switch(source){
            case 'literal':return value;
            case 'Ref':return {Ref:'Label'};
            case 'FindInMap':return {'Fn::FindInMap':['Stage',{Ref:'Env'},'Label']};
            case 'Sub':return {'Fn::Sub':value};
            case 'Join':return {'Fn::Join':['',[value]]};
            case 'If':return {'Fn::If':['Prd',value,c]};
            case 'Select':return {'Fn::Select':[1,[c,value]]};
            case 'Split':return {'Fn::Select':[0,{'Fn::Split':[delimiter,value+delimiter+c]}]};
          }
        };
        const eq={'Fn::Equals':[operand(left,a),operand(right,literal)]};
        const Prd={'Fn::Equals':[{Ref:'Env'},'prd']};
        const other={'Fn::Equals':[a,wrapper==='And'?a:c]};
        const Conditions={Prd,Match:eq,Use:wrapper==='direct'?eq:wrapper==='Condition'?{Condition:'Match'}:
          {['Fn::'+wrapper]:wrapper==='Not'?[eq]:[eq,other]}};
        const value={'Fn::If':['Use','on',site==='omit'?{Ref:'AWS::NoValue'}:'off']};
        const Resources=site==='resource'?{X:{Type,Condition:'Use'},Y:{Type,Condition:'Use'}}:
          site==='output'?{}:{X:{Type,Properties:{[site]:value}}};
        return doc(Resources,{Parameters:{Env:{Type:'String'},Label:{Type:'String'}},Conditions,
          Mappings:{Stage:{prd:{Label:map},stg:{Label:b}}},
          Outputs:site==='output'?{Out:{Condition:'Use',Value:'enabled'}}:{}});
      }
      const swap=edit==='parameter';
      const next={Env:swap?'stg':'prd',Label:swap?'bb':'aa'};
      const latin=changed=>make('aa','bb','ccc',',',changed);
      const japanese=changed=>make('本番','検証','開発用','、',changed);
      // Resolve the fixture values without evaluating either template.
      function enabled(changed){
        const staging=changed && swap;
        const value=(source,text)=>{
          if(source==='Ref')return staging?'bb':'aa';
          if(source==='FindInMap')return staging?'bb':changed&&edit==='mapping'?'ccc':'aa';
          if(source==='If' && staging)return 'ccc';
          return text; // literal, Sub, Join, Select and Split preserve the supplied text.
        };
        const match=value(left,'aa')===value(right,changed&&edit==='literal'?'aa':'bb');
        return wrapper==='Not'?!match:match; // And uses true, Or uses false.
      }
      const before=enabled(false),after=enabled(true);
      const label=[left,right,wrapper,site,edit].join('/');
      const membership=site==='resource';
      const expected=before===after?'none':membership?(after?'create':'delete'):
        site==='immutable'?'replace':'update';
      function verify(comparison){
        if(site==='output'){
          assert.equal(!!comparison.before.template.Outputs.Out,before,label);
          assert.equal(!!comparison.after.template.Outputs.Out,after,label);
          return;
        }
        for(const id of membership?['X','Y']:['X']){
          const kind=membership&&!before&&!after?undefined:expected;
          assert.equal(comparison.kinds[id],kind,label);
        }
      }
      env.stacks.sample.resources=site==='output'?[]:membership?(before?observed:[]):[observed[0]];
      const control=diff(latin(false),latin(true),env,{old,next});
      assert.deepEqual(control.before.findings,[]);
      assert.deepEqual(control.after.findings,[]);
      const actual=diff(JSON.parse(JSON.stringify(japanese(false)).replace(/[^\x00-\x7f]/gu,'?')),japanese(true),env,
        {old:{Env:'prd',Label:'本番'},next:{Env:next.Env,Label:swap?'検証':'本番'}});
      verify(control);
      for(const c of actual.results){
        if(!['replace','delete'].includes(c.change))continue;
        for(const accept of [true,false]){
          const findings=[],result={summary:{}};
          const declarations=accept?[{stack:'sample',resource:c.logicalId,change:c.change,reason:'planned'}]:[];
          const data=dataLoss(declarations,result);
          data.check({stack:'sample',changes:[c],possibleReplacements:c.possible?new Set([c.logicalId]):undefined,findings},1);
          data.finish();
          assert.equal(findings[0].severity,accept?'none':c.possible?'warning':'error',label);
          assert.equal(result.summary.acceptedDataLoss??0,Number(accept));
        }
      }
      assert.deepEqual(actual.after.findings,[],label);
      const findings=actual.before.findings.filter(f=>f.message.startsWith('Undecidable deployed condition:'));
      if(findings.length){
        const result={summary:{error:0,warning:0},verdict:'PASS',steps:[{stacks:[{findings,verdict:'PASS'}]}]};
        summarizeSteps(result);
        assert.equal(result.verdict,'INDETERMINATE',label);
      }else verify(actual);
      count++;
    }
  assert.equal(count,6400);
});

// @verifies DI-091-01 DI-013-01
test('an ambiguous deployed Split delimiter leaves the selected property unchecked',()=>{
  const make=(sep,text)=>doc({X:resource({value:{'Fn::Select':[0,{'Fn::Split':[sep,text]}]}})});
  const {before,after}=diff(make('?','a??prod'),make('、','a検、prod'));
  assert.ok(after.uncheckedText.has('X'));
  assert.equal(after.template.Resources.X.Properties.value,'a検');
  assert.notEqual(before.template.Resources.X.Properties.value,'a');
});

// @verifies DI-091-01 DI-013-01
test('Split and Base64 property twins preserve real edits and flag ambiguous inputs',t=>{
  const env=environment({createOnlyProperties:['/properties/immutable']});
  let missed=0,extra=0,unchecked=0;
  for(const key of ['mutable','immutable'])for(const op of ['Split','Select','Base64']){
    const make=(value,delimiter)=>{
      const split={'Fn::Split':[delimiter,value+delimiter+'end']};
      const expr=op==='Split'?split:op==='Select'?{'Fn::Select':[0,split]}:{'Fn::Base64':value};
      return doc({X:resource({[key]:expr})});
    };
    for(const [ascii,original,sep] of [['ab','ab','?'],['ab','日本','?'],['cd','検証','、']]){
      const deployed=JSON.parse(JSON.stringify(make(original,sep)).replace(/[^\x00-\x7f]/gu,'?'));
      for(const edit of [false,true]){
        const expected=diff(make(ascii,','),make(edit?'new':ascii,','),env).kinds.X;
        const actual=diff(deployed,make(edit?'new':original,sep),env);
        if(expected==='none'){
          if(actual.results.some(c=>c.change!=='none'&&!c.textOnly))extra++;
          const listed=!!actual.after.uncheckedText?.has('X');
          assert.equal(listed,original!==ascii);
          if(listed)unchecked++;
        }else if(actual.kinds.X!==expected)missed++;
      }
    }
  }
  t.diagnostic(JSON.stringify({missed,extra,unchecked}));
  assert.deepEqual({missed,extra,unchecked},{missed:0,extra:0,unchecked:12});
});

// @verifies DI-013-01 DI-091-01
test('literal transforms do not hide dynamic inputs, sibling changes or later edits',()=>{
  const split=value=>({'Fn::Select':[0,{'Fn::Split':['?',value]}]});
  const make=(value,other=1)=>doc({X:resource({value,other})});
  const dynamic=make(split('{{resolve:ssm:label}}'));
  assert.notEqual(diff(dynamic,dynamic).kinds.X,'none');
  const selected=make({'Fn::Select':[{Ref:'Index'},{'Fn::Split':['?','a?b']}]});
  selected.Parameters={Index:{Type:'Number'}};
  const moved=diff(selected,selected,environment(),{old:{Index:'0'},next:{Index:'1'}});
  assert.notEqual(moved.kinds.X,'none');
  const encoded=text=>({'Fn::Base64':text});
  assert.equal(diff(make(encoded('??')),make(encoded('日本'),2)).kinds.X,'update');
  const env=environment();
  const state=text=>evaluate(make(encoded(text)),{},env,'sample',false);
  assert.equal(changes(state('??'),state('日本'),env,'sample')[0].change,'update');
});

// @verifies DI-014-01
test('reference collection separates substitutions, condition names and literals',()=>{
  const ids=[],names=[];
  references([{Condition:'Active'},{Condition:42},{Other:'x'},
    {'Fn::If':['Gate',{'Fn::Sub':['${Role.Arn} ${!Literal} ${Local}',{Local:{Ref:'Input'}}]},'off']}],
    (id,key)=>ids.push([id,key]),name=>names.push(name));
  assert.deepEqual(ids,[['Role','Arn'],['Input',undefined]]);
  assert.deepEqual(names,['Active','Gate']);
});

// @verifies DI-013-01 DI-014-01
test('GetAtt selects names, physical IDs and ARNs only for matching attributes',()=>{
  const get=attr=>({'Fn::GetAtt':['Q',attr]});
  const t=doc({Q:{Type:'AWS::SQS::Queue',Properties:{QueueName:'work'}},
    X:resource({Name:get('Name'),Specific:get('QueueName'),Arn:get('QueueArn'),Id:get('QueueUrl'),
      Stream:get('StreamArn'),Root:get('RootResourceId'),Other:get('Other'),Sub:{'Fn::Sub':['${Q}',{Q:'override'}]}})});
  const out=evaluate(t,{},environment(),'sample',false);
  const {name,arn,ref}=out.identities.get('Q');
  assert.deepEqual(out.template.Resources.X.Properties,
    {Name:name,Specific:name,Arn:arn,Id:ref,Stream:unknown,Root:unknown,Other:unknown,Sub:'override'});
});

// @verifies DI-013-01
test('a select at the array length reports a missing value and uncertain maps stay unresolved',()=>{
  const t=doc({X:resource({Index:{'Fn::Select':[1,['only']]},Map:{'Fn::FindInMap':['A',{Ref:'Missing'},'C']}})});
  const out=evaluate(t,{},environment(),'sample',false);
  assert.deepEqual(out.template.Resources.X.Properties,{Index:unknown,Map:unknown});
  assert.ok(out.findings.some(f=>f.message.includes('index out of range')));
  assert.ok(!out.findings.some(f=>f.message.includes('Missing mapping')));
});

// @verifies DI-016-01 DI-018-01
test('a missing update handler distinguishes certain and uncertain replacement',()=>{
  const env=environment({handlers:{create:{},delete:{}}});
  const make=Key=>doc({X:resource({Key})});
  const certain=diff(make('a'),make('b'),env).results[0];
  assert.deepEqual(certain,{logicalId:'X',type:kind,change:'replace',handlers:['create','delete'],oldPolicy:'Delete',reason:'No update handler'});
  const maybe=diff(make('a'),make({Ref:'Missing'}),env).results[0];
  assert.deepEqual(maybe.possible.map(c=>c.change),['none','replace']);
});

// @verifies DI-077-01
test('project child input provenance separately from values and changed outputs',()=>{
  const make=(From,To)=>doc({X:resource({Parameters:{From,To,Fixed:'s'}})});
  const ref={Ref:'Missing'};
  const {before,after}=diff(make(ref,'v'),make(ref,ref));
  const current={parameters:{},inputOrigins:new Map([['From','2'],['To','4']])};
  const projected=projectParameters(before,after,[],'X',{From:unknown,To:unknown,Fixed:'s'},current);
  assert.deepEqual([...projected.origins],[['From','2'],['To','5']]);
  assert.equal(projected.impacts.size,0);
  const result=diff(doc({}),doc({},{Outputs:{Other:{Value:ref},Named:{Value:ref,Export:{Name:'named'}}}}));
  const outputs=projectOutputs(result.before,result.after,[]);
  assert.deepEqual([...outputs.changedUnknownOutputs],['Other','Named']);
  assert.equal(outputs.exports.named,unknown);
});

// @verifies DI-077-01 DI-030-01
test('inherit prior origins only for omitted inputs and track output provenance for unknown values',()=>{
  const env={...environment(),roles:{},managed_policies:{},ssm_parameters:[]};
  env.stacks.sample.inputOrigins=new Map([['A','old'],['B','old']]);
  const ledger=new Ledger(env);
  const op={input:{stack:'sample'},source:{Parameters:{A:{},B:{},C:{},D:{},E:{}}},
    outputs:{B:{stack:'x',key:'v'},C:{stack:'x',key:'w'}}};
  assert.deepEqual([...ledger.inputOrigins(op,{B:unknown,C:'fixed',D:unknown})],[['A','old'],['B','x/v/0']]);
  assert.equal(ledger.recipientCause(),undefined);
});

// @verifies DI-034-01 DI-006-01
test('replay policies after roles and remove only the attached managed policy',()=>{
  const env={...environment(),roles:{},managed_policies:{},ssm_parameters:[]};
  const ledger=new Ledger(env);
  const role={Type:'AWS::IAM::Role',Properties:{RoleName:'Worker'}};
  const managed={Type:'AWS::IAM::ManagedPolicy',Properties:{ManagedPolicyName:'Grant',Roles:['Worker'],PolicyDocument:{}}};
  const inline={Type:'AWS::IAM::Policy',Properties:{PolicyName:'Local',Roles:['Worker'],PolicyDocument:{}}};
  const {before,after,results}=diff(doc({Managed:managed,Inline:inline,Role:role}),doc({Inline:inline,Role:role}),env);
  const arn=before.identities.get('Managed').arn;
  ledger.loadRoles(new Map([['sample',before]]));
  assert.deepEqual(Object.keys(env.roles),['Worker']);
  assert.deepEqual(Object.keys(env.managed_policies),[arn]);
  assert.deepEqual(env.roles.Worker.managed_policy_arns,[arn]);
  ledger.apply([{stack:'sample',before,after,changes:results}],1);
  assert.deepEqual(env.managed_policies,{});
  assert.deepEqual(env.roles.Worker.managed_policy_arns,[]);
  assert.deepEqual(env.roles.Worker.policies.map(p=>p.name),['Local']);
});

// @verifies DI-015-01 DI-006-01
test('SSM writes invalidate only matching comparisons and preserve an unchanged value',()=>{
  const type='AWS::SSM::Parameter::Value<String>';
  const param=Value=>doc({Param:{Type:'AWS::SSM::Parameter',Properties:{Name:'/changed',Type:'String',Value}}});
  for(const [old,value,was,expected] of [['x','x',true,true],['x','x',false,false],
    ['x','y',true,false],['x','y',false,null],['x',unknown,true,null]]){
    const env={...environment(),roles:{},managed_policies:{},ssm_parameters:['/changed','/other']};
    const read={template:{Parameters:{A:{Type:type},B:{Type:'String'},C:{Type:type},D:{Type:type}}},
      parameters:{A:'/changed',B:'/changed',C:'/other'},ssm_equal:{A:was,B:true,C:true},resources:[]};
    env.stacks.sample.template=param(old);
    env.stacks.reader=read;
    const ledger=new Ledger(env);
    const {before,after,results}=diff(param(old),param(value),env);
    ledger.apply([{stack:'sample',before,after,changes:results}],1);
    assert.deepEqual(read.ssm_equal,{A:expected,B:true,C:true});
    assert.deepEqual(env.ssm_parameters.sort(),['/changed','/other']);
  }
});

// @verifies DI-006-01 DI-021-01
test('retain imports once, remove abandoned imports and release deleted exports',()=>{
  const env={...environment(),roles:{},managed_policies:{},ssm_parameters:[]};
  env.exports={out:{stack:'sample',value:'v',importers:[]},keep:{stack:'other',value:'v',importers:['sample','other']},
    drop:{stack:'other',value:'v',importers:['sample','other']}};
  const ledger=new Ledger(env);
  const {before,after}=diff(doc({}),doc({}),env);
  before.exports={out:'v'};
  before.imports=['drop','keep','missing'];
  after.imports=['keep'];
  ledger.apply([{stack:'sample',before,after,changes:[]}],1);
  assert.deepEqual(Object.keys(env.exports),['keep','drop']);
  assert.deepEqual(env.exports.keep.importers,['sample','other']);
  assert.deepEqual(env.exports.drop.importers,['other']);
});

// @verifies DI-013-01 DI-091-01
test('changing between encoded and literal text does not decode the literal side',()=>{
  const make=Value=>doc({X:resource({Value})});
  for(const [a,b] of [[{'Fn::Base64':'!'},'IQ'],['IQ',{'Fn::Base64':'!'}]]){
    assert.equal(diff(make(a),make(b)).kinds.X,'update');
  }
});

// @verifies DI-034-01
test('role declarations are not references to their own role name',()=>{
  const Properties={RoleName:'Worker'};
  assert.deepEqual(roleReferences({Type:'AWS::IAM::Role',Properties}),[]);
  assert.deepEqual(roleReferences({Type:'AWS::IAM::RolePolicy',Properties}),['Worker']);
});

// @verifies DI-014-01 DI-051-01 DI-053-01
test('report each missing dependency once and defer references under an opaque transform',()=>{
  const body=doc({A:resource({First:{Ref:'AMissing'},Second:{Ref:'AMissing'}})});
  const read=t=>evaluate(t,{},environment(),'sample',false).findings.filter(f=>f.message.includes('Undefined reference'));
  assert.equal(read(body).length,1);
  assert.equal(read({...body,Transform:'ThirdParty'}).length,0);
  const out=evaluate(doc({Broken:{Type:42},X:resource({Value:{Ref:'Broken'}})}),{},environment(),'sample',false);
  assert.equal(out.template.Resources.X.Properties.Value,unknown);
  assert.ok(out.findings.some(f=>f.message==='Missing resource type'));
});

// @verifies DI-008-01 DI-007-01
test('only proposed parameters are checked against the current declaration',()=>{
  const env=environment();
  const find=(current,explicit)=>evaluate(doc({}),{Extra:'v'},env,'sample',current,explicit).findings;
  assert.equal(find(true).length,0);
  assert.equal(find(false).length,1);
  env.stacks.sample.parameters={Extra:'v'};
  assert.equal(find(false,{Extra:'v'}).length,1);
  assert.equal(find(false).length,0);
});

// @verifies DI-013-01 DI-014-01
test('unrelated mapping edits preserve unresolved attributes and cyclic conditions terminate',()=>{
  const make=value=>doc({X:resource({A:{Ref:'AWS::StackId'}})},
    {Mappings:{Map:{Row:{Key:value}}}});
  assert.equal(diff(make(1),make(2)).kinds.X,'none');
  const cycle=doc({X:resource({A:{'Fn::If':['A','on','off']}})},
    {Conditions:{A:{Condition:'B'},B:{Condition:'A'}}});
  assert.equal(diff(cycle,cycle).kinds.X,'none');
});

// @verifies DI-017-01 DI-022-01
test('unresolved export edits cannot establish a change until the export disappears',()=>{
  const make=Value=>doc({},{Outputs:{Value:{Value,Export:{Name:'out'}}}});
  const unresolved=make({Ref:'AWS::StackId'});
  for(const [a,b] of [[unresolved,make('value')],[make('value'),unresolved],[unresolved,doc({})]]){
    const {before,after,results}=diff(a,b);
    assert.equal(exportChange('out',before,after,results),b.Outputs?'unknown':'changed');
  }
});

// @verifies DI-017-01
test('a later producer replacement reaches every earlier consumer',()=>{
  const env=environment({createOnlyProperties:['/properties/Key']});
  const make=Key=>doc({One:resource({Key:{Ref:'Producer'}}),Two:resource({Key:{Ref:'Producer'}}),Producer:resource({Key})});
  assert.deepEqual(diff(make('a'),make('b'),env).kinds,{One:'replace',Two:'replace',Producer:'replace'});
});

// @verifies DI-006-01 DI-015-01 DI-034-01
test('record a role transition once and invalidate newly written SSM inputs only',()=>{
  const env={...environment(),roles:{},managed_policies:{},ssm_parameters:['/same','/other']};
  const ledger=new Ledger(env);
  const type='AWS::SSM::Parameter::Value<String>';
  const template=doc({Key:{Type:'AWS::SSM::Parameter',Properties:{Name:'/same',Value:'v',Type:'String'}}},
    {Parameters:{A:{Type:type},B:{Type:'String'},C:{Type:type},D:{Type:type}}});
  const parameters={A:'/same',B:'/same',C:'/other',D:'/unknown'};
  for(const step of [1,2,3]){
    const {before,after,results}=diff(step===1?doc({}):template,template,env,{old:parameters,next:parameters});
    const next={role:step===3?'new':'old',parameters,template};
    ledger.apply([{stack:'sample',before,after,changes:results,next}],step);
    assert.deepEqual(next.ssm_equal,{A:step===1?null:true,C:true});
    assert.equal(ledger.cause('sample'),step===3?3:1);
  }
});

// @verifies DI-008-01 DI-007-01
test('masked values retain evidence only from an identical set of choices',()=>{
  const env=environment();
  const make=AllowedValues=>doc({},{Parameters:{Secret:{Type:'String',NoEcho:true,AllowedValues}}});
  for(const [prior,value,warning] of [
    [['a','b'],'****',false],[['a','b'],unknown,true],[undefined,'****',true],
    [['a'],'****',true],[['a','c'],'****',true]
  ]){
    env.stacks.sample.template=make(prior);
    const out=evaluate(make(['a','b']),{Secret:value},env,'sample',false);
    assert.equal(out.findings.some(f=>f.message.includes('Cannot check AllowedValues')),warning);
  }
});

// @verifies DI-013-01 DI-051-01
test('unresolved inputs and IAM role list validation stay local to their respective types',()=>{
  const props={ManagedPolicyArns:['a',42]};
  const t=doc({R:{Type:'AWS::IAM::Role',Properties:props},Other:resource(props),Use:resource({Value:{Ref:'List'}})},
    {Parameters:{List:{Type:'CommaDelimitedList'}}});
  const out=evaluate(t,{List:unknown},environment(),'sample',false);
  const {R,Other,Use}=out.template.Resources;
  assert.deepEqual(R.Properties.ManagedPolicyArns,['a']);
  assert.deepEqual(Other.Properties.ManagedPolicyArns,['a',42]);
  assert.equal(Use.Properties.Value,unknown);
});

// @verifies DI-034-01 DI-021-01 DI-022-01
test('separate family roles, unreadable roles, unrelated exports and invalid proposals',()=>{
  const env={...environment(),roles:{},managed_policies:{},ssm_parameters:[],unreadable_roles:['Opaque']};
  const ledger=new Ledger(env);
  const proposed=(stack,body,invalid=false)=>{
    const {before,after,results}=diff(doc({}),body,env);
    return {stack,parent:stack.split('/')[0],before,after,findings:[],changes:results,invalid};
  };
  const one=proposed('app/one',doc({X:resource({Roles:['opaque','missing','bad'],Value:{'Fn::ImportValue':'out'}})}));
  const other=proposed('other/two',doc({},{Outputs:{Out:{Value:'v',Export:{Name:'out'}}}}));
  const invalid=proposed('app/three',doc({R:{Type:'AWS::IAM::Role',Properties:{RoleName:'bad'}},X:resource({Role:'bad-ref'})}),true);
  ledger.check([one,other,invalid]);
  assert.deepEqual(invalid.findings,[]);
  assert.deepEqual(one.findings.map(f=>f.message),['Missing role missing','Missing role bad','Missing export out']);
});

// @verifies DI-021-01 DI-022-01
test('unchanged exports remain available to other importers',()=>{
  const t=doc({},{Outputs:{Value:{Value:'v',Export:{Name:'out'}}}});
  const env={...environment(),roles:{},managed_policies:{},ssm_parameters:[]};
  env.exports.out={value:'v',stack:'sample',importers:['consumer']};
  const ledger=new Ledger(env);
  const {before,after,results}=diff(t,t,env);
  const proposal={stack:'sample',before,after,changes:results,findings:[],next:{template:t,exports:after.exports}};
  ledger.check([proposal]);
  assert.deepEqual(proposal.findings,[]);
  ledger.apply([proposal],1);
  assert.deepEqual(env.exports.out.importers,['consumer']);
});

// @verifies DI-013-01 DI-015-01 DI-077-01
test('opaque child origins and changing SSM keys keep replacement uncertain',()=>{
  const env=environment({createOnlyProperties:['/properties/Key']});
  const make=Type=>doc({X:resource({Key:{Ref:'Key'}})},{Parameters:{Key:{Type}}});
  const t=make('String');
  const before=evaluate(t,{Key:unknown},env,'sample',true);
  const after=evaluate(t,{Key:unknown},env,'sample',false);
  before.inputOrigins=new Map([['Key','a']]);
  after.inputOrigins=new Map([['Key','b']]);
  assert.deepEqual(changes(before,after,env,'sample')[0].possible.map(c=>c.change),['none','replace']);
  env.stacks.sample.ssm_equal={Key:true};
  const ssm=make('AWS::SSM::Parameter::Value<String>');
  const {results}=diff(ssm,ssm,env,{old:{Key:'/a'},next:{Key:'/b'}});
  assert.deepEqual(results[0].possible.map(c=>c.change),['none','replace']);
});

// @verifies DI-013-01 DI-014-01
test('expanded SAM policy names distinguish different unresolved managed policies',()=>{
  const make=name=>doc({X:resource({ManagedPolicyArns:[unknown+name]})});
  assert.equal(diff(make('A'),make('B')).kinds.X,'update');
  assert.equal(diff(make('A'),make('B')).results[0].possible,undefined);
  for(const [a,b] of [['A',''],['','B']]){
    assert.deepEqual(diff(make(a),make(b)).results[0].possible.map(c=>c.change),['none','update']);
  }
});

// @verifies DI-077-01
test('do not manufacture child origins or export names when projecting values',()=>{
  const t=doc({X:resource({Parameters:{Plain:'v',Opaque:{Ref:'AWS::StackId'}}})});
  const {before,after}=diff(t,t);
  const params={Plain:'v',Opaque:unknown};
  const current={parameters:{},inputOrigins:new Map([['Plain','old']])};
  assert.equal(projectParameters(before,after,[],'X',params,current).origins.size,0);
  const make=(Value,Export)=>doc({},{Outputs:{Key:{Value,Export}}});
  const masked=diff(make('?'),make('日'));
  projectOutputs(masked.before,masked.after,[]);
  assert.equal(masked.after.ambiguousExports,undefined);
  const named=make({Ref:'AWS::StackId'},{Name:'name'});
  const stable=diff(named,named);
  const projected=projectOutputs(stable.before,stable.after,[],{Key:'recorded'});
  assert.deepEqual(projected.exports,{name:'recorded'});
});

// @verifies DI-016-01
test('native schema fields take precedence over SAM aliases',()=>{
  const env=environment({createOnlyProperties:['/properties/StateMachineType']});
  const make=Type=>doc({X:resource({Type})});
  assert.equal(diff(make('one'),make('two'),env).kinds.X,'update');
  const sam=StateMachineType=>doc({X:resource({StateMachineType,Type:'same'},{SamType:'AWS::Serverless::StateMachine'})});
  assert.equal(diff(sam('one'),sam('two'),env).kinds.X,'replace');
});

// @verifies DI-013-01 DI-015-01
test('non-SSM dynamic references do not request parameters',()=>{
  const t=doc({X:resource({Value:'{{resolve:secretsmanager:demo:SecretString:key}}'})});
  assert.deepEqual(evaluate(t,{},environment(),'sample',false).ssm,[]);
});

// @verifies DI-013-01 DI-014-01
test('unresolved nested attributes and circular identity references terminate',()=>{
  const t=doc({Q:{Type:'AWS::SQS::Queue',Properties:{QueueName:{Ref:'Q'}}},
    X:resource({Value:{'Fn::GetAtt':['Q','Outputs.Value']}})});
  const result=evaluate(t,{},environment(),'sample',false,{},undefined,undefined,new Map());
  assert.ok(!result.findings.some(f=>f.message.includes('Unresolved output')));
  assert.equal(result.template.Resources.X.Properties.Value,unknown);
});

// @verifies DI-034-01 DI-006-01
test('editing role policies drops only the old inline grant',()=>{
  const make=PolicyName=>doc({Role:{Type:'AWS::IAM::Role',Properties:{RoleName:'Work',Policies:[{PolicyName,PolicyDocument:{}}]}}});
  const env={...environment(),roles:{},managed_policies:{},ssm_parameters:[]};
  const ledger=new Ledger(env);
  const {before,after,results}=diff(make('Before'),make('After'),env);
  ledger.loadRoles(new Map([['sample',before]]));
  env.roles.Work.policies.push({name:'Independent',document:{}});
  ledger.apply([{stack:'sample',before,after,changes:results}],1);
  assert.deepEqual(env.roles.Work.policies.map(p=>p.name),['After','Independent']);
});

// @verifies DI-082-01 DI-019-01
test('retaining a child preserves its physical names and detaches only its own subtree',()=>{
  const env={...environment(),roles:{},managed_policies:{},ssm_parameters:[]};
  const type='AWS::S3::Bucket';
  const child='sample/Child';
  env.stacks[child]={resources:[{type,logical_id:'B',physical_id:'retained'}]};
  env.stacks[child+'/Grandchild']={resources:[]};
  env.stacks.other={resources:[]};
  const ledger=new Ledger(env);
  const t=doc({Child:{Type:'AWS::CloudFormation::Stack',DeletionPolicy:'Retain'}});
  const {before,after,results}=diff(t,doc({}),env);
  ledger.apply([{stack:'sample',before,after,changes:results}],2);
  assert.deepEqual(Object.keys(env.stacks),['other']);
  assert.equal(ledger.missing(child),2);
  const next=diff(doc({}),doc({B:{Type:type,Properties:{BucketName:'retained'}}}),env);
  const findings=[];
  ledger.check([{stack:'new',...next,changes:next.results,findings}]);
  assert.ok(findings.some(f=>f.message.includes('Retain(2):sample/Child')));
});

// @verifies DI-015-01 DI-034-01
test('a resource name cannot satisfy a missing role but local SSM writes satisfy dynamic references',()=>{
  const env={...environment(),roles:{},managed_policies:{},ssm_parameters:[]};
  const {before,after,results}=diff(doc({}),doc({Bucket:{Type:'AWS::S3::Bucket',Properties:{BucketName:'work'}},
    Key:{Type:'AWS::SSM::Parameter',Properties:{Name:'/key',Type:'String',Value:'v'}},
    Use:resource({Role:'work',Value:'{{resolve:ssm:/key}}'})}),env);
  const findings=[];
  new Ledger(env).check([{stack:'sample',before,after,changes:results,findings}]);
  assert.deepEqual(findings.map(f=>f.message),['Missing role work']);
});

// @verifies DI-013-01 DI-091-01
test('unversioned changes and text loss are independent sources of uncertainty',()=>{
  const make=Text=>doc({X:resource({Text,Version:'{{resolve:ssm:/key}}'})});
  const change=diff(make('?'),make('字')).results[0];
  assert.equal(change.textOnly,undefined);
  assert.deepEqual(change.possible.map(c=>c.change),['none','update']);
});

// @verifies DI-091-01 DI-013-01
test('dynamic delimiters and prior simulated Split values are never literal deployed twins',()=>{
  const make=(sep,text)=>doc({X:resource({Value:{'Fn::Select':[0,{'Fn::Split':[sep,text]}]}})});
  const dynamic=make('?{{resolve:ssm:/separator}}','a?b');
  assert.notEqual(diff(dynamic,dynamic).kinds.X,'none');
  const env=environment();
  env.stacks.sample.inputOrigins=new Map();
  const result=diff(make('-','??-end'),make('-','本番-end'),env);
  assert.equal(result.kinds.X,'update');
  assert.equal(result.results[0].possible,undefined);
  assert.equal(result.after.uncheckedText,undefined);
});


// @verifies DI-012-01 DI-013-01
test('compare siblings after known changes and preserve non-metadata SAM fields',()=>{
  const make=(first,text,extra={})=>doc({X:resource({first,text},extra)});
  assert.equal(diff(make(1,'?'),make(2,'差')).after.uncheckedText,undefined);
  for(const field of ['UpdatePolicy']){
    assert.equal(diff(make(1,'x'),make(1,'x',{[field]:{SamResourceId:'X'}})).kinds.X,'update');
  }
  assert.equal(diff(make(1,'x',{Metadata:[]}),make(1,'x')).kinds.X,'update');
  for(const Metadata of [null,[],{},'x']){
    const t=make('a','b',{Metadata});
    assert.equal(diff(t,t).kinds.X,'none');
  }
  for(const [a,b] of [['1',1],[1,'1'],[true,'true'],[null,'null']]){
    assert.equal(diff(make(a,''),make(b,'')).results[0].possible,undefined);
    assert.equal(diff(make(a,''),make(b,'')).kinds.X,'update');
  }
});

// @verifies DI-013-01 DI-091-01
test('distinguish lost split delimiters, array elements and known mutable siblings',()=>{
  const split={'Fn::Split':['?','a?b']};
  const t=doc({X:resource({Parts:split})});
  assert.equal(diff(t,t).kinds.X,'none');
  const make=(Key,other='x')=>doc({X:resource({Items:[{Key,other}, {Key:'stable'}],nested:{value:null}})});
  const env=environment({createOnlyProperties:['/properties/Items/*/Key']});
  for(const [other,want] of [['x',['none','replace']],['{{resolve:ssm:/key}}',['none','update','replace']],['y',['update','replace']]]){
    const result=diff(make('?'),make('字',other),env).results[0];
    assert.deepEqual(result.possible.map(c=>c.change),want);
  }
});

// @verifies DI-016-01 DI-017-01
test('attribute replacement paths and dependent text changes propagate in either order',()=>{
  const env=environment({createOnlyProperties:['/Metadata/Version']});
  const make=Version=>doc({Client:resource({Name:{Ref:'Source'}}),Source:resource({Version:1},{Metadata:{Version}})});
  assert.deepEqual(diff(make(1),make(2),env).kinds,{Client:'update',Source:'replace'});
  const t=doc({X:resource({Name:{Ref:'X'}})});
  assert.equal(diff(t,t).kinds.X,'none');
});

// @verifies DI-013-01 DI-022-01
test('exports with one unresolved side or substituted text retain an uncertain outcome',()=>{
  const make=Value=>doc({},{Outputs:{Out:{Value,Export:{Name:'out'}}}});
  for(const [old,next] of [['?', '字'],['a',{Ref:'Unknown'}],[{Ref:'Unknown'},'b']]){
    const {before,after,results}=diff(make(old),make(next));
    assert.equal(exportChange('out',before,after,results),'unknown');
  }
});

// @verifies DI-013-01 DI-015-01
test('one-sided parameter declarations and condition mapping changes affect opaque values',()=>{
  const make=(Parameters={},v='v')=>doc({X:resource({Value:{'Fn::If':['Use',{Ref:'P'},'fallback']}})},
    {Parameters,Conditions:{Use:true},Mappings:{M:{Key:{Value:v}}}});
  const param={P:{Type:'String',NoEcho:true}};
  for(const [a,b] of [[make(param),make()],[make(),make(param)],[make(param),make(param,'other')]]){
    assert.equal(diff(a,b,environment(),{old:a.Parameters.P?{P:'****'}:{},next:b.Parameters.P?{P:'****'}:{}}).kinds.X,'update');
  }
});


// @verifies DI-017-01 DI-016-01
test('cyclic references converge without turning a local update into its own replacement',()=>{
  const pair=doc({A:resource({Key:{Ref:'B'}}),B:resource({Key:{Ref:'A'}})});
  const check=()=>diff(pair,pair).kinds;
  assert.deepEqual(runInNewContext('check()',{check},{timeout:1000}),{A:'none',B:'none'});
  const make=v=>doc({A:resource({Key:{'Fn::GetAtt':'A.Output'},v})});
  const env=environment({createOnlyProperties:['/properties/Key']});
  assert.equal(diff(make(1),make(2),env).kinds.A,'update');
});

// @verifies DI-013-01 DI-016-01 DI-091-01
test('mutable metadata and unresolved sibling values keep updates possible',()=>{
  const make=(Key,tag)=>doc({A:resource({Key,other:null,empty:'',nested:{s:'ok'}},{Metadata:{tag}})});
  const env=environment({createOnlyProperties:['/properties/Key','/properties/other/Id']});
  const result=diff(make('?','?'),make('字','語'),env).results[0];
  assert.deepEqual(result.possible.map(c=>c.change),['none','update','replace']);
  const select=(index,text)=>doc({X:resource({Value:{'Fn::Select':[index,{'Fn::Split':['-',text]}]}})});
  assert.equal(diff(select('0','?-b'),select(0,'字-b')).after.uncheckedText,undefined);
  const expression=sep=>doc({X:resource({Value:{'Fn::Split':[sep,'a?b']}})},{Parameters:{Sep:{Default:'?'}}});
  const dynamic=expression({Ref:'Sep'});
  assert.ok(diff(dynamic,dynamic).after.uncheckedText.has('X'));
});


// @verifies DI-006-01 DI-019-01
test('deployed names and the default live ledger distinguish missing and ambiguous physical names',()=>{
  const bucket=BucketName=>({Type:'AWS::S3::Bucket',Properties:{BucketName}});
  for(const [physical_id,expected] of [['prefix-'+unknown,['warning']],['known',[]],['',[]]]){
    const env={...environment(),roles:{},managed_policies:{},ssm_parameters:[]};
    env.stacks.sample.resources=[{logical_id:'Old',physical_id,type:'AWS::S3::Bucket'}];
    const ledger=new Ledger(env);
    assert.equal(ledger.replay,false);
    const {before,after,results}=diff(doc({}),doc({A:bucket('prefix-a'),B:bucket('prefix-b')}),env);
    const findings=[];
    ledger.check([{stack:'new',before,after,changes:results,findings}]);
    assert.deepEqual(findings.map(f=>f.severity),expected);
  }
});

// @verifies DI-019-01
test('same-step name collisions notify every partial claimant exactly once',()=>{
  const env={...environment(),roles:{},managed_policies:{},ssm_parameters:[]};
  const ledger=new Ledger(env);
  const proposal=(stack,BucketName)=>{
    const {before,after,results}=diff(doc({}),doc({A:{Type:'AWS::S3::Bucket',Properties:{BucketName}}}),env);
    return {stack,before,after,changes:results,findings:[]};
  };
  const entries=[proposal('a','prefix-'+unknown),proposal('b','prefix-'+unknown),proposal('c','prefix-c')];
  ledger.check(entries);
  for(const entry of entries)assert.deepEqual(entry.findings.map(f=>f.severity),['warning']);
  const alone=proposal('alone','prefix-'+unknown);
  alone.before=alone.after;
  alone.changes[0].change='replace';
  ledger.check([alone]);
  assert.deepEqual(alone.findings.map(f=>f.severity),['warning']);
});

// @verifies DI-019-01 DI-006-01
test('deleting an unresolved name releases it while retained names still conflict',()=>{
  for(const retain of [true,false]){
    const env={...environment(),roles:{},managed_policies:{},ssm_parameters:[]};
    const ledger=new Ledger(env);
    const make=BucketName=>doc({A:{Type:'AWS::S3::Bucket',Properties:{BucketName},DeletionPolicy:retain?'Retain':'Delete'}});
    const t=make('prefix-'+unknown);
    const step=(a,b)=>{
      const {before,after,results}=diff(a,b,env);
      return {stack:'sample',before,after,changes:results,findings:[]};
    };
    ledger.apply([{...step(doc({}),t),next:{template:t,parameters:{}}}],1);
    ledger.apply([step(t,doc({}))],2);
    const next=step(doc({}),make('prefix-a'));
    ledger.check([next]);
    assert.deepEqual(next.findings.map(f=>f.severity),retain?['warning']:[]);
  }
});

// @verifies DI-015-01 DI-006-01
test('preserve prior unequal SSM evidence across unchanged writes and invalidate on recreation',()=>{
  for(const mode of ['same','delete','create','unrelated']){
    const env={...environment(),roles:{},managed_policies:{},ssm_parameters:['/flag']};
    const def={Type:'AWS::SSM::Parameter::Value<String>',Default:'/flag'};
    const consumer={template:doc({},{Parameters:{P:def}}),resources:[],parameters:{},ssm_equal:{P:false}};
    env.stacks.consumer=consumer;
    env.stacks.sample.template=doc({});
    const ledger=new Ledger(env);
    const make=Description=>doc({X:{Type:'AWS::SSM::Parameter',Properties:{Name:'/flag',Value:'v',Description}}});
    const a=mode==='create'||mode==='unrelated'?doc({}):make('old');
    const b=mode==='delete'?doc({}):mode==='unrelated'?doc({X:{Type:'AWS::Logs::LogGroup',Properties:{LogGroupName:'/flag'}}},{Parameters:{P:def}}):make('new');
    const {before,after,results}=diff(a,b,env);
    const next={template:b,parameters:{P:'/flag'}};
    ledger.apply([{stack:'sample',before,after,changes:results,next}],1);
    assert.equal(consumer.ssm_equal.P,mode==='same'||mode==='unrelated'?false:null,mode);
    if(mode==='unrelated')assert.equal(next.ssm_equal.P,true);
  }
});


// @verifies DI-019-01 DI-035-01
test('only deployed active identifiers reserve names and role loading leaves SSM untouched',()=>{
  const key='/properties/Id';
  for(const [Id,expected] of [[undefined,[]],['dupe',['error']],['',[]]]){
    const env={...environment({primaryIdentifier:[key],createOnlyProperties:[key,'/properties/Name']}),roles:{},managed_policies:{},ssm_parameters:[]};
    const old=doc({Old:resource({Id,Name:'dupe'},{Condition:'Used'})},
      {Conditions:{Used:{'Fn::Equals':[{Ref:'Missing'},'yes']}}});
    if(Id===undefined)delete old.Resources.Old.Properties.Id;
    env.stacks.sample={template:old,parameters:{},resources:[{logical_id:'Old',physical_id:'',type:kind}]};
    const ledger=new Ledger(env);
    const {before,after,results}=diff(doc({}),doc({X:resource({Id:Id===''?unknown:'dupe'})}),env);
    const findings=[];
    ledger.check([{stack:'new',before,after,changes:results,findings}]);
    assert.deepEqual(findings.map(f=>f.severity),expected);
    const active=evaluate(doc({S:{Type:'AWS::SSM::Parameter',Properties:{Name:'/flag'}}}),{},env,'sample',true);
    ledger.loadRoles(new Map([['sample',active]]));
    assert.deepEqual(env.ssm_parameters,[]);
  }
});

// @verifies DI-019-01
test('duplicate known names are errors without additional partial-name warnings',()=>{
  const env={...environment(),roles:{},managed_policies:{},ssm_parameters:[]};
  const bucket={Type:'AWS::S3::Bucket',Properties:{BucketName:'shared'}};
  const {before,after,results}=diff(doc({}),doc({A:bucket,B:bucket}),env);
  const findings=[];
  new Ledger(env).check([{stack:'sample',before,after,changes:results,findings}]);
  assert.ok(findings.length>0);
  assert.ok(findings.every(f=>f.severity==='error'));
});

// @verifies DI-011-01 DI-010-01
test('condition references respect inactive resources and malformed numeric references stay unresolved',()=>{
  const template=doc({Off:resource({},{Condition:'Never'}),B:resource({},{Condition:'Check'}),
    X:resource({Invalid:{Ref:1}})},{
    Conditions:{Never:false,Check:{'Fn::Equals':[{Ref:'Off'},'x']}},Parameters:{'1':{Default:'value'}}});
  const result=evaluate(template,{},environment(),'sample',false);
  assert.ok(result.findings.some(f=>f.message.includes('inactive resource: Off')));
  assert.equal(result.template.Resources.X.Properties.Invalid,unknown);
});

// @verifies DI-091-01 DI-019-01
test('only an observed deployed immutable name can recover question marks',()=>{
  const Type='AWS::CloudWatch::Alarm';
  const t=doc({Alarm:{Type,Properties:{AlarmName:'a?'}}});
  for(const fixed of [false,true]){
    const env=environment();
    env.schemas[Type]={createOnlyProperties:fixed?['/properties/AlarmName']:[]};
    env.stacks.sample.resources=[{logical_id:'Alarm',type:Type,physical_id:'a日'}];
    const {before,after}=diff(t,t,env);
    assert.equal(before.template.Resources.Alarm.Properties.AlarmName,fixed?'a日':'a?');
    assert.equal(after.template.Resources.Alarm.Properties.AlarmName,'a?');
  }
});


// @verifies DI-019-01 DI-011-01
test('observed condition evidence fixes a deployed identifier before the next claim',()=>{
  const key='/properties/Id';
  const env={...environment({primaryIdentifier:[key],createOnlyProperties:[key]}),roles:{},managed_policies:{},ssm_parameters:[]};
  const template=doc({Old:resource({Id:{'Fn::If':['Used','reserved','other']}},{Condition:'Used'})},
    {Conditions:{Used:{'Fn::Equals':[{Ref:'Missing'},'yes']}}});
  env.stacks.sample={template,parameters:{},resources:[{logical_id:'Old',physical_id:'physical',type:kind}]};
  const {before,after,results}=diff(doc({}),doc({X:resource({Id:'reserved'})}),env);
  const findings=[];
  new Ledger(env).check([{stack:'other',before,after,changes:results,findings}]);
  assert.deepEqual(findings.map(f=>f.severity),['error']);
});

// @verifies DI-019-01
test('an unrelated REST API deployment ID cannot prove that a method is below the root',()=>{
  const type='AWS::ApiGateway::Method';
  const keys=['RestApiId','ResourceId','HttpMethod'].map(k=>'/properties/'+k);
  const env={...environment(),roles:{},managed_policies:{},ssm_parameters:[]};
  env.schemas[type]={primaryIdentifier:keys,createOnlyProperties:keys};
  const deployment='AWS::ApiGateway::Deployment';
  env.stacks.sample={parameters:{},resources:[{logical_id:'D',physical_id:'same',type:deployment}],
    template:doc({D:{Type:deployment,Properties:{RestApiId:'api'}}})};
  const method=ResourceId=>({Type:type,Properties:{RestApiId:'api',ResourceId,HttpMethod:'GET'}});
  const {before,after,results}=diff(doc({}),doc({A:method(unknown+'\u0005'),B:method('same')}),env);
  const findings=[];
  new Ledger(env).check([{stack:'new',before,after,changes:results,findings}]);
  assert.deepEqual(findings.map(f=>f.severity),['warning']);
});

// @verifies DI-016-01
test('nullable siblings and nested numeric leaves survive masking immutable fields',()=>{
  const env=environment({createOnlyProperties:['/properties/Key','/properties/Optional/Id']});
  const make=Key=>doc({A:resource({Key,Optional:null,Other:{n:1}})});
  assert.deepEqual(diff(make('?'),make('字'),env).results[0].possible.map(c=>c.change),['none','replace']);
});

// @verifies DI-011-01 DI-019-01
test('cyclic name references keep the identity already returned to a consumer',()=>{
  const bucket=(prefix,id)=>({Type:'AWS::S3::Bucket',Properties:{BucketName:{'Fn::Join':['-',[prefix,{Ref:id}]]}}});
  const t=doc({X:resource({Name:{Ref:'A'}}),A:bucket('a','B'),B:bucket('b','A')});
  const e=evaluate(t,{},environment(),'sample',false);
  assert.equal(e.identities.get('A').ref,e.template.Resources.X.Properties.Name);
  assert.equal(e.identities.get('B').ref,'b-'+unknown);
});


// @verifies DI-013-01 DI-077-01
test('an undeclared nested input does not turn a resource reference into a parameter dependency',()=>{
  const t=doc({X:resource({Key:{'Fn::GetAtt':'Y.Output'}}),Y:resource()});
  const env=environment();
  const {before,after}=diff(t,t,env);
  after.inputOrigins=new Map([['Y','1']]);
  assert.equal(changes(before,after,env,'sample')[0].change,'none');
});

// @verifies DI-011-01 DI-091-01
test('a proposed conditional with an inherited unknown does not report a deployed condition',()=>{
  const t=doc({X:resource({Value:{'Fn::If':['Use','x','y']}})},
    {Parameters:{Flag:{Type:'String'}},Conditions:{Use:{'Fn::Equals':[{Ref:'Flag'},'yes']}}});
  const deployed=evaluate(doc({Y:resource({Value:{'Fn::Split':['?','a?b']}})}),{},environment(),'sample',true);
  const Flag=deployed.template.Resources.Y.Properties.Value;
  const next=evaluate(t,{Flag},environment(),'sample',false);
  assert.equal(next.template.Resources.X.Properties.Value,unknown);
  assert.deepEqual(next.findings,[]);
});


// @verifies DI-091-01 DI-016-01
test('identical Select expressions can differ from an observed physical alarm name',()=>{
  const Type='AWS::CloudWatch::Alarm',env=environment();
  env.schemas[Type]={createOnlyProperties:['/properties/AlarmName']};
  env.stacks.sample.resources=[{logical_id:'Alarm',type:Type,physical_id:'a日'}];
  const AlarmName={'Fn::Select':[0,{'Fn::Split':['-','a?-end']}]};
  const t=doc({Alarm:{Type,Properties:{AlarmName}}});
  const {before,after,results}=diff(t,t,env);
  assert.equal(before.template.Resources.Alarm.Properties.AlarmName,'a日');
  assert.equal(after.template.Resources.Alarm.Properties.AlarmName,'a?');
  assert.equal(results[0].change,'replace');
  assert.equal(results[0].possible,undefined);
});

// @verifies DI-005-01 DI-092-01
test('later warnings cannot downgrade a blocked stack, step or rehearsal',()=>{
  const row=(...levels)=>({verdict:'PASS',findings:levels.map(severity=>({severity}))});
  for(const [layout,expectedRows,expectedSteps] of [
    [[[row('error','warning')]],[['BLOCKED']],['BLOCKED']],
    [[[row('error'),row('warning')]],[['BLOCKED','INDETERMINATE']],['BLOCKED']],
    [[[row('error')],[row('warning')]],[['BLOCKED'],['INDETERMINATE']],['BLOCKED','INDETERMINATE']]
  ]){
    const steps=layout.map(stacks=>({stacks}));
    const result={summary:{error:0,warning:0},verdict:'PASS',steps};
    summarizeSteps(result);
    assert.deepEqual(steps.map(step=>step.stacks.map(stack=>stack.verdict)),expectedRows);
    assert.deepEqual(steps.map(step=>step.verdict),expectedSteps);
    assert.equal(result.verdict,'BLOCKED');
    assert.deepEqual(result.summary,{error:1,warning:1});
  }
});

// @verifies DI-014-02
test('dependency cycles retain only logical IDs and distinguish conditional paths',()=>{
  const Conditions={On:true,Off:false,Maybe:{Ref:'External'}};
  const cycles=(Resources,extra={})=>evaluate(doc(Resources,{Conditions,...extra}),{},environment(),'sample',false)
    .findings.filter(f=>f.check==='reference').map(f=>[f.severity,f.message]);
  const link={Ref:'B'}, back=resource({Target:{Ref:'A'}});
  const definite=[['error','Circular dependency: A -> B -> A']], possible=[['warning','Circular dependency: A -> B -> A']];
  assert.deepEqual(cycles({A:resource({Target:link}),B:back}),definite);
  assert.deepEqual(cycles({A:resource({},{DependsOn:['B']}),B:resource({},{DependsOn:'A'})}),definite);
  assert.deepEqual(cycles({A:resource({Target:{'Fn::GetAtt':['B','Sensitive']}}),
    B:resource({Name:{'Fn::Sub':'private-${C.Arn}'}}),C:back}),[['error','Circular dependency: A -> B -> C -> A']]);
  assert.deepEqual(cycles({A:resource({Target:{Ref:'A'}})}),[['warning','Circular dependency: A -> A']]);
  const choose=(name,yes,no)=>({'Fn::If':[name,yes,no]});
  for(const [name,expected] of [['On',definite],['Off',[]],['Maybe',possible]]){
    assert.deepEqual(cycles({A:resource({X:choose(name,link,'hidden')}),B:back}),expected);
    assert.deepEqual(cycles({A:resource({X:link}),B:{...back,Condition:name}}),expected);
    assert.deepEqual(cycles({A:resource({X:link},{Condition:name}),B:back}),expected);
  }
  assert.deepEqual(cycles({A:resource({X:choose('On',0,link)}),B:back}),[]);
  assert.deepEqual(cycles({A:resource({X:choose('Off',0,link)}),B:back}),definite);
  assert.deepEqual(cycles({A:resource({X:choose('Maybe',0,link)}),B:back}),possible);
  assert.deepEqual(cycles({A:resource({X:choose('Maybe',link,0),Y:link}),B:back}),definite);
  assert.deepEqual(cycles({A:resource({X:link,Y:choose('Maybe',link,0)}),B:back}),definite);
  assert.deepEqual(cycles({A:resource({X:choose('Maybe',choose('On',link,0),0)}),B:back}),possible);
  assert.deepEqual(cycles({A:resource({X:choose('Off',choose('On',link,0),0)}),B:back}),[]);
  assert.deepEqual(cycles({A:resource({X:{'Fn::Sub':['${B}',{B:'literal'}]}}),B:back}),[]);
  assert.deepEqual(cycles({A:resource({X:link}),B:resource(),C:back},{Outputs:{B:{Value:{Ref:'A'}}}}),[]);
  assert.deepEqual(cycles({A:resource({X:link}),B:resource({X:{Ref:'C'}}),C:resource()}),[]);
});

// @verifies DI-014-02
test('an output sharing an ID and an uncertain shortcut cannot obscure a definite cycle',()=>{
  const template=doc({
    A:resource({First:{'Fn::If':['Maybe',{Ref:'C'},0]},Second:{Ref:'B'}}),
    B:resource({Next:{Ref:'C'}}),C:resource({Next:{Ref:'B'}})
  },{Conditions:{Maybe:{Ref:'External'}},Outputs:{B:{Value:'unrelated'}}});
  const findings=evaluate(template,{},environment(),'sample',false).findings;
  assert.deepEqual(findings.filter(f=>f.check==='reference').map(f=>[f.message,f.severity]),
    [['Circular dependency: B -> C -> B','error']]);
});

// @verifies DI-097-01
test('only documented conditional properties update in place, never overriding another cause',()=>{
  const db='AWS::RDS::DBInstance',asg='AWS::AutoScaling::AutoScalingGroup';
  const pairs=[[db,{BackupRetentionPeriod:5,PreferredMaintenanceWindow:'wed:03:00-wed:04:00',AutoMinorVersionUpgrade:false,MultiAZ:true,DBParameterGroupName:'default.mysql8.0'}],
    [asg,{LaunchTemplate:{Version:'2'},LaunchConfigurationName:'new',VPCZoneIdentifier:['subnet-a']}]];
  for(const [Type,values] of pairs){
    const env=environment();
    const prior={...Object.fromEntries(Object.keys(values).map(k=>[k,'old'])),Engine:'mysql',AvailabilityZone:'a',Other:'old'};
    const change=(props,base=prior)=>{
      const item=Properties=>doc({X:{Type,Properties}});
      return diff(item(base),item({...base,...props}),env).results[0];
    };
    const paths=Object.keys(values).map(k=>'/properties/'+k);
    const schema=env.schemas[Type]={handlers:{update:{}},conditionalCreateOnlyProperties:[...paths,'/properties/Other'],
      createOnlyProperties:['/properties/Engine','/properties/AvailabilityZone']};
    for(const [key,value] of Object.entries(values)){
      assert.equal(change({[key]:value}).change,'update',key);
      assert.equal(change({[key]:value}).reason,'Resource attributes or inputs changed');
      assert.equal(change({[key]:value,Other:'new'}).possible.at(-1).change,'replace');
      const definite=change({[key]:value,Engine:'postgres'});
      assert.equal(definite.change,'replace');
      assert.equal(definite.possible,undefined);
      assert.equal(change({}, {...prior,[key]:value}).change,'none');
      assert.ok(change({[key]:undefined},{...prior,[key]:value}).possible);
      const absent={...prior};
      delete absent[key];
      assert.equal(change({[key]:value},absent).change,'update',key);
    }
    if(Type===db){
      for(const Engine of ['aurora-mysql','aurora-postgresql',{Ref:'Missing'}])
        assert.ok(change({MultiAZ:true},{...prior,Engine}).possible);
      assert.ok(change({MultiAZ:true},{...prior,DBClusterIdentifier:'c'}).possible);
      assert.match(change({MultiAZ:true,AvailabilityZone:'b'}).reason,/MultiAZ/);
      schema.createOnlyProperties.push('/properties/MultiAZ');
      assert.equal(change({MultiAZ:true}).change,'replace');
    }
    schema.handlers={create:{}};
    assert.equal(change(values).change,'replace');
  }
});

// @verifies DI-097-01
test('in-place updates distinguish pending resource values from possibly absent settings',()=>{
  const env=environment();
  const db='AWS::RDS::DBInstance', asg='AWS::AutoScaling::AutoScalingGroup';
  const launch='AWS::EC2::LaunchTemplate';
  env.schemas[launch]={handlers:{update:{}}};
  env.schemas[asg]={handlers:{update:{}},conditionalCreateOnlyProperties:['/properties/LaunchTemplate']};
  env.schemas[db]={handlers:{update:{}},conditionalCreateOnlyProperties:['/properties/DBParameterGroupName']};
  const cluster=ImageId=>doc({
    L:{Type:launch,Properties:{LaunchTemplateData:{ImageId}}},
    A:{Type:asg,Properties:{LaunchTemplate:{LaunchTemplateId:{Ref:'L'},Version:{'Fn::GetAtt':['L','LatestVersionNumber']}}}}
  });
  const result=diff(cluster('ami-old'),cluster('ami-new'),env);
  assert.equal(result.kinds.A,'update');
  const replacing=cluster('ami-new');
  replacing.Resources.A.UpdatePolicy={AutoScalingReplacingUpdate:{WillReplace:true}};
  const previous=cluster('ami-old');
  previous.Resources.A.UpdatePolicy=replacing.Resources.A.UpdatePolicy;
  const candidate=diff(previous,replacing,env).results.find(c=>c.logicalId==='A');
  assert.equal(candidate.change,'replace');
  assert.ok(candidate.possible);
  assert.equal(candidate.reason,'Change at /properties/LaunchTemplate');
  assert.deepEqual(candidate.possible.map(c=>c.change),['none','replace']);
  const instance=(value,Use)=>doc({
    G:{Type:'AWS::RDS::DBParameterGroup',Properties:{Family:'mysql8.0',Description:'group'}},
    D:{Type:db,Properties:value===undefined?{}:{DBParameterGroupName:value}}
  },{Conditions:{Use}});
  const check=(a,b)=>diff(a,b,env).results.find(c=>c.logicalId==='D').change;
  const ref={Ref:'G'}, old=instance('old'), next=instance(ref);
  const conditional={'Fn::If':['Use',ref,{Ref:'AWS::NoValue'}]};
  assert.equal(check(old,next),'update');
  assert.equal(check(old,instance(conditional,true)),'update');
  assert.equal(check(old,instance({'Fn::If':['Use',{Ref:'AWS::NoValue'},ref]},false)),'update');
  assert.equal(check(old,instance(conditional,false)),'replace');
  assert.equal(check(old,instance(conditional,unknown)),'replace');
  assert.equal(check(instance(conditional,unknown),old),'update');
  assert.equal(check(old,instance({'Fn::If':['Use','one',ref]},unknown)),'update');
  assert.equal(check(instance(undefined),next),'update');
});

// @verifies DI-097-01
test('adding a parameter group and its first DBParameterGroupName reference updates the instance',()=>{
  const env=environment();
  const Type='AWS::RDS::DBInstance';
  env.schemas[Type]={handlers:{update:{}},conditionalCreateOnlyProperties:['/properties/DBParameterGroupName']};
  const old=doc({DB:{Type,Properties:{Engine:'mysql'}}});
  const next=doc({
    Group:{Type:'AWS::RDS::DBParameterGroup',Properties:{Family:'mysql8.0',Description:'new group'}},
    DB:{Type,Properties:{Engine:'mysql',DBParameterGroupName:{Ref:'Group'}}}
  });
  assert.deepEqual(diff(old,next,env).kinds,{Group:'create',DB:'update'});
});

// @verifies DI-097-01
test('proposed Auto Scaling replacement policy takes precedence only on triggering changes',()=>{
  const Type='AWS::AutoScaling::AutoScalingGroup',env=environment();
  const keys=['LaunchTemplate','LaunchConfigurationName','VPCZoneIdentifier'];
  env.schemas[Type]={handlers:{update:{}},conditionalCreateOnlyProperties:keys.map(k=>'/properties/'+k)};
  const policy=WillReplace=>({AutoScalingReplacingUpdate:{WillReplace}});
  const rolling={AutoScalingRollingUpdate:{MaxBatchSize:1}};
  const template=(Properties,UpdatePolicy)=>doc({A:{Type,Properties,UpdatePolicy}},
    {Parameters:{Replace:{Type:'String'}},Conditions:{Use:unknown}});
  const check=(props,update,old={},prior,Replace='false')=>diff(template(old,prior),template(props,update),
    env,{old:{Replace:'false'},next:{Replace}}).results[0];
  const uncertainFlag={'Fn::If':['Use',true,false]};
  for(const key of keys){
    const props={[key]:key==='LaunchTemplate'?{Version:'2'}:key==='VPCZoneIdentifier'?['subnet-a']:'config'};
    for(const flag of [true,'true']){
      const c=check(props,policy(flag));
      assert.equal(c.change,'replace',key);
      assert.equal(c.possible,undefined);
      assert.equal(c.reason,'Change at /properties/'+key);
    }
    for(const update of [undefined,rolling,policy(false),policy('false'),policy(undefined)])
      assert.equal(check(props,update,{},policy(true)).change,'update');
    for(const update of [policy(uncertainFlag),{AutoScalingReplacingUpdate:uncertainFlag},uncertainFlag]){
      const c=check(props,update);
      assert.equal(c.change,'replace');
      assert.ok(c.possible);
    }
    assert.equal(check(props,{...policy(true),...rolling}).change,'replace');
    assert.equal(check(props,policy({Ref:'Replace'}),{},undefined,'true').change,'replace');
    assert.equal(check(props,policy({Ref:'Replace'})).change,'update');
    assert.equal(check(props,policy(true),props).change,'update');
  }
  assert.equal(check({MinSize:2},policy(true),{MinSize:1},policy(true)).change,'update');
  assert.equal(check({PlacementGroup:'new'},policy(true)).change,'replace');
  assert.equal(check({PlacementGroup:'new'},policy(uncertainFlag)).change,'update');
  assert.equal(check({PlacementGroup:'new'},policy(false)).change,'update');
  env.schemas[Type].conditionalCreateOnlyProperties=[];
  assert.equal(check({LaunchConfigurationName:'new'},policy(false)).change,'update');
  assert.equal(check({LaunchConfigurationName:'new'},policy(true)).change,'replace');
  assert.ok(check({LaunchConfigurationName:'new'},policy(uncertainFlag)).possible);
});
