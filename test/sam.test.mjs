import { test } from 'node:test';
import assert from 'node:assert/strict';
import { expandSam } from '../dist/sam.js';

const env = {partition: 'aws', region: 'us-east-2', managed_policies: {}};
const fn = (p = {}) => ({Type: 'AWS::Serverless::Function',
  Properties: {Runtime: 'nodejs22.x', Handler: 'main.run', InlineCode: 'return 7', ...p}});
const machine = (p = {}) => ({Type: 'AWS::Serverless::StateMachine',
  Properties: {Definition: {StartAt: 'Finish', States: {Finish: {Type: 'Succeed'}}}, ...p}});
const event = (Type, Properties) => ({Type, Properties});
const schedule = (properties = {}) => event('Schedule', {Schedule: 'rate(2 hours)', ...properties});
const arn = (id) => ({'Fn::GetAtt': [id, 'Arn']});

function expand(Resources, extra = {}, parameters = {}) {
  const findings = [];
  const out = expandSam({Resources, ...extra}, parameters, env, findings);
  return {resources: out.Resources, messages: findings.map(f => f.message)};
}

// @verifies DI-049-01
test('unsupported settings on the parent or in globals prevent child generation', () => {
  for (const [kind, create, properties] of [
    ['Function', fn, ['AutoPublishAliasAllProperties']],
    ['StateMachine', machine, ['AutoPublishAlias','DeploymentPreference']]
  ]) {
    for (const key of properties) for (const global of [false,true]) {
      const setting = {[key]: true};
      const {resources, messages} = expand({Main: create(global ? {} : setting)},
        global ? {Globals: {[kind]: setting}} : {});
      assert.deepEqual(Object.keys(resources), ['Main']);
      assert.ok(messages.some(m => m.includes(key)));
    }
  }
});

// @verifies DI-050-01
test('unknown events leave their siblings intact and false conditions do not conceal connectors', () => {
  const {resources, messages} = expand({
    Job: fn({Events: {Timer: schedule(), Other: event('Unknown', {})}, PropagateTags: true, Tags: {Team: 'blue'}}),
    Input: {Type: 'AWS::SQS::Queue', Condition: 'Never', Connectors: {}},
    Retry: fn({EventInvokeConfig: {DestinationConfig: {
      OnFailure: {Type: 'SQS', Destination: {'Fn::If': ['Never','a','b']}}
    }}})
  }, {Conditions: {Never: false}});
  assert.equal(resources.JobTimer.Type, 'AWS::Events::Rule');
  assert.equal(resources.JobOther, undefined);
  assert.equal(resources.RetryEventInvokeConfig, undefined);
  for (const hint of ['Unknown', 'Connectors', 'Fn::If', 'PropagateTags']) assert.ok(messages.some(m => m.includes(hint)));
});

// @verifies DI-056-01
test('merge globals without resolving deployment expressions or appending architectures', () => {
  const vars = {Remote: {'Fn::ImportValue': 'ServiceUrl'}, Config: '{{resolve:ssm:/demo/path}}', Local: 'global'};
  const defaults = {Architectures: ['x86_64'], Layers: ['base'], Timeout: 5, Environment: {Variables: vars}};
  const {resources} = expand({Job: fn({Architectures: ['arm64'], Layers: ['extra'], Timeout: 8,
    Environment: {Variables: {Local: 'local'}}})}, {Globals: {Function: defaults}});
  const p = resources.Job.Properties;
  assert.deepEqual(p.Architectures, ['arm64']);
  assert.deepEqual(p.Layers, ['base','extra']);
  assert.equal(p.Timeout, 8);
  assert.deepEqual(p.Environment.Variables, {...vars, Local:'local'});
  assert.equal(vars.Local, 'global');
});

// @verifies DI-057-01
test('only inheritable attributes reach event and role resources', () => {
  const attributes = {Condition:'Ready', DeletionPolicy:'Retain', UpdateReplacePolicy:'Delete'};
  const job = {...fn({Events: {Wake: schedule({Name:'alarm'})}}), ...attributes, DependsOn:'Setup', Metadata:{Note:'a'}};
  const {resources, messages} = expand({Job: job});
  assert.deepEqual(messages, []);
  assert.equal(resources.Job.DependsOn, 'Setup');
  for (const child of [resources.JobWake, resources.JobWakePermission, resources.JobRole]) {
    for (const [k,v] of Object.entries(attributes)) assert.equal(child[k], v);
    assert.equal(child.DependsOn, undefined);
    assert.equal(child.Metadata, undefined);
  }
  assert.equal(resources.JobWake.Properties.Name, 'alarm');
});

// @verifies DI-058-01
test('reject collisions and invalid states without inventing a masked alias', () => {
  const existing = {Type:'AWS::SNS::Topic'};
  const {resources, messages} = expand({
    Job: fn(), JobRole: existing, Bad: fn({Events:{Timer:schedule({Enabled:false,State:'DISABLED'})}}),
    Hidden: fn({AutoPublishAlias:{Ref:'Channel'}})
  }, {Parameters:{Channel:{Type:'String', NoEcho:true}}}, {Channel:'****'});
  assert.deepEqual(resources.JobRole, existing);
  assert.deepEqual(Object.keys(resources), ['Job','JobRole','Bad','Hidden']);
  for (const hint of ['Duplicate','State','AutoPublishAlias']) assert.ok(messages.some(m => m.includes(hint)));
});

const rules = {Tick: schedule({DeadLetterConfig: {Type:'SQS'}}),
  Update: event('CloudWatchEvent', {Pattern: {source:['demo']}}),
  Alert: event('EventBridgeRule', {Pattern: {source:['sample']}, Target: {Id:'Custom'}})};
const sources = {Inbox: event('SQS', {Queue:'queue-arn'}),
  Log: event('Kinesis', {Stream:'log-arn', StartingPosition:'LATEST'}),
  Rows: event('DynamoDB', {Stream:'rows-arn', StartingPosition:'TRIM_HORIZON'})};

// @verifies DI-059-01 FR-005-02
test('function rules use Lambda permissions and pull events use mappings', () => {
  const {resources: r, messages} = expand({Job: fn({Events:{...rules, ...sources}})});
  assert.deepEqual(messages, []);
  for (const key of Object.keys(rules)) {
    const id = 'Job' + key;
    assert.deepEqual(r[id].Properties.Targets[0].Arn, arn('Job'));
    assert.equal(r[id+'Permission'].Type, 'AWS::Lambda::Permission');
    assert.deepEqual(r[id+'Permission'].Properties.SourceArn, arn(id));
    assert.deepEqual(r[id+'Permission'].Properties.FunctionName, {Ref:'Job'});
  }
  assert.equal(r.JobAlert.Properties.Targets[0].Id, 'Custom');
  assert.equal(r.JobTickQueue.Type, 'AWS::SQS::Queue');
  assert.deepEqual(r.JobTickQueuePolicy.Properties.Queues, [{Ref:'JobTickQueue'}]);
  assert.deepEqual(r.JobTick.Properties.Targets[0].DeadLetterConfig.Arn, arn('JobTickQueue'));
  for (const [key, source] of Object.entries(sources)) {
    const mapping = r['Job'+key];
    assert.equal(mapping.Type, 'AWS::Lambda::EventSourceMapping');
    assert.equal(mapping.Properties.EventSourceArn, source.Properties.Queue ?? source.Properties.Stream);
  }
});

// @verifies DI-060-01
test('state machine rules target the machine through dedicated or supplied roles', () => {
  const {resources: r, messages} = expand({Flow: machine({Name:'workflow', Type:'STANDARD',
    Events:{...rules, Custom:schedule({RoleArn:'custom-role'})}})});
  assert.deepEqual(messages, []);
  assert.equal(r.Flow.Properties.StateMachineName, 'workflow');
  assert.equal(r.Flow.Properties.StateMachineType, 'STANDARD');
  for (const key of Object.keys(rules)) {
    const id = 'Flow' + key;
    assert.deepEqual(r[id].Properties.Targets[0].Arn, {Ref:'Flow'});
    assert.deepEqual(r[id].Properties.Targets[0].RoleArn, arn(id+'Role'));
    assert.equal(r[id+'Role'].Type, 'AWS::IAM::Role');
    assert.equal(r[id+'Permission'], undefined);
  }
  assert.equal(r.FlowCustom.Properties.Targets[0].RoleArn, 'custom-role');
  assert.equal(r.FlowCustomRole, undefined);
});

// @verifies DI-061-01
test('invocation generates missing destinations and preserves explicit ones', () => {
  const {resources: r, messages} = expand({
    Task: fn({EventInvokeConfig: {DestinationConfig: {OnSuccess:{Type:'SNS'},OnFailure:{Type:'SQS'}}}}),
    Other: fn({EventInvokeConfig: {DestinationConfig: {OnFailure:{Type:'SQS',Destination:'existing'}}}})
  });
  assert.deepEqual(messages, []);
  const props = r.TaskEventInvokeConfig.Properties;
  assert.equal(props.Qualifier, '$LATEST');
  assert.equal(r.TaskEventInvokeConfigOnSuccessTopic.Type, 'AWS::SNS::Topic');
  assert.equal(r.TaskEventInvokeConfigOnFailureQueue.Type, 'AWS::SQS::Queue');
  assert.deepEqual(props.DestinationConfig.OnSuccess.Destination, {Ref:'TaskEventInvokeConfigOnSuccessTopic'});
  assert.deepEqual(props.DestinationConfig.OnFailure.Destination, arn('TaskEventInvokeConfigOnFailureQueue'));
  assert.equal(r.OtherEventInvokeConfigOnFailureQueue, undefined);
  assert.equal(r.OtherEventInvokeConfig.Properties.DestinationConfig.OnFailure.Destination, 'existing');
});

// @verifies DI-062-01
test('version identity follows the translator serialization and explicit hash override', () => {
  const settings = {AutoPublishAlias:'v_one-x', InlineCode:undefined, CodeUri:{Bucket:'artifacts',Key:{Ref:'Key'}},
    Environment:{Variables:{Stage:'test'}}, MemorySize:256, SnapStart:{ApplyOn:'PublishedVersions'}};
  const build = (overrides = {}, Key = 'a.zip') => expand({Job:fn({...settings,...overrides})},
    {Parameters:{Key:{Type:'String'}}}, {Key}).resources;
  const version = 'JobVersion7c5dfe6309';
  assert.equal(build()[version].DeletionPolicy, 'Retain');
  assert.deepEqual(build().JobAliasvUoneDx.Properties.FunctionVersion, {'Fn::GetAtt':[version,'Version']});
  assert.equal(build({Timeout:30})[version].Type, 'AWS::Lambda::Version');
  for (const delta of [{MemorySize:512}, {SnapStart:{ApplyOn:'None'}}, {Environment:{Variables:{Stage:'prod'}}}])
    assert.equal(build(delta)[version], undefined);
  assert.equal(build({}, 'b.zip')[version], undefined);
  assert.equal(build({AutoPublishCodeSha256:'1234567890a'}).JobVersion1234567890.Type, 'AWS::Lambda::Version');
});

// @verifies DI-064-01 DI-063-01
test('aliases target all children and schedule truthiness precedes resolution', () => {
  const {resources:r, messages} = expand({Job:fn({AutoPublishAlias:{Ref:'Channel'},
    EventInvokeConfig:{MaximumRetryAttempts:{Ref:'Retries'}, DestinationConfig:{OnSuccess:{Type:'SNS',
      Destination:{'Fn::Sub':'arn:$'+'{AWS::Partition}:sns:$'+'{AWS::Region}:000000000000:topic'}}}},
    Events:{On:schedule({Enabled:{Ref:'Off'}}), Off:schedule({Enabled:false}), ...sources}})},
    {Parameters:{Channel:{Default:'prod'},Retries:{Default:2},Off:{Default:false}}});
  assert.deepEqual(messages, []);
  const alias = {Ref:'JobAliasprod'};
  assert.equal(r.JobOn.Properties.State, 'ENABLED');
  assert.equal(r.JobOff.Properties.State, 'DISABLED');
  assert.deepEqual(r.JobOn.Properties.Targets[0].Arn, alias);
  assert.deepEqual(r.JobOnPermission.Properties.FunctionName, alias);
  assert.deepEqual(r.JobInbox.Properties.FunctionName, alias);
  assert.deepEqual(r.JobEventInvokeConfig.DependsOn, ['JobAliasprod']);
  const props = r.JobEventInvokeConfig.Properties;
  assert.equal(props.Qualifier, 'prod');
  assert.equal(props.MaximumRetryAttempts, '2');
  assert.deepEqual(props.DestinationConfig.OnSuccess.Destination, {'Fn::Sub':'arn:aws:sns:us-east-2:000000000000:topic'});
});

// @verifies DI-067-01 DI-066-01 DI-065-01
test('only generated role inputs change the implicit role', () => {
  const role = p => expand({Job:fn(p)}).resources.JobRole;
  const base = role({});
  assert.equal(base.__implicitRole, true);
  assert.deepEqual(role({CodeUri:'s3://artifacts/job.zip', InlineCode:undefined}), base);
  assert.deepEqual(role({Events:rules}), base);
  const input = role({Events:sources});
  assert.notDeepEqual(input, base);
  assert.deepEqual(role({Events:{...sources, Inbox:event('SQS', {Queue:'q2',BatchSize:3})}}), input);
  for (const delta of [{RolePath:'/pool/'}, {PermissionsBoundary:'boundary'}, {Policies:['ReadOnlyAccess']},
    {VpcConfig:{SubnetIds:['subnet']}}, {Tracing:'Active'}, {Tags:{Mode:'test'}}, {DurableConfig:{ExecutionTimeout:10}},
    {AssumeRolePolicyDocument:{Statement:[]}}, {DeadLetterQueue:{Type:'SNS', TargetArn:'topic'}},
    {EventInvokeConfig:{DestinationConfig:{OnSuccess:{Type:'SNS'}}}}]) assert.notDeepEqual(role(delta), base);
  assert.equal(role({Role:'external'}), undefined);
  const {resources:r} = expand({Flow:machine({RolePath:'/work/'}), Job:fn({RolePath:'/jobs/'})});
  assert.equal(r.JobRole.Properties.Path, '/jobs/');
  assert.equal(r.FlowRole.Properties.Path, '/work/');
  assert.deepEqual(r.Job.Properties.Role, arn('JobRole'));
  assert.deepEqual(r.Flow.Properties.RoleArn, arn('FlowRole'));
});

// @verifies DI-057-01 DI-063-01
test('rewrite generated resource symbols in intrinsic references',()=>{
  const {resources}=expand({Job:fn({AutoPublishAlias:'prod',EventInvokeConfig:{DestinationConfig:{OnFailure:{Type:'SQS'},OnSuccess:{Type:'SNS'}}}}),
    Consumer:{Type:'Example::Test::Item',Properties:{Version:{Ref:'Job.Version'},Alias:arn('Job.Alias'),
      Text:{'Fn::Sub':'${Job.DestinationQueue.Arn} ${Job.DestinationTopic}'}}}});
  const p=resources.Consumer.Properties;
  assert.equal(p.Version.Ref,Object.keys(resources).find(k=>k.startsWith('JobVersion')));
  assert.deepEqual(p.Alias,arn('JobAliasprod'));
  assert.equal(p.Text['Fn::Sub'],'${JobEventInvokeConfigOnFailureQueue.Arn} ${JobEventInvokeConfigOnSuccessTopic}');
});

// @verifies DI-066-01
test('resolve conditional roles before deciding whether to generate one',()=>{
  const Job=fn({Role:{'Fn::If':['External','supplied',{Ref:'AWS::NoValue'}]}});
  const extra={Conditions:{External:{'Fn::Equals':[{Ref:'Mode'},'external']}},Parameters:{Mode:{Type:'String'}}};
  assert.ok(expand({Job},extra,{Mode:'local'}).resources.JobRole);
  assert.equal(expand({Job},extra,{Mode:'external'}).resources.Job.Properties.Role,'supplied');
  assert.match(expand({Job},extra).messages.join(' '),/Unsupported/);
});

// @verifies DI-065-01
test('unresolved managed policy names never appear as literal ARNs',()=>{
  const {resources,messages}=expand({Job:fn({Policies:['CustomManagedName']})});
  assert.ok(!resources.JobRole.Properties.ManagedPolicyArns.includes('CustomManagedName'));
  assert.deepEqual(messages,[]);
  assert.ok(resources.JobRole.Properties.ManagedPolicyArns.includes('\0*CustomManagedName'));
});

// @verifies DI-062-01
test('numeric and string build numbers select the same published version',()=>{
  const version=BuildNumber=>Object.keys(expand({Job:fn({InlineCode:undefined,CodeUri:{
    Bucket:'source',Key:'job.zip',Version:{Ref:'BuildNumber'}},AutoPublishAlias:'live'})},
    {Parameters:{BuildNumber:{Type:'Number'}}},{BuildNumber}).resources).find(k=>k.startsWith('JobVersion'));
  assert.ok(version(42));
  assert.equal(version(42),version('42'));
});

// @verifies DI-049-01
test('report IgnoreGlobals instead of silently inheriting function defaults',()=>{
  assert.match(expand({Job:{...fn(),IgnoreGlobals:['Timeout']}},{Globals:{Function:{Timeout:10}}}).messages.join(' '),/IgnoreGlobals/);
});

// @verifies DI-050-01
test('unknown function and state machine settings produce one warning per resource',()=>{
  const {messages}=expand({Job:fn({MemorySizes:128,Typo:true}),Flow:machine({Typo:true})});
  assert.equal(messages.length,2);
  assert.match(messages.join(' '),/MemorySizes/);
});

// @verifies DI-082-01
test('generate public grants only for NONE and share deployment resources across aliases',()=>{
  const {resources:r,messages}=expand({
    Main:fn({FunctionUrlConfig:{AuthType:'NONE'},DeploymentPreference:{
      Hooks:{PreTraffic:'before',PostTraffic:'after'},Alarms:['alarm']}}),
    Private:fn({FunctionUrlConfig:{AuthType:'AWS_IAM'}}),
    Off:fn({DeploymentPreference:{Enabled:false}})
  },{Globals:{Function:{AutoPublishAlias:'live',DeploymentPreference:{Type:'AllAtOnce'}}}});
  assert.deepEqual(messages,[]);
  assert.deepEqual(r.MainUrl.Properties.TargetFunctionArn,{Ref:'MainAliaslive'});
  assert.equal(r.MainURLInvokeAllowPublicAccess.Properties.InvokedViaFunctionUrl,true);
  assert.equal(r.MainUrlPublicPermissions.Properties.Action,'lambda:InvokeFunctionUrl');
  assert.ok(r.PrivateUrl && !r.PrivateURLInvokeAllowPublicAccess && !r.PrivateUrlPublicPermissions);
  assert.equal(r.ServerlessDeploymentApplication.Properties.ComputePlatform,'Lambda');
  assert.equal(r.CodeDeployServiceRole.Type,'AWS::IAM::Role');
  assert.ok(r.PrivateDeploymentGroup && !r.OffDeploymentGroup);
  assert.deepEqual(r.MainDeploymentGroup.Properties.AlarmConfiguration.Alarms,[{Name:'alarm'}]);
  const policy=r.MainAliaslive.UpdatePolicy.CodeDeployLambdaAliasUpdate;
  assert.equal(policy.BeforeAllowTrafficHook,'before');
  assert.equal(policy.AfterAllowTrafficHook,'after');
  const supplied=expand({Job:fn({AutoPublishAlias:'live',DeploymentPreference:{Type:'AllAtOnce',Role:'existing'}})});
  assert.equal(supplied.resources.JobDeploymentGroup.Properties.ServiceRoleArn,'existing');
  assert.ok(!supplied.resources.CodeDeployServiceRole);
  const unknown=expand({Job:fn({AutoPublishAlias:'live',DeploymentPreference:{Type:'Other'}})});
  assert.match(unknown.messages.join(' '),/Unsupported DeploymentPreference Type/);
  assert.ok(!unknown.resources.JobDeploymentGroup);
  assert.ok(expand({Job:fn({FunctionUrlConfig:{AuthType:'BAD'}})}).messages[0].includes('AuthType'));
  assert.ok(expand({Job:fn({DeploymentPreference:{Type:'AllAtOnce'}})}).messages[0].includes('AutoPublishAlias'));
});

// @verifies DI-064-01
test('leave local function and state machine artifacts unresolved without reading files',()=>{
  const {resources,messages}=expand({
    Job:fn({InlineCode:undefined,CodeUri:'./job/'}),
    Flow:machine({Definition:undefined,DefinitionUri:'flow.asl.json'})
  });
  assert.deepEqual(messages,[]);
  assert.equal(resources.Job.Properties.Code.S3Key,'\0*');
  assert.equal(resources.Flow.Properties.DefinitionS3Location.Bucket,'\0*');
});

// @verifies DI-062-01
test('derive a stable published version from the local CodeUri without resolving the artifact',()=>{
  function version(CodeUri){
    const {resources,messages}=expand({Job:fn({InlineCode:undefined,CodeUri,AutoPublishAlias:'live'})});
    assert.deepEqual(messages,[]);
    const id=Object.keys(resources).find(key=>key.startsWith('JobVersion'));
    assert.ok(id);
    assert.equal(resources.JobAliaslive.Properties.FunctionVersion['Fn::GetAtt'][0],id);
    return id;
  }
  const first=version('./src');
  assert.equal(first,version('./src'));
  assert.notEqual(first,version('./other'));
  assert.notEqual(first,version('s3://bucket/archive.zip'));
});

// @verifies DI-099-01
test('direct SNS subscriptions follow the function or its alias and preserve topic settings',()=>{
  for(const Topic of [{Ref:'Topic'},'arn:aws:sns:us-east-1:123456789012:external']){
    for(const alias of [undefined,'prod']){
      const passthrough={FilterPolicy:{kind:['ok']},FilterPolicyScope:'MessageBody',Region:'us-east-1',RedrivePolicy:{deadLetterTargetArn:'queue'}};
      const {resources:r,messages}=expand({Topic:{Type:'AWS::SNS::Topic'},Fn:fn({AutoPublishAlias:alias,
        Events:{Alarm:event('SNS',{Topic,...passthrough,SqsSubscription:false})}})});
      assert.deepEqual(messages,[]);
      const target=alias?'FnAliasprod':'Fn';
      assert.equal(r.FnAlarm.Type,'AWS::SNS::Subscription');
      assert.deepEqual(r.FnAlarm.Properties,{Protocol:'lambda',TopicArn:Topic,Endpoint:alias?{Ref:target}:arn('Fn'),...passthrough});
      assert.equal(r.FnAlarmPermission.Type,'AWS::Lambda::Permission');
      assert.deepEqual(r.FnAlarmPermission.Properties,{Action:'lambda:InvokeFunction',Principal:'sns.amazonaws.com',FunctionName:{Ref:target},SourceArn:Topic});
    }
  }
  for(const props of [{},{Topic:'t',SqsSubscription:true},{Topic:'t',Other:true}])
    assert.ok(expand({Fn:fn({Events:{Alarm:event('SNS',props)}})}).messages.length);
});

// @verifies DI-099-02
test('expand all pinned templates, retaining caller references and inline documents',async()=>{
  const {default:{Templates}}=await import('../dist/policy_templates.json',{with:{type:'json'}});
  assert.equal(Object.keys(Templates).length,81);
  for(const [name,definition] of Object.entries(Templates)){
    const params=Object.fromEntries(Object.keys(definition.Parameters).map(k=>[k,{Ref:'Input'+k}]));
    const {resources,messages}=expand({Fn:fn({Policies:{[name]:params}})});
    assert.deepEqual(messages,[],name);
    const doc=resources.FnRole.Properties.Policies[0].PolicyDocument;
    assert.deepEqual(doc,JSON.parse(JSON.stringify(definition.Definition),(_,v)=>v?.Ref?params[v.Ref]:v),name);
  }
  for(const Policies of [{S3CrudPolicy:{}},{DynamoDBCrudPolicy:null},{SQSPollerPolicy:{QueueName:'q'},Other:{}}])
    assert.ok(expand({Fn:fn({Policies})}).messages.length);
});

// @verifies DI-099-02
test('warn about unknown SAM policy names and preserve inline policies',()=>{
  const findings=[];
  expandSam({Resources:{Job:fn({Policies:[{NoSuchPolicy:{A:1}}]})}},{},env,findings);
  assert.equal(findings[0]?.severity,'warning');
  assert.match(findings[0].message,/Unsupported SAM policy template NoSuchPolicy/);
  const inline={Statement:[{Effect:'Allow',Action:'s3:GetObject',Resource:'*'}]};
  const {resources}=expand({Job:fn({Policies:inline})});
  assert.deepEqual(resources.JobRole.Properties.Policies[0].PolicyDocument,inline);
});
