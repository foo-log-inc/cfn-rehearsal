import { extensions } from "./extensions.js";
import templates from './policy_templates.json' with {type:'json'};
import { createHash } from 'node:crypto';
import type { Finding } from './generated/types.js';
import type { Doc, Environment } from './model.js';
import { evaluate, unknown, uncertain } from './template.js';
import { object } from './plan.js';

// @implements DI-057
const ref = (Ref: string) => ({ Ref });
// @implements DI-099
function policyDocument(value:any){
  if(!object(value))return value;
  const [key]=Object.keys(value);
  if(!Object.hasOwn(templates.Templates,key)){
    if(!Object.hasOwn(value,'Statement'))throw Error('Unsupported SAM policy template '+key);
    return value;
  }
  const template=templates.Templates[key as keyof typeof templates.Templates];
  const params=value[key];
  if(!object(params) || Object.keys(value).length!==1)throw Error('Invalid SAM policy template '+key);
  for(const name of Object.keys(template.Parameters))
    if(!Object.hasOwn(params,name))throw Error('Missing '+key+'.'+name);
  function substitute(node:any):any{
    if(Array.isArray(node))return node.map(substitute);
    if(!object(node))return node;
    if(node.Ref)return params[node.Ref];
    return Object.fromEntries(Object.entries(node).map(([k,v])=>[k,substitute(v)]));
  }
  return substitute(template.Definition);
}
// @implements DI-057
const attr = (id: string, key = 'Arn') => ({ 'Fn::GetAtt': [id, key] });
// @implements DI-057
const defined = (values: Doc): Doc => Object.fromEntries(Object.entries(values).filter(([, v]) => v != null));
// @implements DI-056
const intrinsic = (value: any) => object(value) && Object.keys(value).length === 1 &&
  (Object.hasOwn(value, 'Ref') || Object.keys(value)[0].startsWith('Fn::'));
// @implements DI-057
const passthrough = ['Condition', 'DeletionPolicy', 'UpdateReplacePolicy'];
// @implements DI-056
const pick = (obj: Doc, names: string[]) =>
  Object.fromEntries(names.filter(key => obj[key] != null).map(key => [key, obj[key]]));
// @implements DI-056
const functionGlobals = new Set([
  'Handler', 'Runtime', 'CodeUri', 'DeadLetterQueue', 'Description', 'MemorySize', 'Timeout', 'VpcConfig',
  'Environment', 'Tags', 'PropagateTags', 'Tracing', 'KmsKeyArn', 'AutoPublishAlias', 'AutoPublishAliasAllProperties',
  'Layers', 'DeploymentPreference', 'RolePath', 'PermissionsBoundary', 'ReservedConcurrentExecutions',
  'ProvisionedConcurrencyConfig', 'AssumeRolePolicyDocument', 'EventInvokeConfig', 'FileSystemConfigs',
  'CodeSigningConfigArn', 'Architectures', 'SnapStart', 'EphemeralStorage', 'FunctionUrlConfig', 'RuntimeManagementConfig',
  'RuntimeConfig', 'LoggingConfig', 'RecursiveLoop', 'SourceKMSKeyArn', 'TenancyConfig', 'DurableConfig',
  'AcceleratorConfig', 'CapacityProviderConfig', 'FunctionScalingConfig', 'PublishToLatestPublished', 'VersionDeletionPolicy'
]);

// Property names from aws-sam-translator 1.118.0, SamFunction and SamStateMachine.
// @implements DI-049
const functionFields=new Set([...functionGlobals,'FunctionName','ImageUri','PackageType','InlineCode','Role',
  'Policies','Events','AutoPublishCodeSha256','VersionDescription','ImageConfig','IgnoreGlobals']);
// @implements DI-049
const machineFields=new Set(['Definition','DefinitionUri','Logging','Role','RolePath','DefinitionSubstitutions',
  'Events','Name','Type','Tags','PropagateTags','Policies','Tracing','PermissionsBoundary','AutoPublishAlias',
  'DeploymentPreference','UseAliasAsEventTarget','IgnoreGlobals']);

// @implements DI-056
function merge(base: any, local: any, root = true): any {
  if (Array.isArray(base) && Array.isArray(local)) return [...base, ...local];
  if (!object(base) || !object(local) || intrinsic(base) || intrinsic(local)) return local;
  const result = {...base, ...local};
  for (const key of Object.keys(local)) {
    if (Object.hasOwn(base, key) && !(root && key === 'Architectures')) result[key] = merge(base[key], local[key], false);
  }
  return result;
}

// @implements DI-064
function transformInputs(input: any, params: Doc): any {
  if (Array.isArray(input)) return input.map(item => transformInputs(item, params));
  if (!object(input)) return input;
  if (typeof input.Ref === 'string' && Object.hasOwn(params, input.Ref)) return params[input.Ref];
  const substitute = (text: string) => text.replace(/\$\{([\w:.]+)\}/g, (token, name) =>
    Object.hasOwn(params, name) ? params[name] : token);
  const sub = input['Fn::Sub'];
  if (typeof sub === 'string') return {'Fn::Sub': substitute(sub)};
  if (Array.isArray(sub)) return {'Fn::Sub': [substitute(sub[0]), transformInputs(sub[1], params)]};
  return Object.fromEntries(Object.entries(input).map(([k,v]) => [k, transformInputs(v, params)]));
}

// @implements DI-064
const localPath=(uri:any)=>typeof uri==='string' && uri.length>0 && !/^[a-z][a-z0-9+.-]*:/i.test(uri);

// @implements DI-064
function location(uri: any): Doc {
  if (object(uri) && uri.Bucket && uri.Key) return uri;
  if (typeof uri === 'string') {
    if(localPath(uri))return {Bucket:unknown,Key:unknown};
    const match = /^s3:\/\/([^/]+)\/+([^?#]+)(?:\?([^#]*))?/.exec(uri);
    if (match && !/\{\{resolve:[^}]*\//.test(uri)) {
      const versions = new URLSearchParams(match[3]).getAll('versionId');
      return defined({Bucket: match[1], Key: match[2], Version: versions.length === 1 ? versions[0] : undefined});
    }
  }
  throw Error('Expected an S3 URI or a Bucket and Key mapping');
}

// @implements DI-064
function lambdaCode(p: Doc): Doc {
  if (p.PackageType === 'Image') {
    if (!p.ImageUri || p.Runtime || p.Handler || p.Layers) throw Error('Invalid Image package configuration');
    return {ImageUri: p.ImageUri};
  }
  if ((p.PackageType ?? 'Zip') !== 'Zip' || !p.Runtime || !p.Handler || p.ImageConfig)
    throw Error('A Zip function requires Runtime and Handler and cannot use ImageConfig');
  const kms = defined({SourceKMSKeyArn: p.SourceKMSKeyArn});
  if (p.InlineCode != null) return {ZipFile: p.InlineCode, ...kms};
  const loc = location(p.CodeUri);
  return defined({S3Bucket: loc.Bucket, S3Key: loc.Key, S3ObjectVersion: loc.Version,
    S3ObjectStorageMode: loc.StorageMode, ...kms});
}

// SAM serializes keys in sorted order and escapes non-ASCII characters, including surrogate pairs.
// @implements DI-064
function json(value: Doc, indent?: number) {
  return JSON.stringify(value, (_, v) => object(v)
    ? Object.fromEntries(Object.keys(v).sort().map(k => [k, v[k]])) : v, indent)
    .replace(/[\u007f-\uffff]/g, ch => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'));
}

// @implements DI-057
function stateMachine(p: Doc): Doc {
  if (!!p.Definition === !!p.DefinitionUri) throw Error('Specify exactly one of Definition and DefinitionUri');
  if (p.Role && p.Policies?.length) throw Error('Role and Policies cannot both be specified');
  const result = defined({StateMachineName: p.Name, StateMachineType: p.Type, LoggingConfiguration: p.Logging,
    TracingConfiguration: p.Tracing, DefinitionSubstitutions: p.DefinitionSubstitutions});
  if (p.DefinitionUri) result.DefinitionS3Location = location(p.DefinitionUri);
  else {
    let counter = 0;
    const substitutions = {...p.DefinitionSubstitutions};
    function substitute(value: any): any {
      if (intrinsic(value) || (typeof value === 'string' && value.startsWith('{{resolve:'))) {
        const name = 'definition_substitution_' + ++counter;
        substitutions[name] = value;
        return '$' + '{' + name + '}';
      }
      if (Array.isArray(value)) return value.map(substitute);
      if (!object(value)) return value;
      return Object.fromEntries(Object.keys(value).sort().map(key => [key, substitute(value[key])]));
    }
    result.DefinitionString = {'Fn::Join': ['\n', json(substitute(p.Definition), 4).split('\n')]};
    if (counter) result.DefinitionSubstitutions = substitutions;
  }
  return result;
}

// @implements DI-057
function lambda(p: Doc, params: Doc): Doc {
  const result = pick(p, ['FunctionName', 'Handler', 'Runtime', 'Description', 'MemorySize', 'Timeout', 'VpcConfig',
    'Environment', 'KmsKeyArn', 'ReservedConcurrentExecutions', 'Layers', 'FileSystemConfigs', 'ImageConfig',
    'PackageType', 'Architectures', 'SnapStart', 'EphemeralStorage', 'CodeSigningConfigArn', 'RuntimeManagementConfig',
    'RuntimeConfig', 'LoggingConfig', 'TenancyConfig', 'RecursiveLoop', 'DurableConfig', 'AcceleratorConfig',
    'FunctionScalingConfig', 'PublishToLatestPublished']);
  result.Code = lambdaCode(p);
  if (p.Tracing && transformInputs(p.Tracing, params) !== 'Disabled') result.TracingConfig = {Mode: p.Tracing};
  if (p.DeadLetterQueue) {
    const {TargetArn, Type} = p.DeadLetterQueue;
    if (!TargetArn || !['SNS','SQS'].includes(Type)) throw Error('Invalid DeadLetterQueue');
    result.DeadLetterConfig = {TargetArn};
  }
  if (p.CapacityProviderConfig) {
    const {Arn, ...rest} = p.CapacityProviderConfig;
    result.CapacityProviderConfig = {LambdaManagedInstancesCapacityProviderConfig: {CapacityProviderArn: Arn, ...rest}};
  }
  return result;
}

// @implements DI-065
const trust = (service: string) => ({ Version: '2012-10-17', Statement: [
  {Action: ['sts:AssumeRole'], Effect: 'Allow', Principal: {Service: [service + '.amazonaws.com']}}
]});
// @implements DI-065
const allow = (Action: string, Resource: any) => ({Action, Effect: 'Allow', Resource});
// @implements DI-065
const policy = (PolicyName: string, ...Statement: Doc[]) => ({PolicyName, PolicyDocument: {Statement}});

// @implements DI-061
function destinationPolicy(id: string, type: string, arn: any) {
  if (type === 'S3Bucket' || type === 'S3') return policy(id + 'S3Policy',
    allow('s3:PutObject', {'Fn::Join': ['/', [arn, '*']]}), allow('s3:ListBucket', arn));
  const actions: Doc = {SQS: 'sqs:SendMessage', SNS: 'sns:publish', EventBridge: 'events:PutEvents', Lambda: 'lambda:InvokeFunction'};
  return policy(id + type + 'Policy', allow(actions[type], arn));
}

// @implements DI-057
type Add = (id: string, type: string, props: Doc, extra?: Doc) => void;

// @implements DI-062 DI-063
function publish(id: string, props: Doc, fn: Doc, params: Doc, parent: Doc, add: Add) {
  if (props.ProvisionedConcurrencyConfig && !props.AutoPublishAlias) throw Error('Missing AutoPublishAlias');
  if (!props.AutoPublishAlias) return;
  const name = transformInputs(props.AutoPublishAlias, params);
  if (typeof name !== 'string' || !/^(?!\d+$)[\w-]+$/.test(name)) throw Error('Cannot determine a valid AutoPublishAlias');
  const hash = transformInputs(props.AutoPublishCodeSha256, params);
  if (hash != null && (typeof hash !== 'string' || hash.includes('\0*'))) throw Error('Cannot determine AutoPublishCodeSha256');
  if (hash) {
    const desc = transformInputs(fn.Description, params);
    fn.Description = !desc ? hash : typeof desc === 'string' ? desc + ' ' + hash : {'Fn::Join': [' ', [desc, hash]]};
  }
  const code = fn.Code.S3Bucket===unknown && localPath(props.CodeUri)
    ? {CodeUri:props.CodeUri} : transformInputs(fn.Code, params);
  const signature = {...code, ...fn.Environment};
  if (fn.MemorySize) signature.MemorySize = fn.MemorySize;
  if (fn.SnapStart?.ApplyOn && fn.SnapStart.ApplyOn !== 'None') signature.SnapStart = fn.SnapStart;
  const encoded = json(signature);
  if (!hash && encoded.includes('\\u0000*')) throw Error('Cannot determine version ID from masked code parameters');
  const suffix = hash ? hash.slice(0, 10) : createHash('sha1').update(encoded).digest('hex').slice(0, 10);
  const version = id + 'Version' + suffix;
  add(version, 'AWS::Lambda::Version', {FunctionName: ref(id), Description: props.VersionDescription,
    FunctionScalingConfig: props.CapacityProviderConfig ? props.FunctionScalingConfig : undefined},
    {DeletionPolicy: parent.DeletionPolicy ?? props.VersionDeletionPolicy ?? (props.CapacityProviderConfig ? 'Delete' : 'Retain')});
  const alias = id + 'Alias' + name.replaceAll('-', 'D').replaceAll('_', 'U');
  add(alias, 'AWS::Lambda::Alias', {Name: name, FunctionName: ref(id), FunctionVersion: attr(version, 'Version'),
    ProvisionedConcurrencyConfig: props.ProvisionedConcurrencyConfig});
  return {name, alias, version};
}

// https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/sam-specification-generated-resources-function.html
// @implements DI-082 DI-057
function functionUrl(id:string, config:Doc, alias:string|undefined, add:Add) {
  const {AuthType,Cors,InvokeMode}=config;
  if(!['NONE','AWS_IAM'].includes(AuthType))
    throw Error(config['Fn::If']||object(AuthType)||uncertain(AuthType)?'Cannot determine FunctionUrlConfig AuthType':'Invalid FunctionUrlConfig AuthType');
  const target=alias ? ref(alias) : attr(id);
  add(id+'Url','AWS::Lambda::Url',{TargetFunctionArn:target,AuthType,Cors,InvokeMode});
  if(AuthType==='NONE'){
    add(id+'UrlPublicPermissions','AWS::Lambda::Permission',{
      FunctionName:target,Principal:'*',Action:'lambda:InvokeFunctionUrl',FunctionUrlAuthType:'NONE'});
    add(id+'URLInvokeAllowPublicAccess','AWS::Lambda::Permission',{
      FunctionName:target,Principal:'*',Action:'lambda:InvokeFunction',InvokedViaFunctionUrl:true});
  }
}

// https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/sam-property-function-deploymentpreference.html
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatepolicy.html
// @implements DI-062
function deployment(id:string, pref:Doc, alias:string|undefined, children:Doc, env:Environment,
                    shared:Set<string>, add:Add) {
  if(pref.Enabled===false || pref.Enabled==='false')return;
  if(pref.Enabled!=null && pref.Enabled!==true && pref.Enabled!=='true')throw Error('Cannot determine DeploymentPreference Enabled');
  if(pref['Fn::If'])throw Error('Cannot determine DeploymentPreference');
  if(!alias)throw Error('DeploymentPreference requires AutoPublishAlias');
  if(typeof pref.Type!=='string'||uncertain(pref.Type))throw Error('Cannot determine DeploymentPreference Type');
  // https://docs.aws.amazon.com/codedeploy/latest/userguide/deployment-configurations.html
  if(!/^(AllAtOnce|Canary10Percent(5|10|15|30)Minutes|Linear10PercentEvery(1Minute|[23]Minutes|10Minutes))$/.test(pref.Type))
    throw Error('Unsupported DeploymentPreference Type: '+pref.Type);
  const app='ServerlessDeploymentApplication', role='CodeDeployServiceRole', group=id+'DeploymentGroup';
  const overrides={Condition:pref.PassthroughCondition?children[alias].Condition:undefined};
  if(!shared.has(app))add(app,'AWS::CodeDeploy::Application',{ComputePlatform:'Lambda'},{Condition:undefined});
  if(pref.Role==null && !shared.has(role))add(role,'AWS::IAM::Role',{
    AssumeRolePolicyDocument:trust('codedeploy'),
    ManagedPolicyArns:['arn:'+env.partition+':iam::aws:policy/service-role/AWSCodeDeployRoleForLambda']
  },{Condition:undefined,__implicitRole:true});
  function alarms(values:any):any {
    if(values?.['Fn::If']){
      const [condition,a,b]=values['Fn::If'];
      return {'Fn::If':[condition,alarms(a),alarms(b)]};
    }
    if(values?.Ref==='AWS::NoValue')return values;
    if(!Array.isArray(values))throw Error('Cannot determine DeploymentPreference Alarms');
    return values.map(Name=>({Name}));
  }
  add(group,'AWS::CodeDeploy::DeploymentGroup',{
    ApplicationName:ref(app),ServiceRoleArn:pref.Role??attr(role),
    DeploymentConfigName:'CodeDeployDefault.Lambda'+pref.Type,
    DeploymentStyle:{DeploymentType:'BLUE_GREEN',DeploymentOption:'WITH_TRAFFIC_CONTROL'},
    AlarmConfiguration:pref.Alarms==null?undefined:{Enabled:true,Alarms:alarms(pref.Alarms)},
    TriggerConfigurations:pref.TriggerConfigurations
  },overrides);
  children[alias].UpdatePolicy={CodeDeployLambdaAliasUpdate:defined({
    ApplicationName:ref(app),DeploymentGroupName:ref(group),
    BeforeAllowTrafficHook:pref.Hooks?.PreTraffic,AfterAllowTrafficHook:pref.Hooks?.PostTraffic
  })};
}

// @implements DI-061
function invocation(id: string, config: Doc, published: ReturnType<typeof publish>, attributes: Doc,
                    policies: Doc[], add: Add) {
  const key = id + 'EventInvokeConfig';
  const destinations: Doc = {};
  if (!object(config) || (config.DestinationConfig && !object(config.DestinationConfig)))
    throw Error('Invalid EventInvokeConfig');
  for (const event of ['OnSuccess', 'OnFailure']) {
    const input = config.DestinationConfig?.[event];
    if (input == null) continue;
    const type = input.Type;
    if (!['SQS','SNS','Lambda','EventBridge','S3Bucket'].includes(type)) throw Error('Invalid destination Type');
    let target = input.Destination;
    if (target?.['Fn::If']) throw Error('Unsupported EventInvokeConfig destination using Fn::If');
    if (target == null) {
      if (type !== 'SQS' && type !== 'SNS') throw Error('Missing destination for ' + type);
      const kind = type === 'SQS' ? 'Queue' : 'Topic';
      const child = key + event + kind;
      add(child, 'AWS::' + type + '::' + kind, {});
      target = type === 'SQS' ? attr(child) : ref(child);
    }
    destinations[event] = {Destination: target};
    policies.push(destinationPolicy(key + event, type, target));
  }
  add(key, 'AWS::Lambda::EventInvokeConfig', {FunctionName: ref(id), Qualifier: published?.name ?? '$LATEST',
    DestinationConfig: destinations, ...pick(config, ['MaximumEventAgeInSeconds', 'MaximumRetryAttempts'])},
    published ? {...attributes, DependsOn: [published.alias]} : attributes);
}

// @implements DI-059
function deadLetter(id: string, dlq: Doc, add: Add) {
  if (!object(dlq) || (dlq.Arn != null) === (dlq.Type != null)) throw Error('Specify one of DeadLetterConfig.Arn and Type');
  if (dlq.Arn != null) return dlq.Arn;
  if (dlq.Type !== 'SQS') throw Error('DeadLetterConfig.Type must be SQS');
  const queue = dlq.QueueLogicalId ?? id + 'Queue';
  add(queue, 'AWS::SQS::Queue', {});
  const grant = {...allow('sqs:SendMessage', attr(queue)), Principal: {Service: 'events.amazonaws.com'},
    Condition: {ArnEquals: {'aws:SourceArn': attr(id)}}};
  add(id + 'QueuePolicy', 'AWS::SQS::QueuePolicy',
    {Queues: [ref(queue)], PolicyDocument: {Version: '2012-10-17', Statement: [grant]}});
  return attr(queue);
}

// @implements DI-059 DI-060
function rule(id: string, parent: string, machine: boolean, schedule: boolean, input: Doc,
              boundary: any, alias: string | undefined, add: Add) {
  if (schedule && !input.Schedule) throw Error('Missing Schedule');
  if (input.Enabled != null && input.State != null) throw Error('Cannot specify both State and Enabled');
  if (input.Enabled != null && typeof input.Enabled !== 'boolean' && !intrinsic(input.Enabled))
    throw Error('Invalid Enabled');
  const extra = schedule ? ['Schedule','Name','Description','Enabled', ...(machine ? ['Target','RoleArn'] : ['RuleName'])]
    : ['Pattern','RuleName','EventBusName','Target','InputPath','InputTransformer', ...(machine ? [] : ['Enabled'])];
  const fields = new Set(['State','DeadLetterConfig','RetryPolicy','Input', ...extra]);
  for (const key of Object.keys(input)) if (!fields.has(key)) throw Error('Unsupported event property ' + key);
  const suffix = machine ? 'StepFunctionsTarget' : 'LambdaTarget';
  const target: Doc = {Id: input.Target?.Id ?? id.slice(0, 64 - suffix.length) + suffix,
    Arn: machine ? ref(parent) : alias ? ref(alias) : attr(parent),
    ...pick(input, ['Input','InputPath','RetryPolicy','InputTransformer'])};
  if (input.DeadLetterConfig != null) target.DeadLetterConfig = {Arn: deadLetter(id, input.DeadLetterConfig, add)};
  if (machine) {
    const role = id + 'Role';
    if (input.RoleArn == null) add(role, 'AWS::IAM::Role', {AssumeRolePolicyDocument: trust('events'),
      PermissionsBoundary: boundary, Policies: [policy(role + 'StartExecutionPolicy', allow('states:StartExecution', ref(parent)))]});
    target.RoleArn = input.RoleArn ?? attr(role);
  } else {
    add(id + 'Permission', 'AWS::Lambda::Permission', {Action: 'lambda:InvokeFunction',
      FunctionName: ref(alias ?? parent), Principal: 'events.amazonaws.com', SourceArn: attr(id)});
  }
  // SAM tests the original Enabled expression before resolving a Ref.
  const State = input.Enabled == null ? input.State : input.Enabled ? 'ENABLED' : 'DISABLED';
  add(id, 'AWS::Events::Rule', {Targets: [target], State, ...(schedule
    ? {Name: input.Name, ScheduleExpression: input.Schedule, Description: input.Description}
    : {Name: input.RuleName, EventPattern: input.Pattern, EventBusName: input.EventBusName})});
}

// @implements DI-059
const mappingFields = [
  'BatchSize','StartingPosition','StartingPositionTimestamp','Enabled','MaximumBatchingWindowInSeconds',
  'MaximumRetryAttempts','BisectBatchOnFunctionError','MaximumRecordAgeInSeconds','ParallelizationFactor',
  'Topics','Queues','SourceAccessConfigurations','TumblingWindowInSeconds','FunctionResponseTypes',
  'FilterCriteria','KmsKeyArn','ScalingConfig','ProvisionedPollerConfig','MetricsConfig','LoggingConfig'
];

// @implements DI-059
function mapping(id: string, kind: string, input: Doc, target: string, policies: Doc[], add: Add) {
  const source = kind === 'SQS' ? 'Queue' : 'Stream';
  if (!input[source] || (source === 'Stream' && !input.StartingPosition)) throw Error('Missing source or StartingPosition');
  const fields = new Set([...mappingFields, source, 'DestinationConfig','KafkaBootstrapServers','SecretsManagerKmsKeyId','SchemaRegistryConfig']);
  for (const key of Object.keys(input)) if (!fields.has(key)) throw Error('Unsupported event property ' + key);
  const props = pick(input, mappingFields);
  if (input.KafkaBootstrapServers) props.SelfManagedEventSource = {Endpoints: {KafkaBootstrapServers: input.KafkaBootstrapServers}};
  if (props.FilterCriteria && !intrinsic(props.FilterCriteria) && Object.keys(props.FilterCriteria).some(k => k !== 'Filters'))
    throw Error('Invalid FilterCriteria');
  if (input.DestinationConfig) {
    if (!object(input.DestinationConfig.OnFailure)) throw Error('Missing DestinationConfig.OnFailure');
    const {Type, ...OnFailure} = input.DestinationConfig.OnFailure;
    if (Type && !['SQS','SNS','S3','Kafka'].includes(Type)) throw Error('Invalid OnFailure.Type');
    if (Type && Type !== 'Kafka') {
      const entry = destinationPolicy(id, Type, OnFailure.Destination);
      if (!policies.some(p => json(p.PolicyDocument) === json(entry.PolicyDocument))) policies.push(entry);
    }
    props.DestinationConfig = {OnFailure};
  }
  add(id, 'AWS::Lambda::EventSourceMapping', {...props, EventSourceArn: input[source], FunctionName: ref(target)});
}

// Keep the role's generated properties separate from the function's deployment inputs.
// @implements DI-065 DI-066 DI-067
function executionRole(id: string, machine: boolean, p: Doc, result: Doc, env: Environment, sources: Set<string>,
                       policies: Doc[], add: Add) {
  const prefix = 'arn:' + env.partition + ':iam::aws:policy/';
  const managed = new Set<any>();
  if (!machine) {
    managed.add(prefix + 'service-role/' + (p.DurableConfig ? 'AWSLambdaBasicDurableExecutionRolePolicy' : 'AWSLambdaBasicExecutionRole'));
    if (p.DeadLetterQueue) policies.unshift({PolicyName: 'DeadLetterQueuePolicy', PolicyDocument: {
      Version: '2012-10-17', Statement: [allow(p.DeadLetterQueue.Type === 'SQS' ? 'sqs:SendMessage' : 'sns:Publish', p.DeadLetterQueue.TargetArn)]
    }});
  }
  if (machine ? p.Tracing?.Enabled === true : result.TracingConfig)
    managed.add(prefix + (env.partition === 'aws' ? 'AWSXrayWriteOnlyAccess' : 'AWSXRayDaemonWriteAccess'));
  if (!machine && p.VpcConfig) managed.add(prefix + 'service-role/AWSLambdaVPCAccessExecutionRole');
  const declared = p.Policies == null ? [] : Array.isArray(p.Policies) ? p.Policies : [p.Policies];
  for (const [i, value] of declared.entries()) {
    if (typeof value === 'string') {
      const arn=value.startsWith('arn:') ? value :
        ['','service-role/','job-function/'].map(path=>prefix+path+value).find(k=>env.managed_policies?.[k]);
      managed.add(arn??unknown+value);
    } else if (intrinsic(value)) managed.add(value);
    else policies.push({PolicyName: id + 'RolePolicy' + i, PolicyDocument: policyDocument(value)});
  }
  for (const suffix of sources) managed.add(prefix + 'service-role/AWSLambda' + suffix + 'ExecutionRole');
  add(id + 'Role', 'AWS::IAM::Role', {
    AssumeRolePolicyDocument: p.AssumeRolePolicyDocument ?? trust(machine ? 'states' : 'lambda'),
    ManagedPolicyArns: [...managed], Policies: policies.length ? policies : undefined,
    Path: p.RolePath, PermissionsBoundary: p.PermissionsBoundary, Tags: result.Tags
  }, {__implicitRole: true});
}

// @implements DI-049 DI-050 DI-057 DI-058
export function expandSam(template: Doc, parameters: Doc, env: Environment, findings: Finding[],stack=''): Doc {
  template=extensions(template,parameters,env,stack,findings);
  const original = template.Resources ?? {};
  const resources: Doc = {...original};
  const symbols=new Map<string,string>();
  const params: Doc = {'AWS::Region': env.region, 'AWS::Partition': env.partition};
  for (const [name, def] of Object.entries<Doc>(template.Parameters ?? {})) {
    const value = parameters[name] ?? def?.Default;
    params[name] = def?.Type?.startsWith('AWS::SSM::Parameter::Value') || (def?.NoEcho && value === '****')
      ? '\0*' : typeof value==='number'||typeof value==='boolean'?String(value):value??unknown;
  }
  const shared=new Set<string>();
  let invocationParams:Doc|undefined;
  for (const [id, resource] of Object.entries<Doc>(original)) {
    if (!object(resource)) continue;
    function report(message: string, severity: 'error' | 'warning' = 'error') {
      findings.push({check: 'template', logicalId: id, message, severity});
    }
    if (Object.hasOwn(resource, 'Connectors')) report('Unsupported SAM Connectors', 'warning');
    const machine = resource.Type === 'AWS::Serverless::StateMachine';
    if (!machine && resource.Type !== 'AWS::Serverless::Function') {
      if(typeof resource.Type==='string' && resource.Type.startsWith('AWS::Serverless::')){
        const global=template.Globals?.[resource.Type.split('::')[2]];
        if(global)resources[id]={...resource,Properties:merge(global,resource.Properties??{})};
      }
      continue;
    }
    const fields=machine?machineFields:functionFields;
    const extra=Object.keys(resource.Properties??{}).filter(key=>!fields.has(key));
    if(extra.length)report('Unknown SAM properties: '+extra.join(', '),'warning');
    if(resource.IgnoreGlobals!=null || resource.Properties?.IgnoreGlobals!=null)
      report('Unsupported SAM IgnoreGlobals','warning');
    const defaults = template.Globals?.[machine ? 'StateMachine' : 'Function'] ?? {};
    const unsupported = machine ? ['AutoPublishAlias','DeploymentPreference']
      : ['AutoPublishAliasAllProperties'];
    const invalid = Object.keys(defaults).filter(key => machine ? key !== 'PropagateTags' : !functionGlobals.has(key));
    const p = {...merge(defaults, resource.Properties ?? {})};
    if(p.Role?.['Fn::If']){
      const [condition,yes,no]=p.Role['Fn::If'];
      const probe={Parameters:template.Parameters,Conditions:template.Conditions,Mappings:template.Mappings,
        Resources:{},Outputs:{Branch:{Value:{'Fn::If':[condition,true,false]}}}};
      const branch=evaluate(probe,parameters,{...env,stacks:env.stacks??{}},stack,false).template.Outputs.Branch.Value;
      if(typeof branch==='boolean'){
        p.Role=branch?yes:no;
        if(p.Role?.Ref==='AWS::NoValue')delete p.Role;
      } else report('Unsupported unresolved SAM Role condition','warning');
    }
    const excluded = unsupported.filter(key => p[key] && !invalid.includes(key));
    for (const key of invalid) report('Unsupported SAM global ' + key, 'warning');
    for (const key of excluded) report('Unsupported SAM setting ' + key, 'warning');
    if (invalid.length || excluded.length) continue;

    const attributes = pick(resource, [...passthrough, 'Metadata', 'UpdatePolicy']);
    const inherited = pick(resource, passthrough);
    const children: Doc = Object.create(null);
    const add: Add = (key, Type, properties, extra = {}) => {
      if (typeof key !== 'string' || !/^[a-zA-Z0-9]+$/.test(key)) throw Error('Invalid generated logical ID');
      if (Object.hasOwn(resources, key) || Object.hasOwn(children, key)) throw Error('Duplicate logical ID ' + key);
      children[key] = {Type, ...inherited, ...extra, Properties: defined(properties)};
    };
    try {
      const props = machine ? stateMachine(p) : lambda(p, params);
      props.Tags = [{Key: (machine ? 'stateMachine' : 'lambda') + ':createdBy', Value: 'SAM'},
        ...Object.entries(p.Tags ?? {}).map(([Key, Value]) => ({Key, Value}))];
      props[machine ? 'RoleArn' : 'Role'] = p.Role ?? attr(id + 'Role');
      const published = machine ? undefined : publish(id,p,props,params,resource,add);
      if(!machine && p.FunctionUrlConfig!=null)
        functionUrl(id,transformInputs(p.FunctionUrlConfig,params),published?.alias,add);
      if(!machine && p.DeploymentPreference!=null)
        deployment(id,transformInputs(p.DeploymentPreference,params),published?.alias,children,env,shared,add);
      const policies: Doc[] = [];
      if (!machine && p.EventInvokeConfig) {
        // Preserve references to unresolved outputs for the change comparison.
        invocationParams??=Object.fromEntries(Object.entries(params).filter(([,v])=>!uncertain(v)));
        invocation(id, transformInputs(p.EventInvokeConfig, invocationParams), published, attributes, policies, add);
      }
      const sources = new Set<string>();
      if (p.Events != null && !object(p.Events)) throw Error('Events must be a mapping');
      for (const [name, ev] of Object.entries<Doc>(p.Events ?? {})) {
        const input = ev?.Properties ?? {};
        if (!object(input)) throw Error('Invalid event properties for ' + name);
        const kind = ev?.Type;
        if (['Schedule','CloudWatchEvent','EventBridgeRule'].includes(kind)) {
          rule(id + name, id, machine, kind === 'Schedule', input, p.PermissionsBoundary, published?.alias, add);
        } else if (!machine && kind==='SNS') {
          if(!input.Topic)throw Error('Missing SNS Topic');
          const fields=['Region','FilterPolicy','FilterPolicyScope','RedrivePolicy'];
          const extra=Object.keys(input).find(k=>!fields.includes(k)&&k!=='Topic'&&k!=='SqsSubscription');
          if(extra || input.SqsSubscription)throw Error('Unsupported SNS event property '+(extra??'SqsSubscription'));
          add(id+name+'Permission','AWS::Lambda::Permission',{Action:'lambda:InvokeFunction',
            FunctionName:ref(published?.alias??id),Principal:'sns.amazonaws.com',SourceArn:input.Topic});
          add(id+name,'AWS::SNS::Subscription',{Protocol:'lambda',Endpoint:published?ref(published.alias):attr(id),
            TopicArn:input.Topic,...pick(input,fields)});
        } else if (!machine && ['SQS','DynamoDB','Kinesis'].includes(kind)) {
          mapping(id + name, kind, input, published?.alias ?? id, policies, add);
          sources.add(kind === 'SQS' ? 'SQSQueue' : kind);
        } else report('Unsupported SAM event ' + name + ': ' + kind, 'warning');
      }
      if (p.Role == null) executionRole(id, machine, p, props, env, sources, policies, add);
      if(published){
        symbols.set(id+'.Version',published.version);
        symbols.set(id+'.Alias',published.alias);
      }
      for(const child of Object.keys(children)){
        const match=child.slice(id.length).match(/^EventInvokeConfigOn(?:Failure|Success)(Queue|Topic)$/);
        if(match)symbols.set(id+'.Destination'+match[1],child);
      }
      if (p.PropagateTags && Object.keys(children).length) report('Unsupported SAM PropagateTags', 'warning');
      resources[id] = {...pick(resource, ['DependsOn']), ...attributes, SamType: resource.Type,
        Type: machine ? 'AWS::StepFunctions::StateMachine' : 'AWS::Lambda::Function', Properties: props};
      if(!machine && props.Code?.S3Bucket===unknown && localPath(p.CodeUri))resources[id].__localCode=true;
      Object.assign(resources, children);
      for(const key of ['ServerlessDeploymentApplication','CodeDeployServiceRole'])if(children[key])shared.add(key);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      report('SAM: ' + message, /Cannot determine|Unsupported/.test(message) ? 'warning' : 'error');
    }
  }
  const result={...template,Resources:resources};
  if(!symbols.size)return result;
  function symbol(text:string){
    const [parent,child,...rest]=text.split('.');
    const id=symbols.get(parent+'.'+child);
    return id?[id,...rest].join('.'):text;
  }
  function rewrite(node:any):any{
    if(Array.isArray(node))return node.map(rewrite);
    if(!object(node))return node;
    return Object.fromEntries(Object.entries(node).map(([key,value])=>{
      if(key==='Ref' && typeof value==='string')return [key,symbol(value)];
      if(key==='Fn::GetAtt'){
        if(typeof value==='string')return [key,symbol(value)];
        if(Array.isArray(value) && typeof value[0]==='string'){
          const joined=symbol(value.join('.'));
          if(joined===value.join('.'))return [key,value];
          return [key,joined.split(/\.(.*)/).slice(0,2)];
        }
      }
      if(key==='Fn::Sub'){
        const [fmt,vars={}]=Array.isArray(value)?value:[value];
        const text=String(fmt).replace(/\$\{([^}]+)\}/g,(match,token)=>Object.hasOwn(vars,token)?match:'${'+symbol(token)+'}');
        return [key,Array.isArray(value)?[text,rewrite(vars)]:text];
      }
      return [key,rewrite(value)];
    }));
  }
  return rewrite(result);
}
