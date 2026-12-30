import templates from './arn-templates.json' with {type:'json'};
import type { Doc, Environment, Resource } from './model.js';
import type { Change } from './generated/types.js';

// @implements DI-013
export const unknown = '\u0000*';
// @implements DI-012
export type Operations = Map<string, Change['change'][]>;
// @implements DI-019
export type Identity = {name:string;ref:string;arn:string};

// @implements DI-019
export type Listing={field:string;scope:"region"|"vpc";identifier?:RegExp};

// @implements DI-019
const fields: Record<string,string|Listing> = {
  // https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_CreateTargetGroup.html
  // https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_CreateLoadBalancer.html
  // https://docs.aws.amazon.com/service-authorization/latest/reference/list_elb-v2.html
  'ElasticLoadBalancingV2::TargetGroup':{field:'Name',scope:'region',identifier:/^arn:[^:]+:elasticloadbalancing:[^:]+:[^:]+:targetgroup\/[^/]+\/[^/]+$/},
  'ElasticLoadBalancingV2::LoadBalancer':{field:'Name',scope:'region',identifier:/^arn:[^:]+:elasticloadbalancing:[^:]+:[^:]+:loadbalancer\/(app|net|gwy)\/[^/]+\/[^/]+$/},
  // https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateSecurityGroup.html
  'EC2::SecurityGroup':{field:'GroupName',scope:'vpc'},
  // https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_CreateSecret.html
  // https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DeleteSecret.html
  'SecretsManager::Secret':{field:'Name',scope:'region',identifier:/^arn:[^:]+:secretsmanager:[^:]+:[^:]+:secret:[^:]+-[a-zA-Z0-9]{6}$/},
  'CloudWatch::Alarm':'AlarmName', 'IAM::Role':'RoleName', 'IAM::Group':'GroupName', 'IAM::User':'UserName',
  'IAM::ManagedPolicy':'ManagedPolicyName', 'Lambda::Function':'FunctionName',
  'S3::Bucket':'BucketName', 'SQS::Queue':'QueueName', 'SNS::Topic':'TopicName',
  'DynamoDB::Table':'TableName', 'DynamoDB::GlobalTable':'TableName', 'Logs::LogGroup':'LogGroupName', 'SSM::Parameter':'Name',
  'StepFunctions::StateMachine':'StateMachineName',
  'Events::Rule':'Name', 'Kinesis::Stream':'Name',
  'CloudFormation::Stack':'StackName', 'KMS::Alias':'AliasName', 'ECR::Repository':'RepositoryName'
};

// @implements DI-019
export function listing(type:string){
  const entry=fields[type.replace(/^AWS::/, "")];
  return typeof entry==="object"?entry:undefined;
}

// @implements DI-019
export function nameProperty(type:string){
  const entry=fields[type?.replace(/^AWS::/, '')];
  return typeof entry==='string'?entry:entry?.field;
}

// @implements DI-019
export function declaredName(resource: Doc): string | undefined {
  const key = nameProperty(resource.Type);
  const value = resource.Properties?.[key];
  return typeof value === 'string' ? value : undefined;
}

// @implements DI-019
export function identityProperty(type:string,key:string){
  return /(?:Name|Path)$/.test(key) || (templates as Record<string,string>)[type]?.includes('${'+key+'}') ||
    key==='Family' && type==='AWS::ECS::TaskDefinition' ||
    key==='DBInstanceIdentifier' && type==='AWS::RDS::DBInstance' ||
    key==='DBClusterIdentifier' && type==='AWS::RDS::DBCluster' ||
    key==='Cluster' && type==='AWS::ECS::Service' ||
    key==='Type' && type==='AWS::ElasticLoadBalancingV2::LoadBalancer' ||
    key==='LoadBalancerArn' && type==='AWS::ElasticLoadBalancingV2::Listener';
}

// @implements DI-077 DI-019
export function stackName(env:Environment,stack:string){
  const at=stack.lastIndexOf('/');
  if(at<0)return stack;
  const parent=stack.slice(0,at), id=stack.slice(at+1);
  const arn=env.stacks[parent]?.resources.find(r=>r.logical_id===id)?.physical_id;
  return arn?.startsWith('arn:')?arn.split('/')[1]:undefined;
}

// @implements DI-042
export function stackPrefix(env:Environment,stack:string):string{
  const name=stackName(env,stack);
  if(name)return name;
  const at=stack.lastIndexOf('/');
  return stackPrefix(env,stack.slice(0,at))+'-'+stack.slice(at+1)+'-'+unknown+'\u0001';
}

// @implements DI-029
export function resourceIdentity(env:Environment, stack:string, id:string, resource:Doc,
                                 operations:Change['change'][] = ['none'], observed?:Map<string,Resource>):Identity {
  const recorded=observed ? observed.get(id) : env.stacks[stack]?.resources.find(r=>r.logical_id===id);
  const current=operations.some(op=>op!=='create' && op!=='replace') ? recorded : undefined;
  const physical=current?.physical_id;
  const declared=declaredName(resource);
  // Distinguish an intact generated suffix from an arbitrary unresolved fragment.
  const priorGeneration=operations.includes('replace') && recorded?.physical_id?.match(/(?:\u0001|\u0002\[[^\]]+\])(?:\[(\d+)\])?/);
  const generation=priorGeneration?'['+(Number(priorGeneration[1]??0)+1)+']':'';
  const prefixName=stackPrefix(env,stack);
  const generated=prefixName+'-'+id+'-'+unknown+'\u0001'+generation;
  const assignedId=unknown+'\u0002['+stack+':'+id+']'+generation;
  const assigned=['AWS::EC2::SecurityGroup',
    'AWS::ElasticLoadBalancingV2::TargetGroup','AWS::ElasticLoadBalancingV2::LoadBalancer',
    'AWS::CloudFormation::Stack'].includes(resource.Type);
  const name=declared ?? generated;
  const {region,account,partition} = env;
  const props=resource.Properties??{};
  const [,service,type=''] = resource.Type.split('::');
  function buildArn(name:string,existing?:string,physicalId?:string){
    const prefix=(service:string)=>'arn:'+partition+':'+service+':'+region+':'+account+':';
    // https://docs.aws.amazon.com/service-authorization/latest/reference/list_eventbridge.html
    if(resource.Type==='AWS::Events::Rule'){
      const parts=physicalId?.split('|');
      const pair=parts?.length===2 ? parts : undefined;
      const bus=String(pair?.[0]??props.EventBusName??'default').replace(/^arn:[^:]+:events:[^:]+:[^:]+:event-bus\//,'');
      return prefix('events')+'rule/'+(bus==='default'?'':bus+'/')+(pair?.[1]??name);
    }
    // CreateTable and UpdateTable operate on regional replicas.
    // https://docs.aws.amazon.com/service-authorization/latest/reference/list_dynamodb.html
    if(resource.Type==='AWS::DynamoDB::GlobalTable')return prefix('dynamodb')+'table/'+name;
    // https://docs.aws.amazon.com/service-authorization/latest/reference/list_rds.html
    if(resource.Type==='AWS::RDS::DBInstance')return prefix('rds')+'db:'+String(existing??props.DBInstanceIdentifier??unknown).toLowerCase();
    if(resource.Type==='AWS::RDS::DBCluster')return prefix('rds')+'cluster:'+String(existing??props.DBClusterIdentifier??unknown).toLowerCase();
    // https://docs.aws.amazon.com/service-authorization/latest/reference/list_ecs.html
    if(resource.Type==='AWS::ECS::TaskDefinition')return prefix('ecs')+'task-definition/'+(props.Family??unknown)+':'+unknown;
    // https://docs.aws.amazon.com/service-authorization/latest/reference/list_lambda.html
    if(resource.Type==='AWS::Lambda::Version'&&props.FunctionName){
      const fn=String(props.FunctionName);
      return (fn.startsWith('arn:')?fn:prefix('lambda')+'function:'+fn)+':'+unknown;
    }
    if(resource.Type==='AWS::Lambda::Alias'){
      if(!props.FunctionName || !props.Name)return unknown;
      const fn=String(props.FunctionName);
      return (fn.startsWith('arn:')?fn:prefix('lambda')+'function:'+fn)+':'+(props.Name??unknown);
    }
    if(resource.Type==='AWS::Lambda::LayerVersion')return prefix('lambda')+'layer:'+(props.LayerName??unknown)+':'+unknown;
    // https://docs.aws.amazon.com/service-authorization/latest/reference/list_scheduler.html
    if(resource.Type==='AWS::Scheduler::Schedule')return prefix('scheduler')+'schedule/'+(props.GroupName??'default')+'/'+(existing??props.Name??unknown);
    // https://docs.aws.amazon.com/service-authorization/latest/reference/list_autoscaling.html
    if(resource.Type==='AWS::AutoScaling::AutoScalingGroup')
      return prefix('autoscaling')+'autoScalingGroup:'+unknown+':autoScalingGroupName/'+(existing??props.AutoScalingGroupName??unknown);
    // https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonelasticcontainerservice.html
    if(resource.Type==='AWS::ECS::Service'){
      const cluster=String(props.Cluster??'default').split('/').at(-1);
      return prefix('ecs')+'service/'+cluster+'/'+(existing??props.ServiceName??unknown);
    }
    // https://docs.aws.amazon.com/service-authorization/latest/reference/list_awselasticloadbalancingv2.html
    if(service==='ElasticLoadBalancingV2'){
      const base=prefix('elasticloadbalancing');
      const kind=({application:'app',network:'net',gateway:'gwy'} as Doc)[props.Type??'application']??unknown;
      if(type==='TargetGroup')return base+'targetgroup/'+(declared??unknown)+'/'+unknown;
      if(type==='LoadBalancer')return base+'loadbalancer/'+kind+'/'+(declared??unknown)+'/'+unknown;
      if(type==='Listener')return base+'listener/'+(props.LoadBalancerArn?.split?.(':loadbalancer/')[1]??unknown)+'/'+unknown;
    }
    // https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsiotwireless.html
    if(resource.Type==='AWS::IoTWireless::WirelessDeviceImportTask')
      return prefix('iotwireless')+'ImportTask/'+(existing??props.ImportTaskId??unknown);
    const pattern=(templates as Record<string,string>)[resource.Type];
    if(!pattern)return unknown;
    const arn=pattern.replace(/^arn:aws:/,'arn:'+partition+':').replace(/\$\{([^}]+)\}/g,(_,key)=>{
      if(key==='Partition')return partition;
      if(key==='Region')return region;
      if(key==='Account')return account;
      if(key.endsWith('NameWithPath'))return String(props.Path??'/').replace(/^\//,'')+(existing??declared??props[key.slice(0,-8)]??name);
      if(key==='ParameterNameWithoutLeadingSlash')return name.replace(/^\//,'');
      if(resource.Type==='AWS::KMS::Alias')return name.replace(/^alias\//,'');
      if(existing)return existing;
      // https://docs.aws.amazon.com/secretsmanager/latest/userguide/cfn-example_secret.html
      if(resource.Type==='AWS::SecretsManager::Secret')return (declared??id)+'-'+assignedId;
      if(key===nameProperty(resource.Type) || (key.endsWith('Name') && fields[service+'::'+type]))return name;
      const value=props[key]??(key===type+'Name'?props.Name:undefined);
      return typeof value==='string'||typeof value==='number'?String(value):unknown;
    });
    return resource.Type==='AWS::Logs::LogGroup'?arn+':*':arn;
  }
  if(physical && !operations.some(op=>op==='create'||op==='replace'))return deployed(physical);
  const arn=buildArn(name);
  const domain=partition==='aws-cn'?'amazonaws.com.cn':'amazonaws.com';
  const arnRef=['SecretsManager::Secret','SNS::Topic','StepFunctions::StateMachine','IAM::ManagedPolicy',
    'Lambda::Alias','Lambda::Version'].includes(service+'::'+type);
  const ref=assigned ? assignedId : arnRef ? arn : service==='SQS' && type==='Queue'
    ? 'https://sqs.'+region+'.'+domain+'/'+account+'/'+name : name;
  const fresh={name,ref,arn};
  if(!physical)return fresh;
  function deployed(id:string){
    const composite=id.includes('|');
    const actual=composite ? declared??props.Name??unknown : physicalName(resource.Type,id);
    const name=assigned && !id.startsWith('arn:') ? declared??unknown : actual;
    const arn=!composite && id.startsWith('arn:')?id:current?.arn??buildArn(name,composite?undefined:actual,id);
    return {name,ref:id,arn};
  }
  const old=deployed(physical);
  const common=(key:keyof Identity)=>old[key]===fresh[key]?fresh[key]:unknown;
  return {name:common('name'),arn:common('arn'),ref:common('ref')};
}

// https://docs.aws.amazon.com/secretsmanager/latest/userguide/whats-in-a-secret.html
// @implements DI-019
export function physicalName(type:string,id:string){
  if(!id?.startsWith('arn:') && !id?.startsWith('https:'))return id;
  if(type==='AWS::ElasticLoadBalancingV2::TargetGroup' || type==='AWS::ElasticLoadBalancingV2::LoadBalancer')
    return id.split('/').at(-2)??unknown;
  if(type==='AWS::SecretsManager::Secret')return id.split(':secret:').at(-1)!.replace(/-[a-zA-Z0-9]{6}$/,'');
  return id.split(/[/:]/).at(-1)!;
}

// @implements DI-019
export function nameKey(type: string, name: string): string {
  if(type==='AWS::DynamoDB::GlobalTable')type='AWS::DynamoDB::Table';
  return type + ':' + ((type.startsWith('AWS::IAM::') || type === 'AWS::EC2::SecurityGroup') ? name.toLowerCase() : name);
}

// @implements DI-019
export function primaryValue(resource:Doc,key:string){
  return key.split('/').slice(2).reduce((v,k)=>v?.[k],resource.Properties);
}

// @implements DI-019
export function collisionName(resource:Doc,schema?:Doc) {
  if(resource.Type==='AWS::EC2::SecurityGroup' && declaredName(resource))
    return {name:[resource.Properties.VpcId??'default',declaredName(resource)].join(componentSeparator),tentative:false};
  const fields:string[]=schema?.primaryIdentifier??[];
  const writable=(key:string)=>schema?.createOnlyProperties?.includes(key) && !schema?.readOnlyProperties?.includes(key);
  if(fields.length && fields.every(writable)){
    const parts=fields.map(key=>primaryValue(resource,key));
    if(parts.every(p=>typeof p==='string'||typeof p==='number'))
      return {name:parts.length===1?String(parts[0]):parts.join(componentSeparator),tentative:false};
  }
  const fixed=declaredName(resource);
  if(fixed)return {name:fixed,tentative:false};
  const type=resource.Type.split('::').at(-1);
  for(const key of ['Name',type+'Name',type+'Identifier']){
    const name=resource.Properties?.[key];
    if(typeof name==='string' && writable('/properties/'+key))return {name,tentative:true};
  }
}

// Keep identifier components separate so a wildcard cannot cross a component boundary.
// @implements DI-019
const componentSeparator='\0/';
// @implements DI-019
export const apiChildKey=(api:string,id:string)=>nameKey('AWS::ApiGateway::Method',api+componentSeparator+id);
// @implements DI-019
export const rootResourceId=unknown+'\u0005';
// @implements DI-019
export function observedName(claim:string|undefined,physical:string){
  if(!claim)return physical;
  return physical && !physical.includes(unknown) && claim.includes(unknown) && !claim.includes(componentSeparator)
    ? physical : claim;
}
// @implements DI-019
export const displayName=(key:string)=>key.replaceAll(componentSeparator,', ');
// @implements DI-042
export const automatic=(name:string)=>name.includes(unknown+'\u0001') || name.includes(unknown+'\u0002');

// @implements DI-019
export function overlaps(a:string,b:string,children?:ReadonlySet<string>):boolean {
  const left=a.split(componentSeparator),right=b.split(componentSeparator);
  if(children && left[0]===right[0] && left[0].startsWith("AWS::ApiGateway::Method:")){
    const other=left[1]===rootResourceId?right[1]:right[1]===rootResourceId?left[1]:undefined;
    if(other && (/-\u0000\*\u0001(?:\[\d+\])?$/.test(other) || children.has(left[0]+componentSeparator+other)))return false;
  }
  return left.length===right.length && left.every((part,i)=>compatible(part,right[i]));
}

// @implements DI-019
function compatible(a:string,b:string):boolean {
  if(automatic(a) && automatic(b))return a===b && (a.includes(unknown+'\u0001') || a.includes(unknown+'\u0002['));
  const parts=(value:string)=>value.split(/\u0000\*(?:\u0001(?:\[\d+\])?|\u0002(?:\[[^\]]+\](?:\[\d+\])?)?|[\u0003-\u0005])?/);
  const x=parts(a),y=parts(b);
  if(x.length===1 && y.length===1)return a===b;
  if(x.length>1 && y.length>1){
    // Both wildcards can absorb the other pattern's interior literals.
    return (x[0].startsWith(y[0]) || y[0].startsWith(x[0])) &&
      (x.at(-1)!.endsWith(y.at(-1)!) || y.at(-1)!.endsWith(x.at(-1)!));
  }
  const text=x.length===1?a:b;
  const pattern=x.length===1?y:x;
  const suffix=pattern.at(-1)!;
  if(!text.startsWith(pattern[0]) || !text.endsWith(suffix))return false;
  let offset=pattern[0].length;
  for(const token of pattern.slice(1,-1)){
    const pos=text.indexOf(token,offset);
    if(pos<0)return false;
    offset=pos+token.length;
  }
  return offset<=text.length-suffix.length;
}
