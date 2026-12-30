import { isDeepStrictEqual } from 'node:util';
import { createHash } from 'node:crypto';
import type { SimulateCustomPolicyCommandInput as Request } from '@aws-sdk/client-iam';
import type { Finding } from './generated/types.js';
import type { Doc, PermissionInput, Simulate } from './model.js';
import { list, templateText, uncertain } from './template.js';
import { resourceIdentity, stackPrefix, unknown as unresolved } from './names.js';

// @implements DI-086
type PolicyRef=NonNullable<Finding['policies']>[number];
// @implements DI-028
type Necessity = NonNullable<Finding['necessity']>;
// @implements DI-029
type Target = { arn: string; own?: boolean; tagProperty?:string; automatic?:boolean; probe?: boolean; extra?: Record<string,string>; necessity?: Necessity };
// @implements DI-039
const unknown = /(?:\u0000|\\u0000)\*(?:(?:\u0002|\\u0002)(?:\[[^\]]+\](?:\[\d+\])?)?|[\u0003-\u0005]|\\u000[345])?|\{\{resolve:[^}]+\}\}/g;
// Keep the display wildcard separate from the concrete name used by the simulator.
// Only named Secrets have a documented six-character suffix. Use 16 elsewhere to avoid matching '?' grants based on AWS examples of 12 or 13.
// @implements DI-042
const suffix=(identity:string,length=16)=>createHash('sha256').update(identity).digest('hex').slice(0,length);
// @implements DI-042
const intactPattern=(s:string,display=false)=>s
  .replace(/(:secret:[^:"\s]+-)(?:\u0000\*\u0002|\\u0000\*\\u0002)(\[[^:\]]+:([^\]]+)\](?:\[\d+\])?)/g,
    (_,prefix,id,logicalId)=>prefix+(display?'*':suffix(id,prefix===`:secret:${logicalId}-`?16:6)))
  .replace(/([/-])(?:\u0000\*\u0001|\\u0000\*\\u0001)(\[\d+\])?/g,
    (_,separator,generation)=>separator+(display?'*':suffix(generation??'')));
// @implements DI-068
const printable = (s: string) => intactPattern(s,true).replace(unknown, '*');
// @implements DI-035
const isObject = (x: unknown): x is Doc => x !== null && typeof x === 'object' && !Array.isArray(x);

// @implements DI-036
export function canonical(value: unknown): string {
  return JSON.stringify(value, (_, item) => isObject(item)
    ? Object.fromEntries(Object.keys(item).sort().map(key => [key, item[key]])) : item);
}

// @implements DI-036
export function simulationKey(request: Request): string {
  const docs = (items: string[] = []) => items.map(item => canonical(JSON.parse(item))).sort();
  return createHash('sha256').update(canonical([
    docs(request.PolicyInputList), docs(request.PermissionsBoundaryPolicyInputList),
    request.ActionNames, request.ResourceArns,
    (request.ContextEntries ?? []).map(canonical).sort(),
  ])).digest('hex');
}

// @implements DI-042
export function iamPattern(value:string,actual:string,flags=''){
    const pattern = value.split('*').map(part =>
      part.split('?').map(piece => piece.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.')
    ).join('.*');
    return new RegExp('^' + pattern + '$', flags).test(actual);
}

// @implements DI-047
function applies(statement: Doc, action: string): boolean {
  const matched = list<string>(statement.Action ?? statement.NotAction).some(value=>iamPattern(value,action,'i'));
  return statement.NotAction !== undefined ? !matched : matched;
}

// Dynamic values and marked unknowns are distinct from literal IAM wildcards.
// @implements DI-042 DI-041 DI-040 DI-039
function prepare(document: unknown, affected: Doc[]): Doc | undefined {
  let opaque = false;
  if (typeof document === 'string') {
    const normalized=intactPattern(document);
    const expanded=normalized.replace(unknown,'*');
    opaque = expanded !== normalized;
    try { document = JSON.parse(expanded); } catch { return; }
  }
  if (!isObject(document) || document.Statement==null) return;
  const statements = list<Doc>(document.Statement);
  if (!statements.every(s => isObject(s) && ['Action','Resource','NotAction','NotResource']
    .every(key => list(s[key]).every(item => typeof item === 'string')))) return;
  const normalized = statements.map(source => {
    const deny = source.Effect === 'Deny';
    const stmt = { ...source };
    let changed = false;
    for (const key of ['Action', 'Resource', 'NotAction', 'NotResource']) {
      if (source[key] == null) continue;
      const replace = (value: string) => {
        if(key.endsWith('Resource'))value=intactPattern(value);
        const expanded = value.replace(unknown,'*');
        if (expanded === value && !(opaque && value.includes('*'))) return value;
        changed = true;
        if (deny !== key.startsWith('Not')) return expanded;
        return key.endsWith('Action') ? 'unknown:unresolved' : 'arn:aws:unknown:::unresolved';
      };
      stmt[key] = Array.isArray(source[key]) ? source[key].map(replace) : replace(source[key]);
    }
    const condition = JSON.stringify(source.Condition ?? {});
    if ((opaque && !deny) || printable(condition) !== condition || (opaque && condition.includes('*'))) {
      changed = true;
      delete stmt.Condition;
      if (!deny) {
        delete stmt.NotResource;
        stmt.Resource = 'arn:aws:unknown:::unresolved';
      }
    }
    if (changed) affected.push({ ...source, Action: source.Action && list<string>(source.Action).map(printable) });
    return stmt;
  });
  return { ...document, Statement: normalized };
}

// @implements DI-044 DI-035 DI-034
function policies({ env, role, stack, execution }: PermissionInput,partial=false) {
  const arn = role ?? env.stacks[stack]?.role;
  if (!arn) return { issue: 'Cannot determine the execution role.' } as const;
  const managed=execution?.managed??env.managed_policies;
  const identity = execution?.identity??env.roles[arn.split('/').at(-1)!];
  if (!identity || identity.arn !== arn) return { issue: 'Execution role unavailable: ' + arn } as const;
  const affected: Doc[] = [];
  const statements: Doc[] = [];
  const documents: string[] = [];
  const contextKeys=new Map<Doc,string[]>();
  const regional:Doc[]=[];
  const sources=new Map<string,Doc>();
  const refs=new Map<Doc,PolicyRef>();
  const byId=new Map<string,{encoded:string;statements:Doc[]}>();
  const encode = (raw: unknown,policy:string,boundary=false) => {
    const doc = prepare(raw, affected);
    if (!doc) return;
    statements.push(...doc.Statement);
    for(const [index,statement] of doc.Statement.entries()){
      refs.set(statement,{policy,statement:statement.Sid||index,...(boundary?{boundary:true as const}:{})});
      const keys=Object.values<Doc>(statement.Condition??{}).flatMap(op=>Object.keys(op??{}));
      if(keys.some(k=>k.toLowerCase()==='aws:requestedregion'))regional.push(statement);
      const variables=Array.from(JSON.stringify(statement).matchAll(/\$\{([^},]+)(?:,[^}]*)?\}/g),m=>m[1].trim())
        .filter(key=>!['*','?','$'].includes(key));
      if(keys.length||variables.length)contextKeys.set(statement,[...keys,...variables]);
    }
    const encoded=JSON.stringify(doc);
    sources.set(encoded,doc);
    const id=boundary?'PermissionsBoundaryPolicyInputList.1':'PolicyInputList.'+(documents.length+1);
    byId.set(id,{encoded,statements:doc.Statement});
    return encoded;
  };
  for (const {name, document} of identity.policies ?? []) {
    const encoded = encode(document,name);
    if (!encoded&&partial)continue;
    if (!encoded) return { issue: 'Invalid inline policy document: ' + name } as const;
    documents.push(encoded);
  }
  for (const id of identity.managed_policy_arns ?? []) {
    const encoded = encode(managed[id]?.document,id);
    if (!encoded&&partial)continue;
    if (!encoded) return { issue: 'Missing or invalid managed policy: ' + id } as const;
    documents.push(encoded);
  }
  // A maximal grant isolates explicit denials and the boundary when some grants are unreadable.
  if(partial)documents.push(probePolicy);
  if (!documents.length) return { issue: 'No identity policies for ' + arn } as const;
  const data: Pick<Request,'PolicyInputList'|'PermissionsBoundaryPolicyInputList'> = { PolicyInputList: documents };
  if (identity.boundary_arn) {
    const boundary = encode(managed[identity.boundary_arn]?.document,identity.boundary_arn,true);
    if (!boundary&&!partial) return { issue: 'Missing or invalid boundary: ' + identity.boundary_arn } as const;
    if(boundary)data.PermissionsBoundaryPolicyInputList = [boundary];
  }
  return { arn, statements, affected, data, contextKeys, regional, sources, refs, byId } as const;
}

// Property associations follow the CloudFormation resource reference and service API operations.
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-template-resource-type-ref.html
// https://docs.aws.amazon.com/AmazonS3/latest/API/API_Operations_Amazon_Simple_Storage_Service.html
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html
// https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/S3DataImport.Requesting.html
// @implements DI-028 DI-027
export const handlerAliases=new Map<string,string>([
  ['s3:DeleteBucketAnalyticsConfiguration','s3:PutAnalyticsConfiguration'],
  ['s3:DeleteBucketCors','s3:PutBucketCORS'],
  ['s3:DeleteBucketEncryption','s3:PutEncryptionConfiguration'],
  ['s3:DeleteBucketLifecycle','s3:PutLifecycleConfiguration'],
  ['s3:DeleteBucketMetricsConfiguration','s3:PutMetricsConfiguration'],
  ['s3:DeleteBucketReplication','s3:PutReplicationConfiguration'],
  ['s3:PutBucketReplication','s3:PutReplicationConfiguration'],
  ['s3:PutObjectLockConfiguration','s3:PutBucketObjectLockConfiguration'],
  ['s3:GetObjectMetadata','s3:GetObject'],
]);

// @implements DI-028 DI-090
export const propertyMap = new Map<string,string[]>();
// @implements DI-028
const removal = /^(Delete|Disassociate|Untag|Detach|Remove)/;
// @implements DI-028
const removable = new Set<string>();
// @implements DI-028
function associate(type: string, prefix: string, entries: Record<string,string>) {
  for (const [paths, operations] of Object.entries(entries)) {
    const specs=paths.split(' ');
    for (const operation of operations.split(' ')) {
      propertyMap.set(type + '/' + prefix + ':' + operation, specs);
      if(removal.test(operation))
        for(const spec of specs)removable.add(type+'/'+spec);
    }
  }
}
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-logs-loggroup.html
// https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/data-protection-policy-permissions.html
// @implements DI-028
associate('AWS::Logs::LogGroup','logs',{
  KmsKeyId: 'AssociateKmsKey DisassociateKmsKey',
  RetentionInDays: 'PutRetentionPolicy DeleteRetentionPolicy',
  DataProtectionPolicy: 'PutDataProtectionPolicy',
  ResourcePolicyDocument: 'PutResourcePolicy DeleteResourcePolicy',
  FieldIndexPolicies: 'PutIndexPolicy DeleteIndexPolicy',
  BearerTokenAuthenticationEnabled: 'PutBearerTokenAuthentication',
  DeletionProtectionEnabled: 'PutLogGroupDeletionProtection',
});
// https://docs.aws.amazon.com/applicationsignals/latest/APIReference/API_MetricSource.html
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-applicationsignals-servicelevelobjective-slimetric.html
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-applicationsignals-servicelevelobjective-requestbasedslimetric.html
// @implements DI-028
const metricSources=['Sli.SliMetric','RequestBasedSli.RequestBasedSliMetric'].flatMap(path=>
  ['MetricSource','KeyAttributes','CompositeSliConfig'].map(key=>path+'.'+key));
// @implements DI-028
const possibleMap=new Map<string,string[]>([
  ['AWS::ApplicationSignals::ServiceLevelObjective/rum:GetAppMonitor',metricSources],
  ['AWS::ApplicationSignals::ServiceLevelObjective/rum:BatchGetRumMetricDefinitions',metricSources],
  ['AWS::Logs::LogGroup/logs:CreateLogDelivery',['DataProtectionPolicy']],
  ['AWS::Logs::LogGroup/logs:PutResourcePolicy',['DataProtectionPolicy']],
  ['AWS::Logs::LogGroup/firehose:TagDeliveryStream',['DataProtectionPolicy']],
]);
// Presence alone cannot establish which operation the handler will use.
// @implements DI-028
function possible(type:string,prefix:string,entries:Record<string,string>){
  for(const [paths,operations] of Object.entries(entries)){
    const specs=paths.split(' ');
    for(const operation of operations.split(' '))possibleMap.set(type+'/'+prefix+':'+operation,specs);
  }
}

// @implements DI-028
possible('AWS::S3::Bucket','s3',{
  // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-s3-bucket.html
  // https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html
  // https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketAbac.html
  // https://docs.aws.amazon.com/AmazonS3/latest/API/API_UpdateBucketMetadataAnnotationTableConfiguration.html
  'MetadataConfiguration MetadataTableConfiguration':
    'CreateBucketMetadataTableConfiguration DeleteBucketMetadataTableConfiguration '+
    'UpdateBucketMetadataJournalTableConfiguration UpdateBucketMetadataInventoryTableConfiguration '+
    'UpdateBucketMetadataAnnotationTableConfiguration',
  AbacStatus:'PutBucketAbac',
  DefaultStorageClass:'PutBucketDefaultStorageClass',
});
// @implements DI-028
associate('AWS::S3::Bucket','s3',{
  Tags: 'PutBucketTagging',
  // https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateBucket.html
  'VersioningConfiguration ObjectLockEnabled': 'PutBucketVersioning',
  BucketEncryption: 'PutEncryptionConfiguration',
  LifecycleConfiguration: 'PutLifecycleConfiguration',
  CorsConfiguration: 'PutBucketCORS',
  LoggingConfiguration: 'PutBucketLogging',
  NotificationConfiguration: 'PutBucketNotification',
  PublicAccessBlockConfiguration: 'PutBucketPublicAccessBlock',
  OwnershipControls: 'PutBucketOwnershipControls',
  'ObjectLockConfiguration ObjectLockEnabled': 'PutBucketObjectLockConfiguration',
  ReplicationConfiguration: 'PutReplicationConfiguration',
  AnalyticsConfigurations: 'PutAnalyticsConfiguration',
  MetricsConfigurations: 'PutMetricsConfiguration',
  InventoryConfigurations: 'PutInventoryConfiguration',
  IntelligentTieringConfigurations: 'PutIntelligentTieringConfiguration',
  AccelerateConfiguration: 'PutAccelerateConfiguration',
  WebsiteConfiguration: 'PutBucketWebsite DeleteBucketWebsite',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-version.html
// @implements DI-028
associate('AWS::Lambda::Version','lambda',{
  ProvisionedConcurrencyConfig:'PutProvisionedConcurrencyConfig',
  RuntimePolicy:'PutRuntimeManagementConfig',
  FunctionScalingConfig:'PutFunctionScalingConfig',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-alias.html
// @implements DI-028
associate('AWS::Lambda::Alias','lambda',{
  ProvisionedConcurrencyConfig:'PutProvisionedConcurrencyConfig DeleteProvisionedConcurrencyConfig',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatepolicy.html
// @implements DI-028
associate('AWS::Lambda::Alias','codedeploy',{
  'UpdatePolicy.CodeDeployLambdaAliasUpdate':'CreateDeployment GetDeployment GetDeploymentGroup GetDeploymentConfig StopDeployment',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-applicationsignals-servicelevelobjective.html
// @implements DI-028
associate('AWS::ApplicationSignals::ServiceLevelObjective','application-signals',{
  ExclusionWindows:'BatchUpdateExclusionWindows',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-function.html
// @implements DI-028
possible('AWS::Lambda::Function','lambda',{
  // https://docs.aws.amazon.com/lambda/latest/api/API_PutFunctionScalingConfig.html
  FunctionScalingConfig:'PutFunctionScalingConfig',
  // https://docs.aws.amazon.com/lambda/latest/dg/lambda-managed-instances-version-publishing.html
  'CapacityProviderConfig PublishToLatestPublished':'PublishVersion',
});
// @implements DI-028
associate('AWS::Lambda::Function','lambda',{
  CapacityProviderConfig:'PassCapacityProvider',
  CodeSigningConfigArn: 'GetCodeSigningConfig PutFunctionCodeSigningConfig DeleteFunctionCodeSigningConfig',
  ReservedConcurrentExecutions: 'PutFunctionConcurrency DeleteFunctionConcurrency',
  // https://docs.aws.amazon.com/lambda/latest/dg/cmr-permissions.html
  RuntimeConfig: 'AssociateRuntimeAlias',
  RuntimeManagementConfig: 'PutRuntimeManagementConfig',
  RecursiveLoop: 'PutFunctionRecursionConfig',
});
// @implements DI-028
associate('AWS::Lambda::Function','ecr',{
  'PackageType=Image Code.ImageUri': 'BatchGetImage GetDownloadUrlForLayer',
});
// @implements DI-028
associate('AWS::Lambda::Function','elasticfilesystem',{FileSystemConfigs:'DescribeMountTargets'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-function.html
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-lambda-function-code.html
// @implements DI-028
associate('AWS::Lambda::Function','ec2',{VpcConfig:'*'});
// @implements DI-028
associate('AWS::Lambda::Function','kms',{'KmsKeyArn Code.SourceKMSKeyArn':'*'});
// @implements DI-028
associate('AWS::Lambda::Function','s3files',{FileSystemConfigs:'*'});
// https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html
// @implements DI-028
associate('AWS::Lambda::Function','s3',{'Code.S3Bucket':'GetObject','Code.S3ObjectVersion':'GetObjectVersion'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-instance.html
// @implements DI-028
associate('AWS::EC2::Instance','ec2',{Volumes:'AttachVolume DetachVolume'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-eventsourcemapping.html
// @implements DI-028
associate('AWS::Lambda::EventSourceMapping','kms',{KmsKeyArn:'Decrypt DescribeKey GenerateDataKey'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-dynamodb-table.html
// @implements DI-028
associate('AWS::DynamoDB::Table','kinesis',{KinesisStreamSpecification:'DescribeStream PutRecords'});
// @implements DI-028
associate('AWS::DynamoDB::Table','s3',{ImportSourceSpecification:'GetObject ListBucket'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-s3-bucket.html
// @implements DI-028
associate('AWS::S3::Bucket','s3tables',{'MetadataConfiguration MetadataTableConfiguration':'*'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-stepfunctions-statemachine.html
// @implements DI-028
associate('AWS::StepFunctions::StateMachine','s3',{DefinitionS3Location:'GetObject GetObjectVersion'});
// @implements DI-028
associate('AWS::StepFunctions::StateMachine','kms',{'EncryptionConfiguration.KmsKeyId':'Decrypt DescribeKey GenerateDataKey'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-elasticloadbalancingv2-loadbalancer.html
// @implements DI-028
associate('AWS::ElasticLoadBalancingV2::LoadBalancer','ec2',{Ipv4IpamPoolId:'DescribeIpamPools'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-rds-dbinstance.html
// @implements DI-028
associate('AWS::RDS::DBInstance','secretsmanager',{'ManageMasterUserPassword=true MasterUserSecret':'CreateSecret TagResource'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cognito-userpool-lambdaconfig.html
// @implements DI-028
associate('AWS::Cognito::UserPool','kms',{'LambdaConfig.KMSKeyID':'*'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-ecr-repository-encryptionconfiguration.html
// @implements DI-028
associate('AWS::ECR::Repository','kms',{'EncryptionConfiguration.EncryptionType=KMS EncryptionConfiguration.EncryptionType=KMS_DSSE':'CreateGrant DescribeKey RetireGrant'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-apigateway-restapi.html
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-apigatewayv2-api.html
// @implements DI-028
associate('AWS::ApiGateway::RestApi','s3',{BodyS3Location:'GetObject'});
// @implements DI-028
associate('AWS::ApiGatewayV2::Api','s3',{BodyS3Location:'getObject GetObject'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-codebuild-project-projecttriggers.html
// @implements DI-028
associate('AWS::CodeBuild::Project','codebuild',{'Triggers.Webhook=true':'CreateWebhook DeleteWebhook UpdateWebhook'});
// @implements DI-028
associate('AWS::CodeDeploy::DeploymentGroup','codedeploy',{Deployment:'CreateDeployment'});
// @implements DI-028
associate('AWS::ApplicationAutoScaling::ScalableTarget','lambda',{
  'ServiceNamespace=lambda':'PutProvisionedConcurrencyConfig GetProvisionedConcurrencyConfig DeleteProvisionedConcurrencyConfig',
});
// @implements DI-028
associate('AWS::IAM::Role','iam',{Tags:'TagRole UntagRole'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-dynamodb-table.html
// https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazondynamodb.html
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-dynamodb-table-streamspecification.html
// @implements DI-028
possible('AWS::DynamoDB::Table','dynamodb',{
  // AWS::DynamoDB::Table has no replica settings. Keep imports conservative.
  // https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/globaltables-security.html
  // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-dynamodb-globaltable.html
  ImportSourceSpecification:'CreateTableReplica AssociateTableReplica Scan Query GetItem PutItem UpdateItem DeleteItem BatchWriteItem',
  KinesisStreamSpecification:'EnableKinesisStreamingDestination DisableKinesisStreamingDestination UpdateKinesisStreamingDestination',
  'ResourcePolicy StreamSpecification.ResourcePolicy':'PutResourcePolicy DeleteResourcePolicy',
  TimeToLiveSpecification:'UpdateTimeToLive',
  PointInTimeRecoverySpecification:'UpdateContinuousBackups',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-dynamodb-table-ssespecification.html
// https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/encryption.usagenotes.html
// https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/S3DataImport.Requesting.html
// @implements DI-028
possible('AWS::DynamoDB::Table','kms',{
  'SSESpecification ImportSourceSpecification':'CreateGrant DescribeKey ListAliases RevokeGrant Encrypt Decrypt',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-rds-dbinstance.html
// https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonrds.html
// @implements DI-028
possible('AWS::RDS::DBInstance','rds',{
  AssociatedRoles:'AddRoleToDBInstance RemoveRoleFromDBInstance',
  'AutomaticBackupReplicationRegion AutomaticBackupReplicationKmsKeyId AutomaticBackupReplicationRetentionPeriod':'StartDBInstanceAutomatedBackupsReplication StopDBInstanceAutomatedBackupsReplication',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-efs-filesystem.html
// https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonelasticfilesystem.html
// @implements DI-028
possible('AWS::EFS::FileSystem','elasticfilesystem',{
  ReplicationConfiguration:'CreateReplicationConfiguration DeleteReplicationConfiguration',
  FileSystemPolicy:'PutFileSystemPolicy DeleteFileSystemPolicy',
  LifecyclePolicies:'PutLifecycleConfiguration',
  FileSystemProtection:'UpdateFileSystemProtection',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sns-topic.html
// https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonsns.html
// @implements DI-028
possible('AWS::SNS::Topic','sns',{
  Subscription:'Subscribe Unsubscribe',
  DataProtectionPolicy:'PutDataProtectionPolicy',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-securitygroup.html
// https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html
// @implements DI-028
possible('AWS::EC2::SecurityGroup','ec2',{
  SecurityGroupIngress:'AuthorizeSecurityGroupIngress RevokeSecurityGroupIngress UpdateSecurityGroupRuleDescriptionsIngress',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-secretsmanager-secret.html
// https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssecretsmanager.html
// @implements DI-028
possible('AWS::SecretsManager::Secret','secretsmanager',{
  ReplicaRegions:'ReplicateSecretToRegions RemoveRegionsFromReplication',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ecs-cluster.html
// https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonelasticcontainerservice.html
// @implements DI-028
possible('AWS::ECS::Cluster','ecs',{
  ClusterSettings:'UpdateClusterSettings',
  'CapacityProviders DefaultCapacityProviderStrategy':'PutClusterCapacityProviders',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-iam-role.html
// https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html
// @implements DI-028
possible('AWS::IAM::Role','iam',{
  PermissionsBoundary:'PutRolePermissionsBoundary DeleteRolePermissionsBoundary',
  Policies:'PutRolePolicy DeleteRolePolicy',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-codepipeline-pipeline.html
// https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscodepipeline.html
// @implements DI-028
possible('AWS::CodePipeline::Pipeline','codepipeline',{
  DisableInboundStageTransitions:'DisableStageTransition EnableStageTransition',
  RestartExecutionOnUpdate:'StartPipelineExecution',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-vpc.html
// https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html
// @implements DI-028
possible('AWS::EC2::VPC','ec2',{
  InstanceTenancy:'ModifyVpcTenancy',
  VpcEncryptionControl:'CreateVpcEncryptionControl',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-events-rule.html
// https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoneventbridge.html
// @implements DI-028
possible('AWS::Events::Rule','events',{
  Targets:'PutTargets RemoveTargets',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-iam-oidcprovider.html
// https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html
// @implements DI-028
possible('AWS::IAM::OIDCProvider','iam',{
  ClientIdList:'AddClientIDToOpenIDConnectProvider RemoveClientIDFromOpenIDConnectProvider',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-iam-user.html
// https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html
// @implements DI-028
possible('AWS::IAM::User','iam',{
  Groups:'AddUserToGroup RemoveUserFromGroup',
  LoginProfile:'CreateLoginProfile UpdateLoginProfile DeleteLoginProfile',
  PermissionsBoundary:'PutUserPermissionsBoundary DeleteUserPermissionsBoundary',
  Policies:'PutUserPolicy DeleteUserPolicy',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-kms-key.html
// https://docs.aws.amazon.com/service-authorization/latest/reference/list_awskeymanagementservice.html
// @implements DI-028
possible('AWS::KMS::Key','kms',{
  'EnableKeyRotation RotationPeriodInDays':'EnableKeyRotation DisableKeyRotation',
});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-kinesisfirehose-deliverystream.html
// https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonkinesisfirehose.html
// @implements DI-028
possible('AWS::KinesisFirehose::DeliveryStream','firehose',{
  DeliveryStreamEncryptionConfigurationInput:'StartDeliveryStreamEncryption StopDeliveryStreamEncryption',
});
// Keep the schema checker and the handler lookup on the same property paths.
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-replicationconfiguration.html
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-annotationtableconfiguration.html
// @implements DI-028
possible('AWS::S3::Bucket','iam',{'ReplicationConfiguration MetadataConfiguration':'PassRole'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-rds-dbinstance.html
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-rds-dbinstance-dbinstancerole.html
// @implements DI-028
possible('AWS::RDS::DBInstance','iam',{'AssociatedRoles CustomIAMInstanceProfile DomainIAMRoleName MonitoringRoleArn':'PassRole GetRole'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-efs-filesystem-replicationdestination.html
// https://docs.aws.amazon.com/efs/latest/ug/API_DestinationToCreate.html
// @implements DI-028
possible('AWS::EFS::FileSystem','iam',{'ReplicationConfiguration':'PassRole'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-sns-topic-loggingconfig.html
// @implements DI-028
possible('AWS::SNS::Topic','iam',{'DeliveryStatusLogging':'PassRole GetRole'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sns-subscription.html
// @implements DI-028
possible('AWS::SNS::Subscription','iam',{'SubscriptionRoleArn':'PassRole GetRole'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-apigatewayv2-integration.html
// @implements DI-028
possible('AWS::ApiGatewayV2::Integration','iam',{'CredentialsArn':'PassRole'});
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-athena-workgroup-workgroupconfiguration.html
// https://docs.aws.amazon.com/athena/latest/APIReference/API_WorkGroupConfigurationUpdates.html
// @implements DI-028
possible('AWS::Athena::WorkGroup','iam',{'WorkGroupConfiguration.ExecutionRole WorkGroupConfigurationUpdates.ExecutionRole':'PassRole'});
// @implements DI-028
for(const [key,paths] of possibleMap)
  propertyMap.set(key,[...propertyMap.get(key)??[],...paths]);

// @implements DI-027
function restoration(props:Doc){
  return Object.keys(props).some(k=>/^(DBSnapshotIdentifier|DBClusterSnapshotIdentifier|SnapshotIdentifier|SourceDB|SourceDb)/.test(k) && props[k]!=null);
}

// @implements DI-028
function collections(input:PermissionInput, path:'Tags'|'Volumes'){
  return [input.before,input.after].map((resource,index)=>{
    const items=resource?.Properties?.[path];
    const stack=index===0?input.env.stacks[input.stack]?.tags:input.tags;
    const entries=new Map<string,unknown>(path==='Tags'?Object.entries(stack??{}):[]);
    if(Array.isArray(items)){
      for(const item of items){
        const key=path==='Tags'?item?.Key:item?.VolumeId;
        if(typeof key!=='string')return;
        entries.set(key,path==='Tags'?item.Value:item.Device);
      }
    }else if(items!=null){
      if(path!=='Tags' || typeof items!=='object')return;
      for(const [key,value] of Object.entries(items))entries.set(key,value);
    }
    return entries;
  });
}

// @implements DI-028
function collectionNeed(input:PermissionInput, path:'Tags'|'Volumes', type:string, operation:string):Necessity {
  const [before,after]=collections(input,path).map(entries=>{
    if(!entries)return;
    const normalized=new Map<string,string>();
    for(const [key,value] of entries){
      const name=templateText(key);
      if(uncertain(key) || normalized.has(name))return;
      normalized.set(name,templateText(value));
    }
    return normalized;
  });
  if(!before || !after)return 'POSSIBLE';
  if(!before.size && !after.size)return 'NOT_REQUIRED';
  if(removal.test(operation) || !removable.has(type+'/'+path))
    for(const key of before.keys())if(!after.has(key))return 'REQUIRED';
  if(removal.test(operation) && path==='Tags')return 'POSSIBLE';
  for(const [key,value] of after){
    const old=before.get(key);
    if(old===undefined ? !removal.test(operation) : old!==value && !uncertain(old) && !uncertain(value))return 'REQUIRED';
  }
  return 'POSSIBLE';
}

// @implements DI-028
function necessity(input: PermissionInput, type: string, action: string, handler:string): Necessity {
  if (input.before?.__implicitRole || input.after?.__implicitRole) return 'POSSIBLE';
  const resources=[handler==='create'?undefined:input.before,handler==='delete'?undefined:input.after];
  const sides=resources.map(resource=>resource?.Properties);
  const key=type+'/'+action;
  const operation=action.split(':')[1];
  const optional=possibleMap.get(key);
  const dependencies=propertyMap.get(key) ?? propertyMap.get(type+'/'+action.split(':')[0]+':*');
  if(!dependencies)return 'POSSIBLE';
  let possible=false;
  const current=(handler==='delete'?input.before:input.after)?.Properties;
  if(type==='AWS::Lambda::Function' && action==='s3:GetObject' && current?.Code?.S3ObjectVersion!=null)return 'POSSIBLE';
  for (const spec of dependencies) {
    if(optional?.includes(spec)){
      if(values(sides,spec).length)possible=true;
      continue;
    }
    const [path, expected] = spec.split('=');
    if(handler==='update' && (path==='Tags' || path==='Volumes')){
      // Each collection operation has exactly one dependency in propertyMap.
      return collectionNeed(input,path,type,operation);
    }
    if(path==='Tags'){
      const stack=handler==='delete'?input.env.stacks[input.stack]?.tags:input.tags;
      if(!Object.keys(stack??{}).length && !Object.keys(current?.Tags??{}).length)continue;
      return handler==='delete' || removal.test(operation)?'POSSIBLE':'REQUIRED';
    }
    const parts=path.split('.');
    const policy=parts[0]==='UpdatePolicy';
    const sources=policy?resources:type==='AWS::Lambda::Function' && action.startsWith('s3:')?[undefined,current]:sides;
    const [before,after]=sources.map(props=>{
      let value=props;
      for(const part of parts){
        if(typeof value==='string' && uncertain(value))return handler==='update'||expected!==undefined?undefined:true;
        value=value?.[part];
      }
      if(value==null)return false;
      if(expected===undefined || String(value)===expected)return true;
      if(expected==='true')return /^true$/i.test(String(value))?true:/^false$/i.test(String(value))?false:undefined;
      return String(value).includes('*')?undefined:false;
    });
    if(before===false && after===false)continue;
    possible=true;
    if(handler==='delete' || (!before && !after))continue;
    if(handler==='create')return removal.test(operation)?'POSSIBLE':'REQUIRED';
    const changed=policy ? !uncertain([input.before?.UpdatePolicy?.[parts[1]],input.after?.UpdatePolicy?.[parts[1]]]) &&
      !isDeepStrictEqual(input.before?.UpdatePolicy?.[parts[1]],input.after?.UpdatePolicy?.[parts[1]])
      : input.fieldChanged?.(parts[0]);
    if(!changed || before===undefined || after===undefined)continue;
    if(removal.test(operation)){
      if(before && !after)return 'REQUIRED';
    }else if(operation.startsWith('Create')){
      if(!before && after)return 'REQUIRED';
    }else if(after || !removable.has(type+'/'+spec) || /^(Get|Describe|List)/.test(operation))return 'REQUIRED';
  }
  return possible ? 'POSSIBLE' : 'NOT_REQUIRED';
}

// CloudFormation resource properties and IAM service principals:
// https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html
// @implements DI-038
export const passTo: Record<string,[string,...string[]]> = {
  'AWS::CloudFormation::Stack': ['cloudformation','RoleARN'],
  'AWS::CodeDeploy::DeploymentGroup': ['codedeploy','ServiceRoleArn'],
  'AWS::Lambda::Function': ['lambda','Role'],
  'AWS::StepFunctions::StateMachine': ['states','RoleArn'],
  'AWS::ECS::TaskDefinition': ['ecs-tasks','ExecutionRoleArn','TaskRoleArn'],
  'AWS::CodeBuild::Project': ['codebuild','ServiceRole','BuildBatchConfig.ServiceRole'],
  'AWS::Events::Rule': ['events','RoleArn','Targets.RoleArn'],
  'AWS::Scheduler::Schedule': ['scheduler','Target.RoleArn'],
  'AWS::Pipes::Pipe': ['pipes','RoleArn'],
};
// @implements DI-028
function values(props: Doc[], path: string): string[] {
  return path.split('.').reduce<any[]>((items, key) => items.flatMap(x => typeof x==='string' && uncertain(x)?[x]:list(x?.[key])),props);
}

// @implements DI-029
export const verifiedTargets=new Set([
  'IAM::Role','IAM::Group','IAM::User','IAM::ManagedPolicy','Lambda::Function','S3::Bucket','SQS::Queue','SNS::Topic',
  'DynamoDB::Table','Logs::LogGroup','SSM::Parameter','StepFunctions::StateMachine','Events::Rule','SecretsManager::Secret',
  'ECS::Cluster','ECS::Service','ECS::TaskDefinition','ElasticLoadBalancingV2::LoadBalancer','ElasticLoadBalancingV2::TargetGroup',
  'ElasticLoadBalancingV2::Listener','KMS::Key','KMS::Alias','CloudWatch::Alarm','CloudFront::Distribution','CloudFront::Function',
  'RDS::DBInstance','RDS::DBCluster','Scheduler::Schedule','AutoScaling::AutoScalingGroup','ECR::Repository','Cognito::UserPool',
  'CodeBuild::Project','Lambda::Alias','Lambda::LayerVersion','DynamoDB::GlobalTable','ApiGateway::RestApi','ApiGatewayV2::Api',
  'EC2::Instance','EC2::SecurityGroup','EC2::Subnet','EC2::VPC'
].map(name=>'AWS::'+name));

// @implements DI-037
function roleBoundarySide(input:PermissionInput,handler:string|undefined,action:string){
  return handler==='create'||['iam:CreateRole','iam:PutRolePermissionsBoundary'].includes(action)?input.after:input.before;
}

// @implements DI-029
function targets(input: PermissionInput, type: string, handler: string, action: string): Target[] {
  const {before,after,env,stack,change} = input;
  const resource = (handler === 'delete' ? before : after) ?? {};
  const props = resource.Properties ?? {};
  const sides = handler === 'update' ? [before?.Properties,after?.Properties] : [props];
  const {partition,account,region} = env;
  if (action === 'iam:PassRole') {
    const mapping = passTo[type];
    if (!mapping) return [{arn:'*'}];
    const [principal,...paths] = mapping;
    const extra = partition === 'aws' ? {'iam:PassedToService': principal + '.amazonaws.com'} : undefined;
    const roles = new Set(paths.flatMap(path => values([props], path)));
    if(!roles.size && type==='AWS::CloudFormation::Stack')return [];
    if (!roles.size && change.type.startsWith('AWS::Serverless::')) {
      roles.add(props.Role ?? resourceIdentity(env,stack,change.logicalId+'Role',{
        Type:'AWS::IAM::Role', Properties:{Path:props.RolePath},
      }).arn);
    }
    if (!roles.size) return [{arn:'*', extra, necessity:'NOT_REQUIRED'}];
    return [...roles].map(arn => ({arn,extra,necessity:handler==='delete'?'POSSIBLE':'REQUIRED'}));
  }
  // @implements DI-029
  // https://docs.aws.amazon.com/autoscaling/application/userguide/application-auto-scaling-target-tracking.html
  if (type === 'AWS::ApplicationAutoScaling::ScalableTarget' &&
      ['cloudwatch:PutMetricAlarm','cloudwatch:DeleteAlarms'].includes(action)) {
    const id = String(props.ResourceId ?? '*');
    const component = id.startsWith('arn:') ? id.split(/[/:]/).at(-1) : id;
    return [{arn:'arn:'+partition+':cloudwatch:'+region+':'+account+':alarm:TargetTracking-'+component+'-*'}];
  }
  if(type==='AWS::Lambda::Function' && /^s3:GetObject(Version)?$/i.test(action)){
    const oldBucket=before?.Properties?.Code?.S3Bucket;
    if(handler==='update' && action==='s3:GetObject' && resource.__localCode && typeof oldBucket==='string' &&
        oldBucket && !uncertain(oldBucket))return [{arn:'arn:'+partition+':s3:::'+oldBucket+'/*'}];
    const {S3Bucket,S3Key}=props.Code??{};
    return [{arn:S3Bucket && S3Key?'arn:'+partition+':s3:::'+S3Bucket+'/'+S3Key:'*'}];
  }
  // https://docs.aws.amazon.com/service-authorization/latest/reference/list_route53.html
  if(type==='AWS::Route53::RecordSet' && action.startsWith('route53:')){
    const zone=props.HostedZoneId;
    return [{arn:zone?'arn:'+partition+':route53:::hostedzone/'+String(zone).replace(/^\/hostedzone\//,''):'*',probe:!!zone}];
  }
  const regional=(service:string,path:string)=>'arn:'+partition+':'+service+':'+region+':'+account+':'+path;
  const known=(v:unknown):v is string=>typeof v==='string' && !!v && !uncertain(v);
  // https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscodedeploy.html
  if(type==='AWS::Lambda::Alias' && action.startsWith('codedeploy:')){
    const policy=resource.UpdatePolicy?.CodeDeployLambdaAliasUpdate;
    if(action==='codedeploy:GetDeploymentConfig'){
      const group=input.deploymentGroups?.[handler==='delete'?'before':'after'].get(policy?.DeploymentGroupName);
      const name=group && group.ApplicationName===policy?.ApplicationName?group.DeploymentConfigName:undefined;
      return [{arn:known(name)?regional('codedeploy','deploymentconfig:'+name):'*'}];
    }
    if(/^codedeploy:(CreateDeployment|GetDeployment|GetDeploymentGroup)$/.test(action) &&
        known(policy?.ApplicationName) && known(policy?.DeploymentGroupName))
      return [{arn:regional('codedeploy','deploymentgroup:'+policy.ApplicationName+'/'+policy.DeploymentGroupName)}];
    return [{arn:'*'}];
  }
  // https://docs.aws.amazon.com/service-authorization/latest/reference/list_lambda.html
  if(type==='AWS::Lambda::Version' && action.startsWith('lambda:')){
    const fn=props.FunctionName;
    if(!known(fn))return [{arn:'*'}];
    const base=fn.startsWith('arn:')?fn:regional('lambda','function:'+fn);
    if(/^lambda:(PublishVersion|ListVersionsByFunction)$/.test(action))return [{arn:base}];
    if(/^lambda:(GetFunction|GetFunctionConfiguration|DeleteFunction|GetPolicy|(?:Get|Put)RuntimeManagementConfig|(?:Get|Put)FunctionScalingConfig|(?:Get|Put|Delete)ProvisionedConcurrencyConfig)$/.test(action))
      return [{arn:base+':'+unresolved}];
    return [{arn:'*'}];
  }
  // https://docs.aws.amazon.com/service-authorization/latest/reference/list_application-signals.html
  // https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncloudwatch.html
  if(type==='AWS::ApplicationSignals::ServiceLevelObjective' || type==='AWS::CloudWatch::Dashboard'){
    const dashboard=type==='AWS::CloudWatch::Dashboard';
    const scoped=dashboard ? /^cloudwatch:(GetDashboard|PutDashboard|DeleteDashboards)$/.test(action)
      : /^application-signals:((Get|Update|Delete)ServiceLevelObjective|BatchUpdateExclusionWindows)$/.test(action);
    if(!scoped)return [{arn:'*'}];
    const id=handler!=='create' && env.stacks[stack]?.resources?.find(r=>r.logical_id===change.logicalId)?.physical_id;
    if(id && id.startsWith('arn:'))return [{arn:id}];
    const name=dashboard?props.DashboardName:props.Name;
    return [{arn:!known(name)?'*':dashboard?'arn:'+partition+':cloudwatch::'+account+':dashboard/'+name:
      regional('application-signals','slo/'+name)}];
  }
  const arn = resourceIdentity(env, stack, change.logicalId, {...resource,Type:type}, [handler==='create'?'create':'none']).arn;
  if(arn.startsWith('arn:') && arn.split(':')[2]!==action.split(':')[0].toLowerCase())return [{arn:'*'}];
  const extra: Record<string,string> = {};
  // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-resource-tags.html
  const schema=env.schemas[type];
  const path=schema?.tagging?.tagProperty;
  const tagProperty=handler==='create'||!schema||schema.tagging?.taggable===false?undefined:
    path==null?'Tags':/^\/properties\/([^/]+)$/.exec(path)?.[1];
  if(tagProperty){
    const tags=before?.Properties?.[tagProperty];
    if(tags==null || typeof tags==='object'){
      const merged=new Map(Object.entries(env.stacks[stack]?.tags??{}));
      if(Array.isArray(tags)){
        for(const tag of tags){
          if(typeof tag?.Key!=='string' || uncertain(tag.Key)){merged.clear();break;}
          merged.set(tag.Key,tag.Value);
        }
      }else if(tags)for(const [key,value] of Object.entries(tags))merged.set(key,value as string);
      for(const [key,value] of merged)if(typeof value==='string' && !uncertain(key) && !uncertain(value))
        extra['aws:ResourceTag/'+key]=value;
    }
  }
  if(type==='AWS::CloudFormation::Stack' && action.startsWith('cloudformation:')){
    const id=env.stacks[stack]?.resources.find(r=>r.logical_id===change.logicalId)?.physical_id;
    // https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscloudformation.html
    const generated=unresolved+'\u0001';
    const parent=stackPrefix(env,stack);
    const arn=handler!=='create' && id?.startsWith('arn:')?id:
      'arn:'+partition+':cloudformation:'+region+':'+account+':stack/'+parent+'-'+change.logicalId+'-'+generated+'/'+generated;
    return [{arn,extra,tagProperty,own:true,necessity:'REQUIRED'}];
  }
  // https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html
  if(type==='AWS::EC2::Instance' && ['ec2:RunInstances','ec2:AttachVolume','ec2:DetachVolume','ec2:ModifyInstanceAttribute','ec2:ModifyInstancePlacement'].includes(action)){
    const related=new Set<string>();
    const add=(kind:string,id?:unknown)=>{
      const value=typeof id==='string' && id && !uncertain(id)?id:'*';
      related.add('arn:'+partition+':ec2:'+region+':'+(kind==='image'?'':account)+':'+kind+'/'+value);
    };
    if(action==='ec2:RunInstances'){
      add('subnet',props.SubnetId);
      add('image',props.ImageId);
      const groups=list(props.SecurityGroupIds);
      if(!groups.length)add('security-group');
      for(const group of groups)add('security-group',group);
      add('network-interface');
      add('volume');
      if(props.KeyName!=null)add('key-pair',props.KeyName);
      if(props.LaunchTemplate!=null)add('launch-template',props.LaunchTemplate.LaunchTemplateId);
      if(['PlacementGroupName','HostId','HostResourceGroupArn','LicenseSpecifications','LaunchTemplate','ElasticInferenceAccelerators','ElasticGpuSpecifications'].some(k=>props[k]!=null)
          || values([props],'BlockDeviceMappings.Ebs.SnapshotId').length)related.add('*');
    }else if(action==='ec2:ModifyInstanceAttribute'){
      if(handler==='update' && sides.some(p=>p?.SecurityGroupIds!=null) && input.fieldChanged?.('SecurityGroupIds')!==false){
        const groups=list(props.SecurityGroupIds);
        if(!groups.length)add('security-group');
        for(const group of groups)add('security-group',group);
      }
    }else if(action==='ec2:ModifyInstancePlacement'){
      if(handler==='update' && ['PlacementGroupName','HostId'].some(k=>sides.some(p=>p?.[k]!=null) && input.fieldChanged?.(k)!==false))related.add('*');
    }else{
      const volumes=list<Doc>((action==='ec2:DetachVolume'?before:after)?.Properties?.Volumes??props.Volumes);
      if(!volumes.length)add('volume');
      for(const volume of volumes)add('volume',volume?.VolumeId);
    }
    return [{arn,extra},...[...related].map(arn=>({arn}))];
  }
  if (type === 'AWS::IAM::Role' && action.startsWith('iam:')) {
    const boundary=roleBoundarySide(input,handler,action)?.Properties?.PermissionsBoundary;
    if (typeof boundary==='string') extra['iam:PermissionsBoundary'] = boundary;
  }
  // @implements DI-030
  // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#ck_PolicyARN
  const assignment = /^iam:(Attach|Detach|Put|Delete)(Role|User|Group)Policy$/.exec(action);
  if (assignment && type.startsWith('AWS::IAM::')) {
    const [,verb,entity] = assignment;
    const managed = verb === 'Attach' || verb === 'Detach';
    if (type.endsWith('Policy')) {
      const recipients=(side:Doc|undefined)=>[...values([side?.Properties],entity+'s'),...values([side?.Properties],entity+'Name')];
      const remove=verb==='Detach'||verb==='Delete';
      const names=new Set(recipients(handler==='update' && remove?before:resource));
      const renamed=verb==='Delete' && before?.Properties?.PolicyName!==after?.Properties?.PolicyName;
      if(handler==='update' && verb!=='Put' && !renamed){
        const field=props[entity+'s']!=null?entity+'s':entity+'Name';
        for(const name of recipients(remove?after:before)){
          if(!uncertain(name) || input.fieldChanged?.(field)===false)names.delete(name);
        }
      }
      if (managed) extra['iam:PolicyARN'] = arn;
      return [...names].map(name => ({
        arn: name.startsWith('arn:') ? name : (entity === 'Role' && (input.localRoles?.get(name) ?? env.roles[name]?.arn)) ||
          'arn:'+partition+':iam::'+account+':'+entity.toLowerCase()+'/'+name,
        extra, necessity:handler==='update' && uncertain(name)?'POSSIBLE':'REQUIRED',
      }));
    }
    if (type === 'AWS::IAM::'+entity) {
      const policies = new Set(values(sides,'ManagedPolicyArns'));
      if(managed && handler==='update'){
        const opposite=verb==='Attach'?before:after;
        for(const existing of values([opposite?.Properties],'ManagedPolicyArns')){
          if(!uncertain(existing) || input.fieldChanged?.('ManagedPolicyArns')===false)policies.delete(existing);
        }
        if(!policies.size)return [];
      }
      if (managed && policies.size) return [...policies].map(id => ({
        arn,extra:{...extra,'iam:PolicyARN':id},necessity:handler==='update' && uncertain(id)?'POSSIBLE':'REQUIRED',
      }));
      return [{arn,extra}];
    }
  }
  const own={arn,extra,tagProperty,own:true,probe:printable(arn)!=='*'};
  // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-dynamodb-globaltable.html
  if(type==='AWS::DynamoDB::GlobalTable' && action.startsWith('dynamodb:')){
    const unresolved={arn:'*',extra:{'aws:RequestedRegion':'*'}};
    if(/^dynamodb:(Create|Delete)GlobalTableWitness$/.test(action) && sides.some(p=>p?.GlobalTableWitnesses!=null))
      return [unresolved];
    const regions=new Set([region]);
    for(const side of sides){
      for(const replica of list<Doc>(side?.Replicas)){
        const r=replica?.Region;
        regions.add(typeof r==='string' && r && !uncertain(r)?r:'*');
      }
    }
    return [...regions].map(r=>r==='*'?unresolved:{
      ...own,arn:arn.replace(/^arn:([^:]+):dynamodb:[^:]*:/,(_,part)=>'arn:'+part+':dynamodb:'+r+':'),
      extra:{...extra,'aws:RequestedRegion':r}
    });
  }
  // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-secretsmanager-secret.html
  if(type==='AWS::SecretsManager::Secret' && /^secretsmanager:(ReplicateSecretToRegions|RemoveRegionsFromReplication)$/.test(action)
     && sides.some(p=>p?.ReplicaRegions!=null))return [own,{arn:'*'}];
  // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-rds-dbinstance.html
  // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-rds-dbcluster.html
  if(type==='AWS::RDS::DBInstance' && action==='rds:StartDBInstanceAutomatedBackupsReplication'
     && sides.some(p=>p?.AutomaticBackupReplicationRegion!=null))return [own,{arn:'*'}];
  if((type==='AWS::RDS::DBInstance'||type==='AWS::RDS::DBCluster') &&
     /^rds:(RestoreDBInstanceFromDBSnapshot|RestoreDBInstanceToPointInTime|CreateDBInstanceReadReplica|RestoreDBClusterFromSnapshot|RestoreDBClusterToPointInTime)$/.test(action) &&
     restoration(props))
    return [own,{arn:'*'}];
  // https://docs.aws.amazon.com/service-authorization/latest/reference/list_lambda.html
  if(type==='AWS::Lambda::Alias' && /^lambda:(Create|Get|Update|Delete)Alias$/.test(action)){
    const fn=props.FunctionName;
    return [{arn:fn?.startsWith('arn:')?fn:fn?regional('lambda','function:'+fn):'*'}];
  }
  if(type==='AWS::Lambda::LayerVersion' && action==='lambda:PublishLayerVersion')
    return [{arn:props.LayerName?regional('lambda','layer:'+props.LayerName):'*'}];
  // https://docs.aws.amazon.com/service-authorization/latest/reference/list_kms.html
  if(type==='AWS::KMS::Alias' && /^kms:(Create|Update|Delete)Alias$/.test(action)){
    const keys=new Set(sides.map(p=>p?.TargetKeyId).map(id=>id?.startsWith('arn:')?id:id?regional('kms','key/'+id):'*'));
    return [own,...[...keys].map(arn=>({arn}))];
  }
  // https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html
  if((type==='AWS::EC2::Subnet' && action==='ec2:CreateSubnet') ||
     (type==='AWS::EC2::SecurityGroup' && action==='ec2:CreateSecurityGroup'))
    return [own,{arn:props.VpcId?regional('ec2','vpc/'+props.VpcId):'*'}];
  // https://docs.aws.amazon.com/service-authorization/latest/reference/list_elb-v2.html
  if(type==='AWS::ElasticLoadBalancingV2::Listener' && action==='elasticloadbalancing:CreateListener')
    return [{arn:props.LoadBalancerArn??'*'}];
  // https://docs.aws.amazon.com/service-authorization/latest/reference/list_apigateway.html
  // https://docs.aws.amazon.com/service-authorization/latest/reference/list_apigatewayv2.html
  if(handler==='create' && action==='apigateway:POST' && (type==='AWS::ApiGateway::RestApi'||type==='AWS::ApiGatewayV2::Api'))
    return [{arn:'arn:'+partition+':apigateway:'+region+'::/'+(type==='AWS::ApiGateway::RestApi'?'restapis':'apis')}];
  // https://docs.aws.amazon.com/service-authorization/latest/reference/list_rds.html
  if((type==='AWS::RDS::DBInstance'||type==='AWS::RDS::DBCluster') && /^rds:(Create|Modify)DB(Instance|Cluster)$/.test(action)){
    const related:Target[]=[];
    const add=(kind:string,id:unknown)=>{
      if(typeof id==='string' && id)related.push({arn:regional('rds',kind+':'+id.toLowerCase())});
    };
    add('subgrp',props.DBSubnetGroupName);
    add('og',props.OptionGroupName);
    if(type==='AWS::RDS::DBInstance'){
      if(action!=='rds:CreateDBCluster')add('pg',props.DBParameterGroupName);
      if(action==='rds:CreateDBInstance')add('cluster',props.DBClusterIdentifier);
    }else{
      if(action==='rds:CreateDBCluster' && props.ReplicationSourceIdentifier!=null)related.push({arn:'*'});
      if(action==='rds:CreateDBCluster'||action==='rds:ModifyDBCluster')add('cluster-pg',props.DBClusterParameterGroupName);
      if(action==='rds:ModifyDBCluster')add('pg',props.DBInstanceParameterGroupName);
    }
    return [own,...related];
  }
  return own.probe && !verifiedTargets.has(type)?[own,{arn:'*'}]:[own];
}

// @implements DI-037
export const endpoints=new Map<string,string|null>([
  // https://docs.aws.amazon.com/general/latest/gr/notifications.html
  ['notifications-contacts','us-east-1'],['notifications','regional'],
  ['iam','us-east-1'], // https://docs.aws.amazon.com/general/latest/gr/iam-service.html
  ['cloudfront','us-east-1'], // https://docs.aws.amazon.com/general/latest/gr/cf_region.html
  ['route53','us-east-1'], // https://docs.aws.amazon.com/general/latest/gr/r53.html
  ['organizations','us-east-1'], // https://docs.aws.amazon.com/general/latest/gr/ao.html
  ['globalaccelerator','us-west-2'], // https://docs.aws.amazon.com/general/latest/gr/global_accelerator.html
  // https://docs.aws.amazon.com/general/latest/gr/arc.html
  ['route53-recovery-control-config','us-west-2'],['route53-recovery-readiness','us-west-2'],
  ['networkmanager','us-west-2'], // https://docs.aws.amazon.com/general/latest/gr/network_manager.html
  ['billingconductor','us-east-1'], // https://docs.aws.amazon.com/general/latest/gr/billingconductor.html
  // https://docs.aws.amazon.com/general/latest/gr/billing.html
  ['ce','us-east-1'],['budgets','us-east-1'],['bcm-data-exports','us-east-1'],
  // No unique request region established for these operations.
  ['shield',null],['chatbot',null],['support',null],['supportapp',null],['supportauthz',null],
  ['billing',null],['cur',null],['invoicing',null],['payments',null],['bcm-dashboards',null],
  ['bcm-pricing-calculator',null],['ecr-public',null],['health-agent',null],['account-access',null],
  ['route53globalresolver',null],['aws-marketplace',null],['pricingplanmanager',null],['noservice',null],
]);

// @implements DI-037
function context(input: PermissionInput, principal: string, action: string, target: Target): Request['ContextEntries'] {
  const {partition, region, account} = input.env;
  const endpoint=endpoints.get(action.split(':')[0].toLowerCase());
  const requested=endpoint===undefined||endpoint==='regional'?region:partition==='aws'?endpoint:undefined;
  const fields = {
    'aws:PrincipalArn':principal, 'aws:PrincipalAccount':account,
    'aws:RequestedRegion':requested, ...target.extra,
  };
  return Object.entries(fields).flatMap(([key,value]) => typeof value==='string' && value && !value.includes('*')
    ? [{ContextKeyName:key, ContextKeyType:'string' as const, ContextKeyValues:[value]}] : []);
}

// @implements DI-031
const probePolicy = JSON.stringify({
  Version:'2012-10-17', Statement:[{Effect:'Allow',Action:'*',Resource:'*'}],
});

// @implements DI-036
async function evaluate(simulate: Simulate, request: Request) {
  try {
    const response = await simulate(request);
    const result = response?.EvaluationResults?.[0];
    const missing = new Set(result?.MissingContextValues);
    const matches:unknown[]=Array.isArray(result?.MatchedStatements)?[...result.MatchedStatements]:[];
    for (const specific of result?.ResourceSpecificResults ?? []) {
      if(Array.isArray(specific.MatchedStatements))matches.push(...specific.MatchedStatements);
      for (const key of specific.MissingContextValues ?? []) missing.add(key);
    }
    return {decision:String(result?.EvalDecision ?? 'NoResult'), missing:[...missing],matches};
  } catch (error) {
    if (error instanceof Error && ['InvalidInput','InvalidInputException','NotRecorded'].includes(error.name)) {
      return {decision:error.name.replace(/Exception$/, ''),missing:[]};
    }
    throw error;
  }
}

// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_aws-services-that-work-with-iam.html
// @implements DI-046
const identityOnly=new Set(['iam','ec2','rds','cloudwatch','states','ecs','elasticloadbalancing',
  'route53','cloudfront','cognito-idp','scheduler','autoscaling','apigateway']);

// @implements DI-046
function prefixesOverlap(left:string,right:string){
  const dynamic=/[?*]|\$\{/;
  const a=left.split(dynamic,1)[0],b=right.split(dynamic,1)[0];
  return a.startsWith(b)||b.startsWith(a);
}

// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html
// @implements DI-046
function completeArn(value:string){
  if(!value.startsWith('arn:'))return value;
  const fields=value.split(':',6).length;
  return value+':*'.repeat(6-fields);
}

// Each cell says whether the two prefixes accept a common string.
// A star can consume nothing, or absorb the character matched by the other side.
// @implements DI-046
export function resourcePatternsOverlap(left:string,right:string):boolean {
  const normalize=(s:string)=>completeArn(s.replace(/\$\{[^}]*\}/g,'*').replace(/\*+/g,'*'));
  // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html
  const arn=/^(arn):([^:*?]+):([^:*?]+):([^:]*):(\d{12}|\*|):(.*)$/;
  const first=normalize(left),second=normalize(right);
  if(first==='*'||second==='*')return true;
  const l=arn.exec(first),r=arn.exec(second);
  const pairs=l&&r ? l.slice(1).map((part,i)=>[part,r[i+1]]) : [[first,second]];
  return pairs.every(([a,b])=>{
    if(a===b||a==='*'||b==='*')return true;
    if(!prefixesOverlap(a,b))return false;
    const row=new Uint8Array(b.length+1);
    row[0]=1;
    if(b[0]==='*')row[1]=1;
    for(let i=0;i<a.length;i++){
      const x=a[i];
      let diagonal=row[0];
      if(x!=='*')row[0]=0;
      for(let j=1;j<=b.length;j++){
        const above=row[j], y=b[j-1];
        row[j]=x==='*'||y==='*' ? above|row[j-1] : x===y||x==='?'||y==='?' ? diagonal : 0;
        diagonal=above;
      }
    }
    return row[b.length]===1;
  });
}

// @implements DI-046
function partialAction(statement:Doc,action:string,allowed:boolean){
  if(statement.Effect==='Allow' && (statement.NotAction!=null)!==allowed)return false;
  const [service,name]=action.toLowerCase().split(':');
  const patterns=list<string>(statement.Action??statement.NotAction);
  if(patterns.some(p=>iamPattern(p,action,'i')))return false;
  return patterns.some(p=>{
    const [scope,pattern]=p.toLowerCase().split(':');
    if(scope!==service||!pattern)return false;
    return prefixesOverlap(name,pattern);
  });
}

// @implements DI-045
async function uncertainContext(input:PermissionInput,identity:Policies,request:Request,row:Finding,
    target:Target,reported:string[],allowed:boolean){
  if(!identity.contextKeys.size)return;
  const action=row.action!;
  const known=new Set(request.ContextEntries?.map(e=>e.ContextKeyName!.toLowerCase()));
  const absent=(key:string)=>{
    if(key==='iam:permissionsboundary'&&row.type==='AWS::IAM::Role'&&action.startsWith('iam:')){
      const side=roleBoundarySide(input,row.handler,action);
      return !!side&&side.Properties?.PermissionsBoundary==null;
    }
    if(!key.startsWith('aws:resourcetag/')||key.startsWith('aws:resourcetag/aws:')||
        !input.before||!target.tagProperty)return false;
    const tags=input.before.Properties?.[target.tagProperty];
    if(uncertain(tags)||uncertain(input.env.stacks[input.stack]?.tags))return false;
    if(tags&&typeof tags!=='object'||Array.isArray(tags)&&tags.some(t=>typeof t?.Key!=='string'))return false;
    return !Object.keys(target.extra!).some(k=>k.toLowerCase()===key);
  };
  const missing=new Map<string,string>();
  const spelling=new Map(reported.map(key=>[key.toLowerCase(),key]));
  const affected=new Set<Doc>();
  for(const [statement,keys] of identity.contextKeys){
    if(!applies(statement,action))continue;
    for(const key of keys){
      const lower=key.toLowerCase();
      if(known.has(lower)||absent(lower))continue;
      if(!missing.has(lower))missing.set(lower,spelling.get(lower)??key);
      affected.add(statement);
    }
  }
  if(!missing.size)return;
  const keys=[...missing.values()];
  // Test the least favorable case for a grant and the most favorable case for a denial.
  const variable=/\$\{[^*?$}]/;
  const reduce=(docs:string[])=>docs.flatMap(raw=>{
    const doc=identity.sources.get(raw);
    if(!doc)return [raw];
    const Statement=doc.Statement.flatMap((s:Doc)=>{
      if(!affected.has(s))return [s];
      if((s.Effect==='Allow')===allowed)return [];
      const relaxed={...s};
      delete relaxed.Condition;
      if(list<string>(s.Resource).some(r=>variable.test(r)))relaxed.Resource='*';
      if(s.NotResource!=null){
        const exclusions=list<string>(s.NotResource).filter(r=>!variable.test(r));
        if(exclusions.length)relaxed.NotResource=exclusions;
        else {
          delete relaxed.NotResource;
          relaxed.Resource='*';
        }
      }
      return [relaxed];
    });
    return Statement.length?[JSON.stringify({...doc,Statement})]:[];
  });
  const policies=reduce(request.PolicyInputList!);
  const boundary=request.PermissionsBoundaryPolicyInputList?.length?reduce(request.PermissionsBoundaryPolicyInputList):undefined;
  if(!policies.length||boundary?.length===0)return allowed?{keys,affected}:undefined;
  const retry={...request,PolicyInputList:policies,PermissionsBoundaryPolicyInputList:boundary};
  const {decision}=await evaluate(input.simulate,retry);
  if((decision==='allowed')!==allowed||!['allowed','implicitDeny','explicitDeny'].includes(decision))return {keys,affected};
}

// @implements DI-035
type Policies = Extract<ReturnType<typeof policies>, {arn:string}>;

// Resolve simulator positions against the exact single-line JSON sent to IAM.
// @implements DI-086
function denialSources(identity:Policies,action:string,matches:unknown[]){
  const candidates=identity.statements.filter(s=>s.Effect==='Deny'&&applies(s,action));
  const fallback={statements:candidates,ambiguous:candidates.length>1};
  if(!fallback.ambiguous||!matches.length)return fallback;
  const found=new Set<Doc>();
  for(const match of matches){
    if(!isObject(match))return fallback;
    const source=identity.byId.get(match.SourcePolicyId);
    if(!source)return fallback;
    const possible=source.statements.filter(s=>candidates.includes(s));
    if(possible.length===1){found.add(possible[0]);continue;}
    const pos=match.StartPosition;
    if(pos?.Line!==1||!Number.isInteger(pos.Column))return fallback;
    let offset=source.encoded.indexOf('"Statement":[')+'"Statement":['.length;
    const statement=source.statements.find(s=>{
      const start=offset;
      offset+=JSON.stringify(s).length+1;
      return pos.Column===start;
    });
    if(!statement||!possible.includes(statement))return fallback;
    found.add(statement);
  }
  return {statements:[...found],ambiguous:false};
}

// @implements DI-031
const probeValues=['x','x/x','x/x/x','x:x','x/x:x'];
// @implements DI-031
const emptyRegion=new Set(['iam','cloudfront','billing','s3','coda','compute-optimizer','route53-recovery-control','sso']);
// @implements DI-031
const emptyAccount=new Set(['s3','apigateway','ec2','iq-permission']);
// @implements DI-031
const trailingOnly=new Set(['elasticloadbalancing','route53-recovery-control','apigateway','kafka','wisdom','wafv2','apprunner','sso','vpc-lattice']);
// @implements DI-031
const serviceValues=new Map([
  ['wafv2',['webacl/x/x']],
  ['elasticloadbalancing',['app/x/x','net/x/x']],
  ['route53-recovery-control',['x/routingcontrol/x','x/safetyrule/x','routingcontrol/x','safetyrule/x']],
  ['apigateway',['restapis/x/stages/x','x/stages/x','stages/x']],
]);

// A wildcard may start partway through a literal segment, e.g. loadbalancer/ap*.
// @implements DI-031
export function probePaths(service:string,path:string){
  const star=path.indexOf('*');
  if(star<0)return [path];
  // Reusing one value for interior wildcards can miss applicable resource shapes.
  if(star!==path.length-1 && trailingOnly.has(service))return;
  const values=serviceValues.get(service);
  const candidates=probeValues.map(x=>path.replaceAll('*',x));
  if(values){
    const partial=path.slice(path.lastIndexOf('/',star)+1,star);
    for(const value of values){
      candidates.push(path.replaceAll('*',value));
      if(partial && value.startsWith(partial))candidates.push(path.replaceAll('*',value.slice(partial.length)));
    }
  }
  return candidates;
}

// @implements DI-046 DI-031
export function probeTargets(env:Pick<PermissionInput['env'],'region'|'account'>,action:string,pattern:string){
  const arn=completeArn(pattern.replace(/\$\{[^}]*\}/g,'*').replaceAll('?','*'));
  const parts=/^arn:([^:*]+):([^:*]+):([^:]*):([^:]*):(.+)$/.exec(arn);
  if(!parts)return;
  const [,partition,service,region,account,path]=parts;
  if(service.toLowerCase()===action.split(':')[0].toLowerCase() ||
      path.split(/[/:]/,1)[0].includes('*'))return;
  const paths=probePaths(service,path);
  if(!paths)return;
  const regions=region==='*'?(emptyRegion.has(service)?[env.region,'']:[env.region]):[region];
  const accounts=account==='*'?(emptyAccount.has(service)?[env.account,'']:[env.account]):[account];
  const candidates=[];
  for(const r of regions)for(const a of accounts){
    const prefix=['arn',partition,service,r,a].join(':')+':';
    if(prefix.includes('*'))return;
    for(const candidate of paths)candidates.push(prefix+candidate);
  }
  return candidates;
}

// @implements DI-047
async function scopedStatements(input:PermissionInput,statements:Doc[],action:string,scope:string){
  const checks=statements.filter(s=>applies(s,action)).map(async s=>{
    const patterns=list<string>(s.Effect==='Deny'?s.Resource:s.NotResource)
      .filter(r=>(s.Effect!=='Deny'||r!=='*')&&resourcePatternsOverlap(scope,r));
    if(!patterns.length)return;
    if(scope!=='*')return s;
    const candidates=new Set<string>();
    for(const pattern of patterns){
      const arns=probeTargets(input.env,action,pattern);
      if(!arns)return s;
      for(const arn of arns)candidates.add(arn);
    }
    const excluded=await Promise.all([...candidates].map(arn=>evaluate(input.simulate,{
      PolicyInputList:[probePolicy],ActionNames:[action],ResourceArns:[arn],
    }).then(r=>r.decision==='implicitDeny',()=>false)));
    return excluded.every(Boolean)?undefined:s;
  });
  return (await Promise.all(checks)).filter((s):s is Doc=>s!==undefined);
}

// @implements DI-046 DI-045 DI-043 DI-033 DI-032
async function judge(input: PermissionInput, identity: Policies, row: Finding, target: Target, creatingOwn:boolean): Promise<Finding> {
  const action = row.action!;
  const need = row.necessity!;
  let resource = printable(target.arn);
  let simulated = intactPattern(target.arn).replace(unknown,'*');
  let note = '';
  if (target.probe) {
    const probe = await evaluate(input.simulate, {
      PolicyInputList:[probePolicy], ActionNames:[action], ResourceArns:[simulated],
    });
    if (['implicitDeny','explicitDeny','InvalidInput'].includes(probe.decision)) {
      resource = simulated = '*';
      note = ' Used * because the action did not apply to the resource ARN.';
    } else if (probe.decision !== 'allowed') {
      return {...row, resource, decision:probe.decision, severity:'warning',message:'No applicability result for '+action+'.'};
    }
  }
  let entries=context(input,identity.arn,action,target);
  if(resource==='*')entries=entries?.filter(e=>!e.ContextKeyName?.toLowerCase().startsWith('aws:resourcetag/'));
  const request={...identity.data,ActionNames:[action],ResourceArns:[simulated],ContextEntries:entries};
  const {decision,missing,matches}=await evaluate(input.simulate,request);
  const finding: Finding = {...row,resource,decision,message:action+' for '+identity.arn+': '+decision+'.'};
  const causes=new Set<Doc>();
  let ambiguous=false;
  if(decision==='explicitDeny'){
    const denial=denialSources(identity,action,matches!);
    ambiguous=denial.ambiguous;
    for(const s of denial.statements)causes.add(s);
  }
  const warn = (reason: string) => {
    finding.severity = 'warning';
    finding.message += ' '+reason;
  };
  const wildcard = (row.type==='AWS::Logs::LogGroup'?resource.replace(/:\*$/,''):resource).includes('*');
  const denied = decision === 'explicitDeny' || decision === 'implicitDeny';
  if (denied && need === 'NOT_REQUIRED') {
    finding.message += ' The associated property is absent.';
  } else if (!denied && decision !== 'allowed') {
    warn(decision === 'InvalidInput' && identity.affected.length
      ? 'The policy contains substitutions for unresolved values. Retry with a known ARN.'
      : 'No conclusive simulation result.');
  } else {
    const allowed=decision==='allowed';
    const contextIssue=await uncertainContext(input,identity,request,row,target,missing,allowed);
    if(contextIssue){
      const {keys,affected}=contextIssue;
      for(const s of affected)causes.add(s);
      finding.missingContextValues=keys;
      warn('Missing context: '+keys.join(', ')+'.');
    }
    if(/[?*]/.test(action)){
      const partial=identity.statements.filter(s=>partialAction(s,action,allowed));
      for(const s of partial)causes.add(s);
      if(partial.length)warn('A policy action overlaps only part of the requested wildcard.');
    }
    if (denied) {
      if (identity.affected.some(s => applies(s,action))) warn('Substituted unresolved policy values may affect the denial.');
      if (wildcard) warn('The denial may depend on an unresolved target.');
      if (need === 'POSSIBLE' && row.handler) warn('The handler may need this action.');
      // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
      if(decision==='implicitDeny' && !creatingOwn &&
         !(row.type==='AWS::CloudFormation::Stack' && /^cloudformation:(Update|Delete)Stack$/.test(action)) && !identityOnly.has(action.split(':')[0].toLowerCase()))
        warn('A resource policy may allow this action.');
      if (finding.severity === 'none') finding.severity = need==='POSSIBLE'?'warning':'error';
    } else if (wildcard) {
      const scope=resource==='*'&&target.automatic?'arn:'+input.env.partition+':'+action.split(':')[0]+':*':resource;
      const scoped=await scopedStatements(input,identity.statements,action,scope);
      for(const s of scoped)causes.add(s);
      if(scoped.length)warn('A scoped denial or NotResource may exclude the actual target.');
    }
  }
  if (!row.handler && need === 'POSSIBLE' && finding.severity==='warning')
    finding.message+=' The workload can still run, but '+(action.startsWith('logs:')?'logs':'traces')+' may be lost.';
  if(causes.size){
    finding.policies=[...causes].map(s=>identity.refs.get(s)!);
    const [first]=finding.policies;
    if(!ambiguous)finding.message+=' '+(first.boundary?'Boundary policy ':'Policy ')+first.policy+', statement '+first.statement+'.';
  }
  finding.message += note;
  return finding;
}

// S3 server access log operation, not an IAM action.
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/LogFormat.html
// @implements DI-027
export function handlerAction(action:string){
  if(action===''||action==='s3:REST.PUT.OBJECT')return 'excluded';
  return /^[a-z0-9-]+:[a-z0-9*?-]+$/i.test(action)?'valid':'unknown';
}

// @implements DI-027
export async function permissions(input: PermissionInput): Promise<Finding[]> {
  const {logicalId,type,change,handlers} = input.change;
  if (change === 'none' || change === 'invalid' || !handlers.length) return [];
  const base: Finding = {logicalId,type,change,check:'permission',severity:'none',message:''};
  const identity = policies(input);
  if (identity.issue !== undefined) return [{...base,severity:'warning',message:identity.issue}];
  const transformed = type === 'AWS::Serverless::Function' ? 'AWS::Lambda::Function' :
    type === 'AWS::Serverless::StateMachine' ? 'AWS::StepFunctions::StateMachine' : type;
  const results: (Finding | Promise<Finding>)[] = [];
  for (const handler of handlers) {
    if (handler === 'read') continue;
    const custom = type.startsWith('Custom::') || type === 'AWS::CloudFormation::CustomResource';
    const schema = input.env.schemas[transformed];
    const actions: string[] = custom ? ['lambda:InvokeFunction'] : schema?.handlers?.[handler]?.permissions;
    if (!actions?.length) {
      results.push({...base, handler, check:'schema',severity:'warning',
        message:schema ? 'Missing handler permissions for '+transformed+' '+handler : 'Missing schema for '+transformed});
      continue;
    }
    const valid:string[]=[];
    for(const action of new Set(actions.map(action=>handlerAliases.get(action)??action))){
      const kind=handlerAction(action);
      if(kind==='valid')valid.push(action);
      if(kind==='unknown')results.push({...base,handler,check:'schema',severity:'warning',
        message:'Unrecognized handler action, not checked: '+action});
    }
    const name=transformed.split('::').at(-1)!.toLowerCase();
    const matches=(verb:string)=>valid.filter(a=>a.split(':')[1].toLowerCase()===verb+name);
    let primary=handler==='create'?matches('create'):handler==='delete'?matches('delete'):[];
    if(handler==='create' && !primary.length)primary=matches('put');
    if(handler==='create' && primary.length){
      const props=input.after?.Properties??{};
      if((transformed==='AWS::DynamoDB::Table' && props.ImportSourceSpecification!=null) ||
         (['AWS::RDS::DBInstance','AWS::RDS::DBCluster'].includes(transformed) && (restoration(props)||props.ReplicationSourceIdentifier!=null)))primary=[];
    }
    const tagging=schema?.tagging;
    let equalTags=false;
    if(handler==='update' && tagging?.permissions?.length &&
        (tagging.tagProperty==null || tagging.tagProperty==='/properties/Tags')){
      const [old,next]=collections(input,'Tags');
      equalTags=!!old && !!next && isDeepStrictEqual(old,next) &&
        [...next].every(([k,v])=>typeof v==='string' && !uncertain(k) && !uncertain(v));
    }
    for (const action of valid) {
      if(equalTags && /:(?:Un)?Tag/i.test(action) && tagging.permissions.includes(action))continue;
      const token = (handler === 'delete' ? input.before : input.after)?.Properties?.ServiceToken;
      if (custom && !/^arn:[^:]+:lambda:[^:]+:[^:]+:function:/.test(token ?? '')) {
        results.push({...base,handler,check:'template',severity:'warning',message:'Unsupported custom resource service token.'});
        continue;
      }
      const checks: Target[] = custom ? [{arn:token,necessity:'REQUIRED'}] : targets(input,transformed,handler,action);
      if(checks.length && identity.regional.length){
        const service=action.split(':')[0].toLowerCase();
        if(!endpoints.has(service)&&identity.regional.some(s=>applies(s,action)))input.regions?.add(service);
      }
      const mainAction=primary.length===1 && primary[0]===action;
      let fallback:Necessity|undefined;
      for (const target of checks) {
        const need = target.necessity ?? (fallback ??= mainAction?'REQUIRED':necessity(input,transformed,action,handler));
        const dependency = {REQUIRED:'dependent-specified',NOT_REQUIRED:'dependent-unspecified',POSSIBLE:'unmapped'}[need];
        results.push(judge(input,identity,{...base,handler,action,dependency,necessity:need},target,handler==='create' && mainAction && !!target.own));
      }
    }
  }
  return Promise.all(results);
}

// Bind the policy documents at the step boundary. Later steps can replace them.
// @implements DI-080
export function roleChecks(env:PermissionInput['env'],simulate:Simulate,role:string|undefined,stack:string,logicalId:string,type:string){
  const input:PermissionInput={env,simulate,role,stack,tags:{},change:{logicalId,type,change:'none',handlers:[]}};
  const identity=typeof role==='string'&&role?policies(input):undefined;
  const incomplete=identity?.issue&&/^(Missing or invalid|Invalid inline)/.test(identity.issue)?policies(input,true):undefined;
  return (action:string,arn:string,extra?:Record<string,string>,optional=false,automatic=false)=>{
    const row:Finding={check:'permission',severity:'none',message:'',logicalId,type,action,necessity:optional?'POSSIBLE':'REQUIRED'};
    if(optional&&incomplete&&incomplete.issue===undefined){
      const skipped={...row,message:identity!.issue!,handler:'unchecked'};
      if(!incomplete.statements.some(s=>s.Effect==='Deny')&&!incomplete.data.PermissionsBoundaryPolicyInputList)return Promise.resolve(skipped);
      return judge(input,incomplete,row,{arn,extra,automatic},false).then(f=>
        f.decision==='explicitDeny'||f.decision==='implicitDeny'&&incomplete.data.PermissionsBoundaryPolicyInputList?f:skipped);
    }
    if(!identity||identity.issue!==undefined)return Promise.resolve<Finding>({...row,severity:'warning',
      message:identity?.issue?printable(identity.issue.replace('Execution role','Resource role')):'Cannot determine the resource role.'});
    return judge(input,identity,row,{arn,extra,automatic},false);
  };
}
