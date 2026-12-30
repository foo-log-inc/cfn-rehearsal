import {expandSam} from '../dist/sam.js';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {probePaths,probeTargets,passTo, propertyMap, resourcePatternsOverlap, iamPattern, roleChecks, permissions, simulationKey} from '../dist/permissions.js';

const iam = 'arn:aws:iam::123456789012:';
const arn = iam + 'role/Execution';
const grant = {Effect:'Allow',Action:'*',Resource:'*'};
const reply = (EvalDecision = 'allowed', more = {}) => ({EvaluationResults:[{EvalDecision,...more}]});
const context = req => Object.fromEntries(req.ContextEntries.map(e => [e.ContextKeyName,e.ContextKeyValues[0]]));
function setup(type = 'AWS::S3::Bucket', props = {BucketName:'fixture',Tags:[]}, ...actions) {
  const calls = [];
  const role = {arn,policies:[{name:'base',document:{Statement:[grant]}}],managed_policy_arns:[]};
  const schema = {handlers:{create:{permissions:actions.length ? actions : ['s3:PutBucketTagging']}}};
  const env = {
    region:'us-west-2',account:'123456789012',partition:'aws',
    roles:{Execution:role},schemas:{[type]:schema},managed_policies:{},stacks:{},
  };
  const input = {
    env,role:arn,stack:'demo',tags:{},
    change:{logicalId:'Unit',type,change:'create',handlers:['create']},
    after:{Type:type,Properties:props},
    simulate:async request => { calls.push(request); return reply(); },
  };
  return {input,env,schema,calls,role};
}
const explicit = async r => r.ContextEntries ? reply('explicitDeny') : reply();
const denied = async request => request.ContextEntries ? reply('implicitDeny') : reply();

// @verifies DI-027-01
test('check replacement handlers in order and omit reads and unchanged resources', async () => {
  const {input,schema,calls} = setup();
  Object.assign(schema.handlers,{update:{permissions:['s3:PutBucketTagging']},delete:{permissions:['s3:DeleteBucket']}});
  input.before = input.after;
  Object.assign(input.change,{change:'replace',handlers:['create','delete','read']});
  assert.deepEqual((await permissions(input)).map(f=>f.handler),['create','delete']);
  input.change.change = 'none';
  calls.length = 0;
  assert.deepEqual(await permissions(input),[]);
  assert.equal(calls.length,0);
});

// @verifies DI-028-01
test('require log group writes only for the specified features and keep reads possible',async()=>{
  const type='AWS::Logs::LogGroup';
  const features=[
    ['DataProtectionPolicy',{},['logs:PutDataProtectionPolicy']],
    ['ResourcePolicyDocument',{},['logs:PutResourcePolicy','logs:DeleteResourcePolicy']],
    ['FieldIndexPolicies',[{Fields:['requestId']}],['logs:PutIndexPolicy','logs:DeleteIndexPolicy']],
    ['BearerTokenAuthenticationEnabled',false,['logs:PutBearerTokenAuthentication']],
    ['DeletionProtectionEnabled',true,['logs:PutLogGroupDeletionProtection']],
  ];
  const destinations=['logs:CreateLogDelivery','firehose:TagDeliveryStream','logs:PutResourcePolicy'];
  const writes=[...new Set([...features.flatMap(([, ,actions])=>actions),...destinations])];
  for(const action of destinations)assert.ok(propertyMap.get(type+'/'+action).includes('DataProtectionPolicy'));
  const reads=['logs:DescribeIndexPolicies','logs:DescribeResourcePolicies','logs:GetDataProtectionPolicy'];
  const check=async(props,required)=>{
    const {input}=setup(type,{LogGroupName:'events',...props},...writes,...reads);
    input.simulate=denied;
    const rows=await permissions(input);
    assert.deepEqual(rows.map(r=>r.necessity),[
      ...writes.map(action=>required.includes(action)?(action.startsWith('logs:Delete')?'POSSIBLE':'REQUIRED'):
        props.DataProtectionPolicy && destinations.includes(action)?'POSSIBLE':'NOT_REQUIRED'),
      ...reads.map(()=>'POSSIBLE')
    ]);
    assert.ok(rows.filter(r=>r.necessity==='NOT_REQUIRED').every(r=>r.severity==='none'));
  };
  await check({},[]);
  for(const [key,value,actions] of features){
    await check({[key]:value},actions);
    await check({[key]:'\0*'},actions);
  }
  assert.equal(propertyMap.has(type+'/logs:DeleteDataProtectionPolicy'),false);
});

// @verifies DI-033-01 DI-028-01
test('preserve denial labels and distinguish omitted, explicit and uncertain actions', async () => {
  const {input,schema} = setup('AWS::Logs::LogGroup',{LogGroupName:'events'},'logs:PutRetentionPolicy','logs:DescribeLogGroups');
  input.simulate = denied;
  assert.deepEqual((await permissions(input)).map(r=>[r.necessity,r.severity]),[
    ['NOT_REQUIRED','none'],['POSSIBLE','warning'],
  ]);
  input.before = {Properties:{RetentionInDays:30}};
  input.fieldChanged=key=>key==='RetentionInDays';
  schema.handlers.update = schema.handlers.create;
  Object.assign(input.change,{change:'update',handlers:['update']});
  assert.equal((await permissions(input))[0].necessity,'POSSIBLE');
  const tagged = setup('AWS::IAM::Role',{RoleName:'Worker'},'iam:TagRole').input;
  tagged.tags = {Stage:'prod'};
  tagged.simulate = async r => r.ContextEntries ? reply('explicitDeny') : reply();
  const [finding] = await permissions(tagged);
  assert.deepEqual([finding.severity,finding.decision],['error','explicitDeny']);
  tagged.after.__implicitRole = true;
  tagged.tags = {};
  assert.equal((await permissions(tagged))[0].necessity,'POSSIBLE');
});

// @verifies DI-031-01 DI-029-01
test('resolve mapped targets directly and probe only unmapped resource actions', async () => {
  const {input,calls} = setup('AWS::ApplicationAutoScaling::ScalableTarget',
    {ResourceId:'arn:aws:service:us-west-2:123456789012:group/leaf'},'cloudwatch:PutMetricAlarm');
  assert.equal((await permissions(input))[0].resource,'arn:aws:cloudwatch:us-west-2:123456789012:alarm:TargetTracking-leaf-*');
  assert.equal(calls.length,1);
  input.after.Properties.ResourceId = 'service/\u0000*';
  assert.match((await permissions(input))[0].resource,/service\/\*-\*$/);
  const normal = setup();
  const [row] = await permissions(normal.input);
  assert.equal(normal.calls.length,2);
  assert.equal(normal.calls[0].ContextEntries,undefined);
  assert.equal(normal.calls[0].PermissionsBoundaryPolicyInputList,undefined);
  assert.equal(row.resource,'arn:aws:s3:::fixture');
  const token = 'arn:aws:lambda:us-west-2:123456789012:function:consumer';
  const custom = setup('Custom::Output',{ServiceToken:token});
  assert.equal((await permissions(custom.input))[0].resource,token);
  assert.equal(custom.calls.length,1);
});

// @verifies DI-027-01 DI-028-01 DI-029-01
test('unique handler operations are required and non-IAM events are skipped',async()=>{
  const {input,schema}=setup('AWS::SQS::Queue',{QueueName:'q'},'sqs:createQueue','s3:REST.PUT.OBJECT');
  assert.equal((await permissions(input))[0].severity,'none');
  input.simulate=denied;
  assert.deepEqual((await permissions(input)).map(x=>x.severity),['error']);
  schema.handlers.create.permissions=['sqs:PutQueue'];
  assert.equal((await permissions(input))[0].severity,'error');
  schema.handlers.create.permissions.push('other:PutQueue');
  assert.equal((await permissions(input))[0].necessity,'POSSIBLE');
  input.before=input.after;
  input.change.handlers=['delete'];
  input.change.change='delete';
  schema.handlers.delete={permissions:['sqs:DeleteQueue']};
  assert.match((await permissions(input))[0].message,/resource policy/);
  assert.equal((await permissions(input))[0].severity,'warning');
  input.simulate=explicit;
  assert.equal((await permissions(input))[0].severity,'error');
});

// @verifies DI-028-01 DI-029-01
test('Lambda dependencies use configured features and target the code object',async()=>{
  const props={FunctionName:'fn',Timeout:1,Code:{S3Bucket:'src',S3Key:'code.zip'}};
  const {input,schema}=setup('AWS::Lambda::Function',props,'ec2:DescribeVpcs','kms:Decrypt','s3files:ListMountTargets','s3:GetObject','s3:GetObjectVersion');
  input.before=structuredClone(input.after);
  input.fieldChanged=key=>JSON.stringify(props[key])!==JSON.stringify(input.before.Properties[key]);
  props.Timeout=2;
  input.change.change='update';
  input.change.handlers=['update'];
  schema.handlers.update=schema.handlers.create;
  input.simulate=async r=>reply(r.ResourceArns[0]==='arn:aws:s3:::src/code.zip'?'allowed':'implicitDeny');
  const checks=await permissions(input);
  assert.ok(checks.every(x=>x.severity==='none'));
  assert.deepEqual(checks.slice(0,3).map(x=>x.resource),['*','*','*']);
  props.VpcConfig={SubnetIds:['a']};
  assert.equal((await permissions(input))[0].severity,'warning');
  props.Code.SourceKMSKeyArn='key';
  assert.equal((await permissions(input))[1].necessity,'REQUIRED');
});

// @verifies DI-037-01 DI-045-01
test('existing tag conditions use the previous resource and stack only',async()=>{
  const {input,env,schema,calls}=setup('AWS::S3::Bucket',{BucketName:'fixture',Tags:[{Key:'Project',Value:'next'}]},'s3:PutBucketTagging');
  env.stacks.demo={resources:[],tags:{Stage:'prod',Project:'default'}};
  input.fieldChanged=key=>key==='Tags';
  input.before={Properties:{BucketName:'fixture',Tags:[{Key:'Project',Value:'current'}]}};
  for(const handler of ['create','update','delete']){
    schema.handlers[handler]=schema.handlers.create;
    input.change.handlers=[handler];
    input.change.change=handler;
    await permissions(input);
    const fields=context(calls.at(-1));
    assert.equal(fields['aws:ResourceTag/Project'],handler==='create'?undefined:'current');
    assert.equal(fields['aws:ResourceTag/Stage'],handler==='create'?undefined:'prod');
  }
  input.simulate=async r=>reply(!r.ContextEntries||context(r)['aws:ResourceTag/Project']==='current'?'allowed':'implicitDeny');
  input.change.handlers=['update'];
  input.change.change='update';
  assert.equal((await permissions(input))[0].severity,'none');
  input.before.Properties.Tags[0].Value='other';
  assert.equal((await permissions(input))[0].severity,'warning');
  input.before.Properties.Tags[0].Value='\0*';
  input.simulate=async r=>{calls.push(r);return reply()};
  await permissions(input);
  assert.equal(context(calls.at(-1))['aws:ResourceTag/Project'],undefined);
  schema.tagging={taggable:false};
  await permissions(input);
  assert.equal(context(calls.at(-1))['aws:ResourceTag/Stage'],undefined);
});

// @verifies DI-039-01
test('retry once without grants referencing missing keys in either policy',async()=>{
  const key='aws:PrincipalTag/team';
  for(const op of ['StringEquals','StringNotEquals','StringLikeIfExists','Null','ForAllValues:StringEquals']){
    for(const boundary of [false,true]){
      const {input,role,env}=setup();
      const doc={Statement:[{...grant,Condition:{[op]:{[key]:'a'}}}]};
      if(boundary)env.managed_policies[role.boundary_arn=iam+'policy/b']={document:doc};
      else role.policies[0].document=doc;
      const run=async decision=>{
        const calls=[];
        input.simulate=async r=>!r.ContextEntries?reply():calls.push(r)===1?
          reply('allowed',{MissingContextValues:[key.toUpperCase()]}):reply(decision);
        const [row]=await permissions(input);
        assert.equal(calls.length,doc.Statement.length);
        if(calls.length===2){
          const docs=boundary?calls[1].PermissionsBoundaryPolicyInputList:calls[1].PolicyInputList;
          assert.deepEqual(JSON.parse(docs[0]).Statement,[grant]);
        }
        return row.severity;
      };
      assert.equal(await run('allowed'),'warning');
      doc.Statement.push(grant);
      assert.equal(await run('allowed'),'none');
      assert.equal(await run('implicitDeny'),'warning');
    }
  }
});

// @verifies DI-040-01
test('Deny variables include unreported keys in resources and condition values',async()=>{
  const key='aws:PrincipalTag/team';
  const {role,input,env}=setup('AWS::SQS::Queue',{QueueName:'q'},'sqs:CreateQueue');
  role.policies[0].document.Statement.push({...grant,Condition:{StringEquals:{[key]:'a'}}});
  const deny={Effect:'Deny',Action:'sqs:*',Resource:'*'};
  for(const fields of [{Resource:'arn:aws:sqs:*:*:${aws:PrincipalTag/team}'},
      {Condition:{StringEquals:{'aws:username':"${aws:PrincipalTag/team, 'default'}"}}}]){
    const statement={...deny,...fields};
    env.managed_policies[role.boundary_arn=iam+'policy/b']={document:{Statement:[grant,statement]}};
    for(const missing of [[],[key.toUpperCase()]]){
      let calls=0;
      input.simulate=async r=>{
        if(!r.ContextEntries)return reply();
        calls++;
        const [,rule]=JSON.parse(r.PermissionsBoundaryPolicyInputList[0]).Statement;
        if(rule.Action==='sqs:*'&&!rule.Condition&&rule.Resource==='*')return reply('explicitDeny');
        return reply('allowed',{MissingContextValues:missing});
      };
      const [row]=await permissions(input);
      assert.equal(row.severity,'warning');
      assert.deepEqual(row.missingContextValues,[missing[0]??key,...(fields.Condition?['aws:username']:[])]);
      assert.equal(calls,2);
    }
    statement.Action='logs:*';
    assert.equal((await permissions(input))[0].severity,'none');
    input.simulate=async()=>reply();
    statement.Action='sqs:*';
    delete statement.Condition;
    statement.Resource='arn:aws:sqs:*:*:${AWS:PrincipalAccount}${*}${?}${$}';
    assert.equal((await permissions(input))[0].severity,'none');
  }
});

// @verifies DI-037-01
test('CreateAlias distinguishes the new alias from the existing key',async()=>{
  const {input}=setup('AWS::KMS::Alias',{AliasName:'alias/a',TargetKeyId:'k'},'kms:CreateAlias');
  for(const [suffix,severity] of [['key/k','warning'],['alias/a','error']]){
    input.simulate=async r=>r.ResourceArns[0].endsWith(suffix)?denied(r):reply();
    assert.deepEqual((await permissions(input)).map(f=>f.severity),suffix==='key/k'?['none',severity]:[severity,'none']);
  }
});

// @verifies DI-037-01
test('an unknown broker ARN does not transfer broker tags to EC2',async()=>{
  const {input,schema,calls}=setup('AWS::AmazonMQ::Broker',{Tags:[{Key:'Project',Value:'p'}]},'ec2:CreateNetworkInterface');
  input.before=structuredClone(input.after);
  Object.assign(input.change,{change:'update',handlers:['update']});
  schema.handlers.update=schema.handlers.create;
  input.simulate=async r=>{
    calls.push(r);
    return reply(context(r)['aws:ResourceTag/Project']==='p'?'allowed':'implicitDeny');
  };
  const [row]=await permissions(input);
  assert.deepEqual(calls[0].ResourceArns,['*']);
  assert.equal(context(calls[0])['aws:ResourceTag/Project'],undefined);
  assert.equal(row.decision,'implicitDeny');
  assert.equal(row.severity,'warning');
});

// @verifies DI-037-01
test('a fallback to * drops the original Lambda function tags',async()=>{
  const {input,schema,calls}=setup('AWS::Lambda::Function',{FunctionName:'f',Tags:[{Key:'Project',Value:'p'}],CodeSigningConfigArn:'new'},'lambda:GetCodeSigningConfig');
  input.before=structuredClone(input.after);
  input.before.Properties.CodeSigningConfigArn='old';
  Object.assign(input.change,{change:'update',handlers:['update']});
  schema.handlers.update=schema.handlers.create;
  input.simulate=async r=>{calls.push(r);return reply(r.ContextEntries&&context(r)['aws:ResourceTag/Project']==='p'?'allowed':'implicitDeny')};
  assert.equal((await permissions(input))[0].severity,'warning');
  assert.equal(calls.length,2);
  assert.deepEqual(calls[1].ResourceArns,['*']);
  assert.equal(context(calls[1])['aws:ResourceTag/Project'],undefined);
});

// @verifies DI-029-01
test('RunInstances checks scoped launch resources, including accountless images',async()=>{
  const props={SubnetId:'subnet-1',ImageId:'ami-1',SecurityGroupIds:['sg-1','sg-2']};
  const {input}=setup('AWS::EC2::Instance',props,'ec2:RunInstances');
  const ec2='arn:aws:ec2:us-west-2:',base=ec2+'123456789012:';
  const grants=['instance/','subnet/','security-group/','network-interface/','volume/'].map(kind=>base+kind);
  grants.push(ec2+':image/');
  input.simulate=async r=>reply(grants.some(prefix=>r.ResourceArns[0].startsWith(prefix))?'allowed':'implicitDeny');
  const rows=await permissions(input);
  assert.ok(rows.every(row=>row.severity==='none'));
  assert.deepEqual(rows.map(row=>row.resource),[base+'instance/*',base+'subnet/subnet-1',ec2+':image/ami-1',
    base+'security-group/sg-1',base+'security-group/sg-2',base+'network-interface/*',base+'volume/*']);
  for(const extra of [{KeyName:'key1'},{BlockDeviceMappings:[{Ebs:{SnapshotId:'snap'}}]},{PlacementGroupName:'g'},{HostId:'h'},{HostResourceGroupArn:'role'},{LicenseSpecifications:[{}]},{ElasticInferenceAccelerators:[{}]},{ElasticGpuSpecifications:[{}]}]){
    input.after.Properties={...props,...extra};
    const failures=(await permissions(input)).filter(row=>row.severity!=='none');
    assert.deepEqual(failures.map(row=>row.resource),[extra.KeyName?base+'key-pair/key1':'*']);
  }
  input.after.Properties=props;
  grants.splice(1,1);
  assert.deepEqual((await permissions(input)).filter(row=>row.severity!=='none').map(row=>row.resource),[base+'subnet/subnet-1']);
  input.after.Properties={ImageId:'ami-\0*',LaunchTemplate:{LaunchTemplateId:'lt-1'}};
  assert.deepEqual((await permissions(input)).map(row=>row.resource),[base+'instance/*',base+'subnet/*',ec2+':image/*',
    base+'security-group/*',base+'network-interface/*',base+'volume/*',base+'launch-template/lt-1','*']);
});

// @verifies DI-029-01
test('existing instances use the recorded ID and the relevant attached volume',async()=>{
  const type='AWS::EC2::Instance',base='arn:aws:ec2:us-west-2:123456789012:';
  const {input,env,schema}=setup(type,{Volumes:[{VolumeId:'vol-new'}]});
  env.stacks.demo={resources:[{logical_id:'Unit',type,physical_id:'i-1'}]};
  input.before={Type:type,Properties:{Volumes:[{VolumeId:'vol-old'}]}};
  for(const [handler,action] of [['update','ec2:ModifyInstanceAttribute'],['update','ec2:StopInstances'],['delete','ec2:TerminateInstances']]){
    Object.assign(input.change,{handlers:[handler],change:handler});
    schema.handlers[handler]={permissions:[action]};
    for(const id of ['i-1','i-2']){
      input.simulate=async r=>reply(!r.ContextEntries||r.ResourceArns[0]===base+'instance/'+id?'allowed':'implicitDeny');
      const rows=await permissions(input);
      assert.deepEqual(rows.map(row=>row.resource),[base+'instance/i-1']);
      assert.equal(rows[0].severity==='none',id==='i-1');
    }
  }
  Object.assign(input.change,{handlers:['update'],change:'update'});
  schema.handlers.update={permissions:['ec2:AttachVolume','ec2:DetachVolume']};
  assert.deepEqual((await permissions(input)).map(row=>row.resource),
    ['instance/i-1','volume/vol-new','instance/i-1','volume/vol-old'].map(path=>base+path));
});

// @verifies DI-029-01
test('record sets target the declared hosted zone',async()=>{
  const props={HostedZoneId:'Z1'};
  const {input}=setup('AWS::Route53::RecordSet',props,'route53:ChangeResourceRecordSets');
  input.simulate=async r=>reply(!r.ContextEntries||r.ResourceArns[0]==='arn:aws:route53:::hostedzone/Z1'?'allowed':'implicitDeny');
  assert.equal((await permissions(input))[0].severity,'none');
  props.HostedZoneId='Z2';
  assert.notEqual((await permissions(input))[0].severity,'none');
  delete props.HostedZoneId;
  props.HostedZoneName='example.org.';
  assert.equal((await permissions(input))[0].resource,'*');
});

// @verifies DI-030-01
test('use the receiving identity and distinguish attached policies', async () => {
  const keys = [iam+'policy/Red',iam+'policy/Blue'];
  const {input,calls} = setup('AWS::IAM::Role',{RoleName:'Worker',ManagedPolicyArns:keys},'iam:AttachRolePolicy');
  await permissions(input);
  assert.deepEqual(calls.map(r=>context(r)['iam:PolicyARN']),keys);
  assert.ok(calls.every(r=>r.ResourceArns[0]===iam+'role/Worker'));
  const group = setup('AWS::IAM::GroupPolicy',{GroupName:'Readers'},'iam:PutGroupPolicy');
  assert.equal((await permissions(group.input))[0].resource,iam+'group/Readers');
});

// @verifies DI-032-01
test('probe failures distinguish wildcard fallback from missing replies', async () => {
  const {input} = setup();
  for (const status of ['implicitDeny','explicitDeny','InvalidInput']) {
    input.simulate = async r => r.ContextEntries ? reply() : reply(status);
    const [row] = await permissions(input);
    assert.equal(row.resource,'*');
    assert.match(row.message,/did not apply/);
  }
  input.simulate = async () => ({});
  assert.equal((await permissions(input))[0].severity,'warning');
});

// @verifies DI-035-01 DI-034-01
test('use the current stack role and policy versions until explicitly overridden', async () => {
  const {input,role,env,calls} = setup();
  delete input.role;
  assert.equal((await permissions(input))[0].severity,'warning');
  env.stacks.demo = {role:arn,resources:[]};
  role.managed_policy_arns = ['attached'];
  role.boundary_arn = 'limit';
  env.managed_policies.attached = {document:{Statement:[grant]}};
  env.managed_policies.limit = {document:{Statement:[grant]}};
  await permissions(input);
  const first = calls.at(-1);
  assert.equal(first.PolicyInputList.length,2);
  env.managed_policies.attached.document = {Statement:[]};
  env.managed_policies.limit.document = {Statement:[]};
  await permissions(input);
  assert.notDeepEqual(first.PolicyInputList,calls.at(-1).PolicyInputList);
  assert.notDeepEqual(first.PermissionsBoundaryPolicyInputList,calls.at(-1).PermissionsBoundaryPolicyInputList);
  input.role = iam+'role/Override';
  env.roles.Override = {arn:input.role,policies:role.policies,managed_policy_arns:[]};
  await permissions(input);
  assert.equal(context(calls.at(-1))['aws:PrincipalArn'],input.role);
  assert.equal(calls.at(-1).PolicyInputList.length,1);
});

// @verifies DI-036-01
test('recording identity ignores document key order and distinguishes context and boundary', () => {
  const req = {PolicyInputList:['{"a":1,"b":2}'],ActionNames:['s3:ListBucket'],ResourceArns:['*']};
  const key = simulationKey(req);
  assert.match(key,/^[a-f0-9]{64}$/);
  assert.equal(key,simulationKey({...req,PolicyInputList:['{"b":2,"a":1}']}));
  assert.notEqual(key,simulationKey({...req,PermissionsBoundaryPolicyInputList:['{}']}));
  assert.notEqual(key,simulationKey({...req,ContextEntries:[{ContextKeyName:'aws:RequestedRegion',ContextKeyValues:['ca-central-1']}]}));
});

// @verifies DI-037-01
test('choose the endpoint region and include the boundary on creation', async () => {
  const {input,calls,env} = setup('AWS::IAM::Role',{RoleName:'Runtime',PermissionsBoundary:iam+'policy/Bounds'},
    'iam:CreateRole','cloudfront:GetDistribution','route53:GetHostedZone','lambda:GetFunction');
  await permissions(input);
  const schemaOrder=env.schemas[input.change.type].handlers.create.permissions;
  const contexts = schemaOrder.map(action=>context(calls.find(r=>r.ContextEntries && r.ActionNames[0]===action)));
  assert.deepEqual(contexts.map(c=>c['aws:RequestedRegion']),['us-east-1','us-east-1','us-east-1','us-west-2']);
  assert.equal(contexts[0]['iam:PermissionsBoundary'],iam+'policy/Bounds');
  assert.equal(contexts[0]['aws:PrincipalAccount'],env.account);
  env.partition = 'aws-cn';
  calls.length = 0;
  await permissions(input);
  assert.equal(context(calls.find(r=>r.ContextEntries))['aws:RequestedRegion'],undefined);
});

// @verifies DI-038-01
test('pass the referenced role and include only known service principals', async () => {
  const {input,calls,env} = setup('AWS::Lambda::Function',{Role:iam+'role/Runtime'},'iam:PassRole');
  assert.equal((await permissions(input))[0].resource,iam+'role/Runtime');
  assert.equal(context(calls[0])['iam:PassedToService'],'lambda.amazonaws.com');
  env.partition = 'aws-cn';
  await permissions(input);
  assert.equal(context(calls[1])['iam:PassedToService'],undefined);
  const unmapped = setup('AWS::Example::Thing',{},'iam:PassRole');
  assert.equal((await permissions(unmapped.input))[0].resource,'*');
  assert.equal(context(unmapped.calls[0])['iam:PassedToService'],undefined);
});

// @verifies DI-042-01
test('simulate generated names concretely while displaying unresolved suffixes', async () => {
  const {env,role}=setup();
  const secret='arn:aws:secretsmanager:us-west-2:123456789012:secret:';
  const bucket='arn:aws:s3:::';
  const mark=stack=>'\0*\u0002['+stack+':Db]';
  const auto='\0*\u0001';
  for(const [prefix,marker,otherStack,length] of [
    [secret+'db-',mark('app'),secret+'db-'+mark('other'),6],
    [secret+'Db-',mark('app'),secret+'Db-'+mark('other'),16],
    [bucket+'app-Data-',auto,bucket+'other-Data-'+auto,16],
  ]){
    const self=prefix+marker;
    for(const [pattern,target,allowed] of [
      [self,self,true],[prefix+'*',self,true],[prefix+'??????',self,length===6],
      [prefix+'?'.repeat(12),self,false],[prefix+'?'.repeat(13),self,false],
      [self,prefix+'Jobs-'+marker,false],[self,otherStack,false],[self,self+'[1]',false],
      [self+'/key',self+'/key',true],[self+'/key',self+'[1]/key',false],
    ]){
      for(const key of ['Resource','NotResource']){
        role.policies[0].document={Statement:[{Effect:'Allow',Action:'*',[key]:pattern}]};
        const check=roleChecks(env,async r=>{
          const policy=JSON.parse(r.PolicyInputList[0]).Statement[0];
          if(target===self)assert.match(r.ResourceArns[0],new RegExp('-[a-f0-9]{'+length+'}$'));
          const match=iamPattern(policy[key],r.ResourceArns[0]);
          return reply(match===(key==='Resource')?'allowed':'implicitDeny');
        },arn,'app','Job','AWS::ECS::TaskDefinition');
        const result=await check(target.startsWith(secret)?'secretsmanager:GetSecretValue':'s3:GetObject',target);
        assert.equal(result.decision,allowed===(key==='Resource')?'allowed':'implicitDeny');
        assert.match(result.resource,/-\*(?:\/key)?$/);
        if(result.decision==='implicitDeny')assert.equal(result.severity,'warning');
      }
    }
  }
});

// @verifies DI-042-01 DI-041-01 DI-040-01 DI-039-01
test('substitute unknown policy fragments while retaining known grants and intact name patterns', async () => {
  const {input,role,calls} = setup();
  const marker = '\u0000*';
  const pattern = 'arn:aws:s3:::demo-Unit-*';
  const condition = {StringEquals:{'aws:RequestedRegion':marker}};
  const transformed = async document => {
    role.policies[0].document = document;
    await permissions(input);
    return JSON.parse(calls.at(-1).PolicyInputList[0]).Statement;
  };
  const rows = await transformed({Statement:[
    grant, {...grant,Resource:pattern}, {...grant,Action:'s3:'+marker},
    {...grant,Resource:'{{resolve:ssm:example}}'},
    {...grant,Condition:condition},
    {Effect:'Deny',Action:'s3:'+marker,Resource:'arn:aws:s3:::'+marker,Condition:condition},
    {Effect:'Deny',NotResource:marker,NotAction:marker},
    {Effect:'Allow',NotResource:marker,NotAction:marker},
  ]});
  assert.deepEqual(rows[0],grant);
  assert.equal(rows[1].Resource,pattern);
  const generated={Statement:[{...grant,Resource:'arn:aws:s3:::demo-Unit-\0*\u0001'}]};
  for(const doc of [generated,JSON.stringify(generated)])assert.match((await transformed(doc))[0].Resource,/^arn:aws:s3:::demo-Unit-[a-f0-9]{16}$/);
  assert.notEqual(rows[2].Action,'s3:*');
  for (const i of [3,4]) assert.ok(!rows[i].Resource.includes('*'));
  assert.deepEqual(rows[5],{Effect:'Deny',Action:'s3:*',Resource:'arn:aws:s3:::*'});
  assert.ok(!rows[6].NotResource.includes('*') && !rows[6].NotAction.includes('*'));
  assert.equal(rows[7].NotResource,'*');
  assert.equal(rows[7].NotAction,'*');
  const string = JSON.stringify({Statement:[{...grant,Resource:pattern}, {...grant,Resource:marker}]});
  assert.notEqual((await transformed(string))[0].Resource,pattern);
  assert.deepEqual(await transformed(JSON.stringify({Statement:[grant]})),[grant]);
});

// @verifies DI-043-01
test('separate relevant substitutions from unrelated policy changes', async () => {
  const {input,role} = setup();
  input.tags={Stage:'test'};
  const changed = {...grant,Resource:'arn:aws:s3:::\u0000*'};
  role.policies[0].document = {Statement:[changed]};
  input.simulate = denied;
  const [row] = await permissions(input);
  assert.equal(row.severity,'warning');
  assert.match(row.message,/unresolved policy/);
  input.simulate = async r => r.ContextEntries ? reply('InvalidInput') : reply();
  assert.match((await permissions(input))[0].message,/known ARN/);
  input.simulate = explicit;
  changed.Action = 'logs:*';
  assert.equal((await permissions(input))[0].severity,'error');
});

// @verifies DI-044-01
test('report missing schemas, permissions and policy inputs', async () => {
  for (const [alter,match] of [
    [x=>x.env.schemas={},/schema/],
    [x=>x.schema.handlers.create={},/permissions/],
    [x=>x.role.policies=[],/identity/],
    [x=>x.role.policies[0].document=[],/Invalid/],
    [x=>x.role.managed_policy_arns=['absent'],/managed/],
    [x=>x.role.boundary_arn='absent',/boundary/],
  ]) {
    const data = setup();
    alter(data);
    const [row] = await permissions(data.input);
    assert.equal(row.severity,'warning');
    assert.match(row.message,match);
    assert.equal(data.calls.length,0);
  }
});

// @verifies DI-045-01
test('retain only applicable missing keys and recheck denials', async () => {
  const {input,role} = setup();
  input.tags={Stage:'test'};
  role.policies[0].document.Statement=[{...grant,Condition:{StringEquals:{'aws:First':'x'}}}];
  for (const decision of ['allowed','implicitDeny','explicitDeny']) {
    input.simulate = async r => !r.ContextEntries ? reply() : reply(decision,{
      MissingContextValues:['aws:First'],
      ResourceSpecificResults:[{MissingContextValues:['aws:Second','aws:First']}],
    });
    const [row] = await permissions(input);
    assert.equal(row.severity,decision==='allowed'?'warning':decision==='explicitDeny'?'error':'warning');
    assert.deepEqual(row.missingContextValues,decision==='allowed'?['aws:First']:undefined);
  }
  for (const result of ['InvalidInput','NotRecorded','NoResult']) {
    input.simulate = async r => r.ContextEntries ? reply(result) : reply();
    assert.equal((await permissions(input))[0].severity,'warning');
  }
  input.simulate = denied;
  assert.equal((await permissions(input))[0].severity,'warning');
});

// @verifies DI-047-01 DI-046-01 FR-003-02
test('evaluate scoped wildcard uncertainty against relevant identity and boundary statements', async () => {
  for (const target of ['*',iam+'role/demo-Unit-*']) {
    const {input,role,env} = setup('AWS::Lambda::Function',{Role:target},'iam:PassRole');
    const restricted = {Effect:'Deny',Action:'IaM:Pa?s*',Resource:iam+'role/Private'};
    role.policies[0].document.Statement.push(restricted);
    assert.equal((await permissions(input))[0].severity,target==='*'?'warning':'none');
    restricted.Action = 's3:*';
    assert.equal((await permissions(input))[0].severity,'none');
    role.boundary_arn = 'bounds';
    const boundary = {Effect:'Allow',NotAction:'iam:PassRole',NotResource:iam+'role/Private'};
    env.managed_policies.bounds = {document:{Statement:[boundary]}};
    assert.equal((await permissions(input))[0].severity,'none');
    boundary.NotAction = 's3:*';
    assert.equal((await permissions(input))[0].severity,target==='*'?'warning':'none');
    env.managed_policies.bounds.document.Statement = [{...grant,Effect:'Deny'}];
    assert.equal((await permissions(input))[0].severity,'none');
    input.simulate = denied;
    assert.equal((await permissions(input))[0].severity,'warning');
  }
});

// @verifies DI-028-01
test('object lock requires bucket versioning',async()=>{
  const {input}=setup('AWS::S3::Bucket',{BucketName:'store',ObjectLockEnabled:true},'s3:PutBucketVersioning');
  assert.equal((await permissions(input))[0].necessity,'REQUIRED');
});

// @verifies DI-037-01
test('all role creation operations see the new boundary',async()=>{
  const boundary=iam+'policy/Limit';
  const {input,calls}=setup('AWS::IAM::Role',{RoleName:'New',PermissionsBoundary:boundary},'iam:TagRole');
  await permissions(input);
  assert.equal(context(calls.at(-1))['iam:PermissionsBoundary'],boundary);
});

// @verifies DI-030-01
test('attach and detach apply only to their respective policy differences',async()=>{
  const ids=['Keep','Old','New'].map(name=>iam+'policy/'+name);
  const {input,calls}=setup('AWS::IAM::Role',{RoleName:'User',ManagedPolicyArns:[ids[0],ids[2]]},'iam:AttachRolePolicy','iam:DetachRolePolicy');
  input.before={Type:input.after.Type,Properties:{RoleName:'User',ManagedPolicyArns:ids.slice(0,2)}};
  input.change.change='update';
  input.change.handlers=['update'];
  input.env.schemas[input.change.type].handlers.update=input.env.schemas[input.change.type].handlers.create;
  await permissions(input);
  assert.deepEqual(calls.map(r=>[r.ActionNames[0],context(r)['iam:PolicyARN']]),[['iam:AttachRolePolicy',ids[2]],['iam:DetachRolePolicy',ids[1]]]);
});

// @verifies DI-046-01
test('the standard log group suffix alone does not indicate an unresolved ARN',async()=>{
  const {input}=setup('AWS::Logs::LogGroup',{LogGroupName:'daily',RetentionInDays:1},'logs:PutRetentionPolicy');
  input.simulate=explicit;
  assert.equal((await permissions(input))[0].severity,'error');
  input.after.Properties.LogGroupName='unknown-*';
  assert.equal((await permissions(input))[0].severity,'warning');
});

// @verifies DI-030-01
test('policy updates attach only additions and detach only removals',async()=>{
  for(const type of ['AWS::IAM::ManagedPolicy','AWS::IAM::Policy']){
    const {input,calls,schema}=setup(type,{Roles:['Same','New']},'iam:AttachRolePolicy','iam:DetachRolePolicy');
    input.before={Type:type,Properties:{Roles:['Old','Same']}};
    input.change.change='update';
    input.change.handlers=['update'];
    schema.handlers.update=schema.handlers.create;
    await permissions(input);
    assert.deepEqual(calls.map(r=>[r.ActionNames[0],r.ResourceArns[0]]),
      [['iam:AttachRolePolicy',iam+'role/New'],['iam:DetachRolePolicy',iam+'role/Old']]);
  }
});

// @verifies DI-042-01
test('adjacent unresolved fragments never form a generated name suffix',async()=>{
  const {input,role,calls}=setup();
  const document={Statement:[{...grant,Resource:'arn:aws:s3:::app-\0*\0*'}]};
  for(const value of [document,JSON.stringify(document)]){
    role.policies[0].document=value;
    await permissions(input);
    const statement=JSON.parse(calls.at(-1).PolicyInputList[0]).Statement[0];
    assert.equal(statement.Resource,'arn:aws:unknown:::unresolved');
  }
});

// @verifies DI-030-01
test('renaming an inline policy deletes the old name on every prior recipient',async()=>{
  const Roles=['Alpha','Beta'];
  const {input,schema,calls}=setup('AWS::IAM::Policy',{PolicyName:'b',Roles},'iam:DeleteRolePolicy');
  input.before={Type:input.after.Type,Properties:{PolicyName:'a',Roles}};
  input.change.change='update';
  input.change.handlers=['update'];
  schema.handlers.update=schema.handlers.create;
  await permissions(input);
  assert.deepEqual(calls.map(r=>r.ResourceArns[0]),[iam+'role/Alpha',iam+'role/Beta']);
});

// @verifies DI-038-01
test('CodeBuild passes both the project and the batch service roles',async()=>{
  const {input,calls}=setup('AWS::CodeBuild::Project',{ServiceRole:iam+'role/Project',
    BuildBatchConfig:{ServiceRole:iam+'role/Batch'}},'iam:PassRole');
  await permissions(input);
  assert.deepEqual(calls.map(r=>r.ResourceArns[0]),[iam+'role/Project',iam+'role/Batch']);
});

// @verifies DI-038-01
test('an unresolved target list does not exclude PassRole',async()=>{
  const {input}=setup('AWS::Events::Rule',{Targets:'\0*'},'iam:PassRole');
  const [row]=await permissions(input);
  assert.notEqual(row.necessity,'NOT_REQUIRED');
});

// @verifies DI-029-01
test('limited resource grants must cover every operation target',async()=>{
  const arn=(service,path)=>'arn:aws:'+service+':us-west-2:123456789012:'+path;
  for(const [type,props,action,wrong,expected] of [
    ['Lambda::Alias',{FunctionName:'f',Name:'live'},'lambda:CreateAlias',['function:f:*'],['function:f']],
    ['Lambda::LayerVersion',{LayerName:'l'},'lambda:PublishLayerVersion',['layer:l:*'],['layer:l']],
    ['KMS::Alias',{AliasName:'alias/a',TargetKeyId:'k'},'kms:CreateAlias',['alias/a'],['alias/a','key/k']],
    ['EC2::Subnet',{VpcId:'vpc-1'},'ec2:CreateSubnet',['subnet/*'],['subnet/*','vpc/vpc-1']],
    ['EC2::SecurityGroup',{VpcId:'vpc-1'},'ec2:CreateSecurityGroup',['security-group/*'],['security-group/*','vpc/vpc-1']],
    ['RDS::DBInstance',{DBInstanceIdentifier:'db1',DBSubnetGroupName:'net'},'rds:CreateDBInstance',['db:db1'],['db:db1','subgrp:net']],
    ['RDS::DBInstance',{DBInstanceIdentifier:'MyDb'},'rds:CreateDBInstance',['db:MyDb'],['db:mydb']],
    ['RDS::DBCluster',{DBClusterIdentifier:'MyDb',DBClusterParameterGroupName:'pg'},'rds:CreateDBCluster',['cluster:MyDb'],['cluster:mydb','cluster-pg:pg']],
    ['Glue::Job',{Name:'j'},'glue:CreateJob',['job/j'],['job/j','*']]
  ]){
    const {input}=setup('AWS::'+type,props,action);
    const full=path=>path==='*'?'*':arn(action.split(':')[0],path);
    const check=async scopes=>{
      input.simulate=async r=>reply(!r.ContextEntries||scopes.some(path=>path==='*'||(path.endsWith('*')?
        r.ResourceArns[0].startsWith(full(path).slice(0,-1)):r.ResourceArns[0]===full(path)))?'allowed':'implicitDeny');
      return permissions(input);
    };
    const rows=await check(wrong);
    assert.deepEqual(rows.map(row=>row.resource),expected.map(full),type);
    assert.ok(rows.some(row=>row.severity!=='none'),type);
    assert.ok((await check(expected)).every(row=>row.severity==='none'),type);
    assert.ok((await check(['*'])).every(row=>row.severity==='none'),type);
  }
});

// @verifies DI-029-01
test('alias updates check both keys and collection creates target their parent',async()=>{
  const {input,schema}=setup('AWS::KMS::Alias',{AliasName:'alias/a',TargetKeyId:'new'},'kms:UpdateAlias');
  const base='arn:aws:kms:us-west-2:123456789012:';
  input.before={Properties:{TargetKeyId:base+'key/old'}};
  schema.handlers.update=schema.handlers.create;
  Object.assign(input.change,{change:'update',handlers:['update']});
  assert.deepEqual((await permissions(input)).map(r=>r.resource),['alias/a','key/old','key/new'].map(path=>base+path));
  for(const [type,path] of [['ApiGateway::RestApi','restapis'],['ApiGatewayV2::Api','apis']]){
    const api=setup('AWS::'+type,{},'apigateway:POST');
    assert.equal((await permissions(api.input))[0].resource,'arn:aws:apigateway:us-west-2::/'+path);
  }
  const lb='arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/web/abc';
  const listener=setup('AWS::ElasticLoadBalancingV2::Listener',{LoadBalancerArn:lb},'elasticloadbalancing:CreateListener');
  assert.equal((await permissions(listener.input))[0].resource,lb);
});

// @verifies DI-029-01 DI-037-01
test('global tables check all current and proposed replica regions once',async()=>{
  const east='us-east-1',west='eu-west-1';
  const table=r=>'arn:aws:dynamodb:'+r+':123456789012:table/t';
  const props=(...regions)=>({TableName:'t',Replicas:regions.map(Region=>({Region}))});
  const {input,schema,env}=setup('AWS::DynamoDB::GlobalTable',props(east),'dynamodb:CreateTable');
  env.region=east;
  const check=async (resources,regions)=>{
    input.simulate=async r=>reply(!r.ContextEntries||
      resources.includes(r.ResourceArns[0])&&regions.includes(context(r)['aws:RequestedRegion'])?'allowed':'implicitDeny');
    return permissions(input);
  };
  const local=await check([table(east)],[east]);
  assert.deepEqual(local.map(row=>row.severity),['none']);
  for(const handler of ['create','update']){
    if(handler==='update'){
      input.before={Properties:props(east)};
      schema.handlers.update={permissions:['dynamodb:UpdateTable']};
      Object.assign(input.change,{change:handler,handlers:[handler]});
    }
    input.after.Properties=props(east,west);
    const both=[table(east),table(west)];
    for(const [resources,regions,pass] of [[[table(east)],[east,west],false],[both,[east],false],[both,[east,west],true]]){
      const rows=await check(resources,regions);
      assert.deepEqual(rows.map(row=>row.resource),both);
      assert.equal(rows.every(row=>row.severity==='none'),pass);
    }
  }
  input.before=input.after;
  input.after={Properties:props(east)};
  assert.deepEqual((await check([table(east)],[east])).map(r=>r.resource),[table(east),table(west)]);
  input.before={Properties:props(east)};
  input.after.Properties=props(east,'\0*');
  assert.deepEqual((await check([table(east)],[east])).map(r=>r.resource),[table(east),'*']);
  input.after.Properties.GlobalTableWitnesses=[{Region:west}];
  schema.handlers.update.permissions=['dynamodb:CreateGlobalTableWitness','dynamodb:DeleteGlobalTableWitness'];
  assert.deepEqual((await check([table(east)],[east])).map(r=>r.resource),['*','*']);
});

// @verifies DI-029-01
test('restores and cross-region replication account for an unresolved second target',async()=>{
  const db='AWS::RDS::DBInstance',cluster='AWS::RDS::DBCluster',secret='AWS::SecretsManager::Secret';
  for(const [type,action,source] of [
    [db,'rds:RestoreDBInstanceFromDBSnapshot',{DBSnapshotIdentifier:'snap'}],
    [cluster,'rds:RestoreDBClusterFromSnapshot',{SnapshotIdentifier:'snap'}],
    [db,'rds:RestoreDBInstanceToPointInTime',{SourceDbiResourceId:'id'}],
    [db,'rds:CreateDBInstanceReadReplica',{SourceDBInstanceIdentifier:'src'}],
    [cluster,'rds:RestoreDBClusterToPointInTime',{SourceDBClusterIdentifier:'src'}],
    [cluster,'rds:CreateDBCluster',{ReplicationSourceIdentifier:'src'}],
    [db,'rds:StartDBInstanceAutomatedBackupsReplication',{AutomaticBackupReplicationRegion:'eu-west-1'}],
    [secret,'secretsmanager:ReplicateSecretToRegions',{ReplicaRegions:[{Region:'eu-west-1'}]}],
    [secret,'secretsmanager:RemoveRegionsFromReplication',{ReplicaRegions:[{Region:'eu-west-1'}]}]
  ]){
    const properties=type===db?{DBInstanceIdentifier:'db'}:type===cluster?{DBClusterIdentifier:'db'}:{Name:'s'};
    const {input,schema}=setup(type,properties,action);
    input.simulate=async r=>reply(r.ResourceArns[0]==='*'?'implicitDeny':'allowed');
    const plain=await permissions(input);
    assert.deepEqual(plain.map(x=>x.severity),['none'],action);
    input.after.Properties={...properties,...source};
    assert.deepEqual((await permissions(input)).map(x=>x.severity),['none','warning'],action);
    if(type===secret||action.includes('BackupsReplication')){
      input.before=input.after;
      input.after={Properties:properties};
      schema.handlers.update=schema.handlers.create;
      Object.assign(input.change,{change:'update',handlers:['update']});
      assert.deepEqual((await permissions(input)).map(x=>x.severity),['none','warning'],action);
    }
    input.simulate=async()=>reply();
    assert.deepEqual((await permissions(input)).map(x=>x.severity),['none','none'],action);
  }
});

// @verifies DI-028-01 DI-029-01
test('EC2 updates check changed groups and placement but skip absent volumes',async()=>{
  const {input,schema}=setup('AWS::EC2::Instance',{SecurityGroupIds:['sg-new'],HostId:'h'});
  input.before={Properties:{SecurityGroupIds:['sg-old']}};
  input.change.handlers=['update'];
  input.change.change='update';
  input.fieldChanged=()=>true;
  schema.handlers.update={permissions:['ec2:ModifyInstanceAttribute','ec2:ModifyInstancePlacement','ec2:AttachVolume','ec2:DetachVolume']};
  input.simulate=denied;
  const rows=await permissions(input);
  assert.match(rows[1].resource,/security-group\/sg-new$/);
  assert.equal(rows[3].resource,'*');
  assert.equal(rows.length,8);
  assert.ok(rows.slice(4).every(r=>r.necessity==='NOT_REQUIRED'&&r.severity==='none'));
  input.fieldChanged=()=>false;
  assert.equal((await permissions(input)).length,6);
});

// @verifies DI-028-01
test('Lambda code retrieval depends on version and definite changes',async()=>{
  const Code={S3Bucket:'src',S3Key:'code.zip'};
  const {input,schema}=setup('AWS::Lambda::Function',{Code},'s3:GetObject','s3:GetObjectVersion');
  input.simulate=async r=>reply(r.ActionNames[0]==='s3:GetObject'?'allowed':'explicitDeny');
  const needs=async()=> (await permissions(input)).map(r=>r.necessity);
  assert.deepEqual(await needs(),['REQUIRED','NOT_REQUIRED']);
  assert.ok((await permissions(input)).every(r=>r.severity==='none'));
  Code.S3ObjectVersion='v1';
  assert.deepEqual(await needs(),['POSSIBLE','REQUIRED']);
  assert.equal((await permissions(input))[1].severity,'error');
  delete Code.S3ObjectVersion;
  input.before=structuredClone(input.after);
  input.after.Properties.Timeout=10;
  input.change.handlers=['update'];
  input.change.change='update';
  schema.handlers.update=schema.handlers.create;
  input.simulate=explicit;
  for(const changed of [undefined,()=>false,()=>undefined,()=>true]){
    input.fieldChanged=changed;
    assert.equal((await permissions(input))[0].severity,changed?.()?'error':'warning');
  }
});

// @verifies DI-027-01
test('restore, replica and import plans need not call ordinary create',async()=>{
  for(const [type,props,action] of [
    ['RDS::DBInstance',{DBSnapshotIdentifier:'snap'},'rds:CreateDBInstance'],
    ['RDS::DBInstance',{SourceDBInstanceIdentifier:'src'},'rds:CreateDBInstance'],
    ['RDS::DBCluster',{SourceDBClusterIdentifier:'src'},'rds:CreateDBCluster'],
    ['RDS::DBCluster',{SnapshotIdentifier:'snap'},'rds:CreateDBCluster'],
    ['DynamoDB::Table',{ImportSourceSpecification:{}},'dynamodb:CreateTable']
  ]){
    const {input}=setup('AWS::'+type,props,action,'rds:RestoreDBClusterFromSnapshot');
    assert.ok((await permissions(input)).every(r=>r.necessity==='POSSIBLE'));
    input.after.Properties={};
    assert.equal((await permissions(input))[0].necessity,'REQUIRED');
  }
});

// @verifies DI-082-01
const childType='AWS::CloudFormation::Stack';
const stackArn='arn:aws:cloudformation:us-west-2:123456789012:stack/';
// @verifies DI-029-01
test('scope all CloudFormation operations to the child on create, update and delete',async()=>{
  const {input,env,schema}=setup(childType,{});
  const physical=stackArn+'demo-Unit-deployed/uuid';
  env.stacks.demo={resources:[{logical_id:'Unit',type:childType,physical_id:physical}]};
  input.before=input.after;
  for(const handler of ['create','update','delete']){
    const actions=[handler[0].toUpperCase()+handler.slice(1)+'Stack','DescribeStacks','UpdateTerminationProtection','SetStackPolicy'];
    schema.handlers[handler]={permissions:actions.map(a=>'cloudformation:'+a)};
    input.change={...input.change,handlers:[handler],change:handler};
    input.simulate=async r=>reply(iamPattern(stackArn+'demo-*',r.ResourceArns[0])?'allowed':'implicitDeny');
    const results=await permissions(input);
    assert.equal(results.length,actions.length);
    assert.ok(results.every(f=>f.severity==='none'&&f.resource===(handler==='create'?stackArn+'demo-Unit-*/*':physical)),JSON.stringify(results));
  }
});

// @verifies DI-038-01
test('require PassRole only for a specified child execution role',async()=>{
  const {input}=setup(childType,{},'iam:PassRole');
  input.simulate=denied;
  assert.deepEqual(await permissions(input),[]);
  input.after.Properties.RoleARN=iam+'role/Child';
  const [finding]=await permissions(input);
  assert.equal(finding.resource,iam+'role/Child');
  assert.equal(finding.severity,'error');
});

// @verifies DI-045-01
test('recheck missing conditions even when AWS reports no missing keys',async()=>{
  const key='aws:ResourceTag/team';
  for(const [effect,op,decision,retry,severity] of [
    ['Deny','StringEquals','allowed','explicitDeny','warning'],
    ['Deny','StringEquals','allowed','allowed','none'],
    ['Allow','ForAllValues:StringEquals','allowed',null,'warning'],
    ['Deny','StringNotEquals','explicitDeny','allowed','warning'],
    ['Deny','StringNotEqualsIfExists','explicitDeny','allowed','warning'],
    ['Deny','Null','explicitDeny','explicitDeny','error'],
    ['Allow','Null','implicitDeny','allowed','warning']
  ]){
    const {input,role}=setup('AWS::SQS::Queue',{QueueName:'q'},'sqs:CreateQueue');
    const statement={...grant,Effect:effect,Condition:{[op]:{[op.startsWith('ForAll')?'aws:TagKeys':key]:'false'}}};
    if(retry==='allowed'&&decision==='allowed')statement.Resource='arn:aws:sqs:*:*:other';
    role.policies[0].document.Statement=effect==='Allow'?[statement]:[grant,statement];
    let calls=0;
    input.simulate=async r=>{
      if(!r.ContextEntries)return reply();
      if(++calls===1)return reply(decision,{MissingContextValues:[]});
      const rules=JSON.parse(r.PolicyInputList[0]).Statement;
      assert.ok(rules.every(s=>!s.Condition));
      if(decision==='allowed')assert.equal(rules[1].Resource,statement.Resource);
      else assert.deepEqual(rules,[grant]);
      return reply(retry);
    };
    const [row]=await permissions(input);
    assert.equal(row.severity,severity,op);
    assert.equal(calls,retry?2:1);
  }
});

// @verifies DI-037-01
test('distinguish absent boundary and tags from unknown values and AWS tags',async()=>{
  for(const [key,props,expected] of [
    ['iam:PermissionsBoundary',{},'error'],
    ['iam:PermissionsBoundary',{PermissionsBoundary:'\u0000*'},'warning'],
    ['aws:ResourceTag/team',{Tags:[]},'error'],
    ['aws:ResourceTag/team',{Tags:[{}]},'warning'],
    ['aws:ResourceTag/team',{Tags:[{Key:'Other',Value:'v'}]},'error'],
    ['aws:ResourceTag/team',{Tags:[{Key:'team',Value:'\u0000*'}]},'warning'],
    ['aws:ResourceTag/aws:stack',{},'warning']
  ]){
    const {input,role,schema}=setup('AWS::IAM::Role',{RoleName:'Demo',...props});
    input.before=input.after;
    input.change.handlers=['delete'];
    schema.handlers.delete={permissions:['iam:DeleteRole']};
    role.policies[0].document.Statement.push({...grant,Effect:'Deny',Condition:{Null:{[key]:'true'}}});
    let calls=0;
    input.simulate=async r=>!r.ContextEntries||calls++?reply():reply('explicitDeny');
    const [row]=await permissions(input);
    assert.equal(row.severity,expected,key);
    assert.equal(calls,expected==='error'?1:2);
  }
});

// @verifies DI-046-01
test('distinguish full, partial and disjoint wildcard actions in policies and boundaries',async()=>{
  for(const [effect,field,pattern,decision,severity] of [
    ['Allow','Action','Describe*','allowed','none'],
    ['Allow','Action','DescribeTags','implicitDeny','warning'],
    ['Deny','Action','DescribeTags','allowed','warning'],
    ['Deny','Action','TerminateInstances','allowed','none'],
    ['Deny','NotAction','*Tags','allowed','warning'],
    ['Allow','NotAction','DescribeTags','allowed','warning'],
    ['Deny','Action','DescribeTags','explicitDeny','warning']
  ]){
    const {input,env,role}=setup('AWS::AutoScaling::AutoScalingGroup',{},'autoscaling:Describe*');
    const rule={Effect:effect,Resource:'*',[field]:'AutoScaling:'+pattern};
    const document={Statement:effect==='Allow'?[rule]:[grant,rule]};
    if(field==='NotAction')env.managed_policies[role.boundary_arn='bounds']={document};
    else role.policies[0].document=document;
    input.simulate=async r=>r.ContextEntries?reply(decision):reply();
    const [row]=await permissions(input);
    assert.equal(row.severity,severity,pattern);
    assert.equal(row.message.includes('overlaps'),severity==='warning');
  }
});

// @verifies DI-045-01
test('ignore AWS missing keys from unrelated actions without a second simulation',async()=>{
  const {env,role}=setup();
  role.policies[0].document.Statement=[
    {...grant,Action:'iam:CreateServiceLinkedRole',Condition:{StringEquals:{'iam:AWSServiceName':'x'}}},
    {...grant,Action:'cloudformation:CreateChangeSet',Condition:{StringEquals:{'cloudformation:ImportResourceTypes':'x'}}}
  ];
  let calls=0;
  const check=roleChecks(env,async()=>{
    calls++;
    return reply('implicitDeny',{MissingContextValues:['iam:AWSServiceName','cloudformation:ImportResourceTypes']});
  },arn,'app','Fn','AWS::Lambda::Function');
  const row=await check('logs:PutLogEvents','*');
  assert.equal(calls,1);
  assert.doesNotMatch(row.message,/Missing context/);
});

// @verifies DI-046-01
test('scope automatic wildcard targets by service and compare literal ARN prefixes',async()=>{
  const logs='arn:aws:logs:us-west-2:'+iam.split(':')[4]+':log-group:';
  for(const [effect,field,pattern,target,automatic,expected] of [
    ['Deny','Resource',iam+'role/admin','*',true,'none'],
    ['Deny','Resource',iam+'role/admin','*',false,'warning'],
    ['Deny','Resource',iam+'role/admin',logs+'demo-*',true,'none'],
    ['Deny','Resource',logs+'demo-a',logs+'demo-*',true,'warning'],
    ['Deny','Resource',logs+'other-*',logs+'demo-*',true,'none'],
    ['Allow','NotResource',logs+'demo-?',logs+'demo-*',true,'warning'],
    ['Allow','NotResource',logs+'other',logs+'demo-*',true,'none'],
    ['Deny','NotResource',logs+'demo-a',logs+'demo-*',true,'none']
  ]){
    const {env,role}=setup();
    env.managed_policies[role.boundary_arn='bounds']={document:{Statement:[
      grant,{Effect:effect,NotAction:['iam:Get*'],[field]:pattern}
    ]}};
    const check=roleChecks(env,async()=>reply(),arn,'app','Fn','AWS::Lambda::Function');
    assert.equal((await check('logs:PutLogEvents',target,undefined,false,automatic)).severity,expected,pattern);
  }
});

// @verifies DI-029-01
test('schema tag targets',async suite=>{
  for(const [effect,path,severity] of [
    ['Deny','/properties/UserPoolTags','warning'],
    ['Allow','/properties/UserPoolTags','none'],
    ['Deny','/properties/TagSpecifications/*/Tags','warning']
  ]){
    await suite.test('use the schema tag property for '+effect+' on '+path,async()=>{
      const type='AWS::Cognito::UserPool';
      const {input,env,role,schema}=setup(type,{},'cognito-idp:UpdateUserPool');
      input.before={Type:type,Properties:{UserPoolTags:{env:'prod'}}};
      env.stacks.demo={tags:{},resources:[{logical_id:'Unit',physical_id:'existing'}]};
      schema.tagging={tagProperty:path};
      schema.handlers.update=schema.handlers.create;
      Object.assign(input.change,{change:'update',handlers:['update']});
      const rule={...grant,Effect:effect,Condition:{StringEquals:{'aws:ResourceTag/env':'prod'}}};
      role.policies[0].document.Statement=effect==='Allow'?[rule]:[grant,rule];
      input.simulate=async r=>{
        if(!r.ContextEntries)return reply();
        const statement=JSON.parse(r.PolicyInputList[0]).Statement.at(-1);
        const matches=!statement.Condition||context(r)['aws:ResourceTag/env']==='prod';
        return reply(effect==='Deny'?(matches?'explicitDeny':'allowed'):(matches?'allowed':'implicitDeny'));
      };
      const [row]=await permissions(input);
      assert.equal(row.severity,severity);
      if(path.includes('/*/'))assert.match(row.message,/Missing context/);
      else {
        assert.equal(row.decision,effect==='Deny'?'explicitDeny':'allowed');
        assert.doesNotMatch(row.message,/Missing context/);
      }
    });
  }
});

// @verifies DI-047-01
test('variable NotResource exclusions',async suite=>{
  for(const fixed of [false,true]){
    await suite.test('relax only variable NotResource exclusions, fixed target '+fixed,async()=>{
      const {role,env}=setup();
      const target=iam+'role/Example',variable=iam+'role/${aws:PrincipalTag/team}';
      role.policies[0].document.Statement.push({Effect:'Deny',Action:'*',NotResource:fixed?[target,variable]:variable});
      let calls=0;
      const check=roleChecks(env,async r=>{
        if(++calls===1)return reply('allowed');
        const [,deny]=JSON.parse(r.PolicyInputList[0]).Statement;
        if(fixed)assert.deepEqual(deny.NotResource,[target]);
        else {
          assert.equal(deny.NotResource,undefined);
          assert.equal(deny.Resource,'*');
        }
        return reply(fixed?'allowed':'explicitDeny');
      },arn,'app','Fn','AWS::Lambda::Function');
      const row=await check('iam:GetRole',target);
      assert.equal(calls,2);
      assert.equal(row.severity,fixed?'none':'warning');
    });
  }
});

// @verifies DI-086-01 FR-012-01
test('attribute denial candidates and simulator matches without guessing a cause',async()=>{
  const {role,env}=setup();
  const deny={...grant,Effect:'Deny'};
  role.policies[0].document.Statement=[grant,{...deny,Sid:'Guard'},deny];
  role.managed_policy_arns=['managed'];
  role.boundary_arn='limit';
  env.managed_policies={managed:{document:{Statement:deny}},limit:{document:{Statement:[grant,deny]}}};
  const check=(more={},decision='explicitDeny')=>roleChecks(env,async()=>reply(decision,more),arn,'demo','Job','AWS::Lambda::Function')('iam:GetRole',arn);
  const candidates=[{policy:'base',statement:'Guard'},{policy:'base',statement:2},{policy:'managed',statement:0},
    {policy:'limit',statement:1,boundary:true}];
  for(const MatchedStatements of [undefined,{},[null],[{SourcePolicyId:'unexpected'}],
    ...[{Line:2,Column:1},{Line:1,Column:9999}].map(StartPosition=>[{SourcePolicyId:'PolicyInputList.1',StartPosition}])]){
    const f=await check({MatchedStatements});
    assert.deepEqual(f.policies,candidates);
    assert.doesNotMatch(f.message,/Guard|statement/);
  }
  const match={SourcePolicyId:'PolicyInputList.2'};
  const specific=await check({ResourceSpecificResults:[{MatchedStatements:[match]}]});
  assert.deepEqual(specific.policies,[candidates[2]]);
  assert.match(specific.message,/Policy managed, statement 0/);
  const Column=JSON.stringify(role.policies[0].document).lastIndexOf(JSON.stringify(deny));
  for(const StartPosition of [{Line:2,Column},{Line:1,Column:JSON.stringify(role.policies[0].document).indexOf(JSON.stringify(grant))}]){
    const row=await check({MatchedStatements:[{SourcePolicyId:'PolicyInputList.1',StartPosition}]});
    assert.deepEqual(row.policies,candidates);
  }
  const exact=await check({MatchedStatements:[{SourcePolicyId:'PolicyInputList.1',StartPosition:{Line:1,Column}},match]});
  assert.deepEqual(exact.policies,[candidates[1],candidates[2]]);
  assert.match(exact.message,/Policy base, statement 2/);
  assert.doesNotMatch(exact.message,/managed/);
  assert.equal((await check({},'implicitDeny')).policies,undefined);
});

// @verifies DI-086-01 FR-012-01
test('context, scoped denials and partial action warnings retain original statement indices',async()=>{
  const {role,env}=setup();
  const deny={...grant,Effect:'Deny'};
  const check=(statement,action='iam:GetRole',target=arn)=>{
    role.policies[0].document.Statement=[grant,{...deny,Action:'s3:*'},statement];
    return roleChecks(env,async req=>reply(req.PolicyInputList[0].includes('"Condition"')?'allowed':
      statement.Condition?'explicitDeny':'allowed'),arn,'demo','Job','AWS::Lambda::Function')(action,target);
  };
  for(const f of [
    await check({...deny,Condition:{StringEquals:{'aws:PrincipalTag/team':'test'}}}),
    await check({...deny,Action:'iam:GetRole'},'iam:Get*'),
    await check({...deny,Resource:arn},'iam:GetRole',iam+'role/*')
  ]){
    assert.equal(f.severity,'warning');
    assert.deepEqual(f.policies,[{policy:'base',statement:2}]);
  }
});

// @verifies DI-046-01
test('resource globs intersect only when a common string exists',()=>{
  const fn='arn:aws:lambda:us-east-1:123456789012:function:x-app:*';
  for(const [left,right,expected] of [
    ['arn:aws:lambda:us-east-1:123456789012:function:demo:*','arn:aws:lambda:*:function:demo:9',true],
    [fn,'arn:aws:lambda:*:123456789012:function:x-bootstrap-*',false],
    [fn,'arn:aws:lambda:*:123456789012:function:x-*',true],
    [fn,'arn:aws:lambda:*:*:function:x-app',false],
    [fn,'arn:aws:lambda:*:123456789012:*',true],
    [fn,'arn:aws:lambda:*',true],
    ['arn:aws:s3:::bucket/*','arn:aws:s3:::bucket/logs/*',true],
    [fn,'arn:aws:lambda:${aws:RequestedRegion}:123456789012:function:x-bootstrap-*',false],
    [fn,'arn:*:lambda:*:123456789012:function:x-bootstrap-*',true],
    ['arn:aws:lambda:*:123:function:x-bootstrap-*','arn:aws:lambda:us-east-1:123:function:x-app:1',false],
    ['a*b?','a?*c',true],['a*b','a*c',false],['a?b','ab',false],
    ['abc*','*bcd',true],['ab*cd','a*d',true],['abc?','*abcd?',false],
    ['a${aws:username}b','ab',true],['a${aws:username}b','*c',false],['*','',true],
    ['a*b','a:x:b',true],['A*','a*',false]
  ]){
    assert.equal(resourcePatternsOverlap(left,right),expected,left+' / '+right);
    assert.equal(resourcePatternsOverlap(right,left),expected);
  }
});

// @verifies DI-046-01
test('short resource globs agree with exhaustive matching',()=>{
  let seed=54;
  const pick=n=>(seed=(Math.imul(seed,1664525)+1013904223)>>>0)%n;
  const pattern=()=>Array.from({length:pick(4096)>>>10},()=> 'ab?*'[pick(4096)>>>10]).join('');
  // A shortest witness consumes at least one non-star per character.
  const words=[''];
  for(let i=0;i<63;i++)words.push(words[i]+'a',words[i]+'b');
  const matcher=s=>new RegExp('^'+s.replaceAll('?', '.').replaceAll('*','.*')+'$');
  for(let i=0;i<500;i++){
    const a=pattern(),b=pattern(),x=matcher(a),y=matcher(b);
    assert.equal(resourcePatternsOverlap(a,b),words.some(w=>x.test(w)&&y.test(w)),a+' / '+b);
  }
});

// @verifies DI-028-01 DI-029-01
test('distinguish absent, changed and unknown settings on both sides of updates',async()=>{
  for(const [type,key,action] of [
    ['AWS::Lambda::Function','CapacityProviderConfig','lambda:PassCapacityProvider'],
    ['AWS::Lambda::Version','RuntimePolicy','lambda:PutRuntimeManagementConfig'],
    ['AWS::Lambda::Version','FunctionScalingConfig','lambda:PutFunctionScalingConfig'],
    ['AWS::Lambda::Version','ProvisionedConcurrencyConfig','lambda:PutProvisionedConcurrencyConfig'],
    ['AWS::Lambda::Alias','ProvisionedConcurrencyConfig','lambda:PutProvisionedConcurrencyConfig'],
    ['AWS::ApplicationSignals::ServiceLevelObjective','ExclusionWindows','application-signals:BatchUpdateExclusionWindows'],
  ]){
    const {input,schema}=setup(type,{},action);
    input.before={Type:type,Properties:{}};
    input.change.handlers=['update'];
    schema.handlers.update=schema.handlers.create;
    input.fieldChanged=k=>k===key;
    const need=async()=> (await permissions(input))[0].necessity;
    assert.equal(await need(),'NOT_REQUIRED');
    input.before.Properties[key]={Value:1};
    assert.equal(await need(),type==='AWS::Lambda::Alias'?'POSSIBLE':'REQUIRED');
    input.after.Properties[key]={Value:'\0*'};
    assert.equal(await need(),'REQUIRED');
    input.after.Properties[key]='\0*';
    assert.equal(await need(),'REQUIRED');
  }
});


// @verifies DI-028-01
test('RUM reads remain possible for either metric source and never become required',async()=>{
  const {input,schema}=setup('AWS::ApplicationSignals::ServiceLevelObjective',{},'rum:GetAppMonitor','rum:BatchGetRumMetricDefinitions');
  schema.handlers.update=schema.handlers.create;
  const check=async n=>assert.deepEqual((await permissions(input)).map(r=>r.necessity),[n,n]);
  await check('NOT_REQUIRED');
  for(const prefix of ['','RequestBased'])for(const key of ['MetricSource','KeyAttributes','CompositeSliConfig']){
    input.before={Properties:{[prefix+'Sli']:{[prefix+'SliMetric']:{[key]:{}}}}};
    Object.assign(input.change,{change:'create',handlers:['create']});
    await check('NOT_REQUIRED');
    Object.assign(input.change,{change:'update',handlers:['update']});
    await check('POSSIBLE');
  }
  delete input.before;
  input.after.Properties.Sli='\0*';
  await check('POSSIBLE');
});

// @verifies DI-029-01
test('CodeDeploy reads update policy names only for supported resource types',async()=>{
  const {input}=setup('AWS::Lambda::Alias',{},...['CreateDeployment','GetDeployment','GetDeploymentGroup','GetDeploymentConfig','StopDeployment'].map(a=>'codedeploy:'+a));
  assert.ok((await permissions(input)).every(r=>r.necessity==='NOT_REQUIRED'));
  const policy={ApplicationName:'demo',DeploymentGroupName:'blue'};
  input.after.UpdatePolicy={CodeDeployLambdaAliasUpdate:policy};
  const prefix='arn:aws:codedeploy:us-west-2:123456789012:';
  const group=prefix+'deploymentgroup:demo/blue';
  assert.equal((await permissions(input))[3].resource,'*');
  input.deploymentGroups={after:new Map([['blue',{ApplicationName:'demo',DeploymentConfigName:'rollout'}]])};
  const rows=await permissions(input);
  assert.deepEqual(rows.map(r=>r.resource),[group,group,group,prefix+'deploymentconfig:rollout','*']);
  assert.ok(rows.every(r=>r.necessity==='REQUIRED'));
  policy.ApplicationName='\0*';
  const [row]=await permissions(input);
  assert.equal(row.resource,'*');
  assert.equal(row.necessity,'REQUIRED');
});

// @verifies DI-029-01
test('version, dashboard and SLO actions use a single applicable ARN',async()=>{
  const fn='arn:aws:lambda:us-west-2:123456789012:function:demo';
  for(const FunctionName of [fn,'demo','\0*']){
    const {input}=setup('AWS::Lambda::Version',{FunctionName},'lambda:PublishVersion','lambda:ListVersionsByFunction','lambda:GetFunction');
    assert.deepEqual((await permissions(input)).map(r=>r.resource),FunctionName==='\0*'?['*','*','*']:[fn,fn,fn+':*']);
  }
  for(const [type,props,action,arn] of [
    ['AWS::CloudWatch::Dashboard',{DashboardName:'demo'},'cloudwatch:PutDashboard','arn:aws:cloudwatch::123456789012:dashboard/demo'],
    ['AWS::ApplicationSignals::ServiceLevelObjective',{Name:'demo'},'application-signals:GetServiceLevelObjective','arn:aws:application-signals:us-west-2:123456789012:slo/demo'],
  ]){
    const {input,schema,env}=setup(type,props,action);
    assert.equal((await permissions(input))[0].resource,arn);
    input.change.handlers=['update'];
    schema.handlers.update=schema.handlers.create;
    env.stacks.demo={resources:[{logical_id:'Unit',physical_id:arn+'-observed'}]};
    assert.equal((await permissions(input))[0].resource,arn+'-observed');
  }
});

// @verifies DI-064-01
test('only local SAM updates reuse the previous bucket and keep denials uncertain',async()=>{
  const {input,env,schema}=setup('AWS::Lambda::Function',{},'s3:GetObject');
  const expand=CodeUri=>expandSam({Resources:{Unit:{Type:'AWS::Serverless::Function',Properties:{
    CodeUri,Runtime:'nodejs22.x',Handler:'index.handler',
  }}}},{},env,[]).Resources.Unit;
  input.after=expand('./src');
  input.before={Properties:{Code:{S3Bucket:'previous',S3Key:'old.zip'}}};
  assert.equal((await permissions(input))[0].resource,'arn:aws:s3:::*/*');
  input.change.handlers=['update'];
  schema.handlers.update=schema.handlers.create;
  input.simulate=explicit;
  const [row]=await permissions(input);
  assert.equal(row.resource,'arn:aws:s3:::previous/*');
  assert.equal(row.severity,'warning');
  input.before.Properties.Code.S3Bucket='\0*';
  assert.equal((await permissions(input))[0].resource,'arn:aws:s3:::*/*');
  input.after=expand('s3://other/new.zip');
  assert.equal((await permissions(input))[0].resource,'arn:aws:s3:::other/new.zip');
});

// @verifies DI-028-01
test('unresolved references inside specified properties preserve required operations',async()=>{
  const keyArn='arn:aws:kms:us-west-2:123456789012:key/\0*\u0002[demo:Key]';
  const {input,schema}=setup('AWS::Lambda::Function',
    {VpcConfig:{SubnetIds:['\0*']},KmsKeyArn:keyArn},'ec2:DescribeVpcs','kms:Decrypt');
  const needs=async()=> (await permissions(input)).map(r=>r.necessity);
  assert.deepEqual(await needs(),['REQUIRED','REQUIRED']);
  input.before={Properties:{VpcConfig:{SubnetIds:['old']},KmsKeyArn:keyArn}};
  input.change.handlers=['update'];
  schema.handlers.update=schema.handlers.create;
  input.fieldChanged=k=>k==='VpcConfig';
  assert.deepEqual(await needs(),['REQUIRED','POSSIBLE']);
  input.before.Properties.VpcConfig='\0*';
  assert.equal((await needs())[0],'REQUIRED');

  const bucket=setup('AWS::S3::Bucket',{BucketName:'demo',BucketEncryption:{
    ServerSideEncryptionConfiguration:[{ServerSideEncryptionByDefault:{SSEAlgorithm:'aws:kms',KMSMasterKeyID:keyArn}}],
  }},'s3:PutEncryptionConfiguration');
  bucket.input.simulate=explicit;
  const [row]=await permissions(bucket.input);
  assert.equal(row.necessity,'REQUIRED');
  assert.equal(row.severity,'error');
});

// @verifies DI-028-01
test('an unresolved GetAtt Key.Arn still specifies the log group KmsKeyId',async()=>{
  const {input}=setup('AWS::Logs::LogGroup',{LogGroupName:'demo',KmsKeyId:'\0*'},'logs:AssociateKmsKey');
  input.simulate=explicit;
  const [row]=await permissions(input);
  assert.equal(row.necessity,'REQUIRED');
  assert.equal(row.severity,'error');
});

// @verifies DI-028-01
test('API Gateway operations listed in tagging permissions still matter without tags',async()=>{
  const tagging={permissions:['apigateway:PUT','apigateway:DELETE','apigateway:POST']};
  for(const [kind,handler,verb] of [
    ['Api','delete','DELETE'],['Api','update','PATCH'],['Api','update','PUT'],['Stage','create','POST'],
  ]){
    const action='apigateway:'+verb;
    const props=kind==='Api'?{Name:'demo',ProtocolType:'HTTP'}:{ApiId:'demo',StageName:'test'};
    const {input,schema}=setup('AWS::ApiGatewayV2::'+kind,props,action);
    schema.tagging=tagging;
    schema.handlers[handler]=schema.handlers.create;
    input.change.change=handler;
    input.change.handlers=[handler];
    if(handler!=='create')input.before={...input.after,Properties:{...props,Name:'previous'}};
    if(handler==='delete')delete input.after;
    input.simulate=explicit;
    const rows=await permissions(input);
    assert.ok(rows.some(r=>r.action===action && r.severity!=='none'),action);
  }
});

// @verifies DI-028-01
test('an unresolved role tag value does not weaken a TagRole denial',async()=>{
  const {input,schema}=setup('AWS::IAM::Role',{RoleName:'demo',Tags:[{Key:'Source',Value:'\0*'}]},'iam:TagRole');
  schema.tagging={permissions:['iam:TagRole']};
  input.simulate=explicit;
  const [row]=await permissions(input);
  assert.equal(row.necessity,'REQUIRED');
  assert.equal(row.severity,'error');
});

// @verifies DI-033-01
test('an untagged secret retains a warning for a denied TagResource',async()=>{
  const {input,schema}=setup('AWS::SecretsManager::Secret',{Name:'demo'},'secretsmanager:TagResource');
  schema.tagging={permissions:['secretsmanager:TagResource']};
  input.simulate=explicit;
  const [row]=await permissions(input);
  assert.equal(row.necessity,'POSSIBLE');
  assert.equal(row.severity,'warning');
});

// @verifies DI-028-01
test('Lambda configuration reads remain possible regardless of the setting',async()=>{
  for(const [kind,key,action] of [
    ['Version','ProvisionedConcurrencyConfig','lambda:GetProvisionedConcurrencyConfig'],
    ['Version','RuntimePolicy','lambda:GetRuntimeManagementConfig'],
    ['Alias','ProvisionedConcurrencyConfig','lambda:GetProvisionedConcurrencyConfig'],
  ]){
    const {input,schema}=setup('AWS::Lambda::'+kind,{FunctionName:'demo',Name:'live'},action);
    const need=async()=> (await permissions(input))[0].necessity;
    assert.equal(await need(),'POSSIBLE');
    input.before=structuredClone(input.after);
    input.change.handlers=['update'];
    input.change.change='update';
    schema.handlers.update=schema.handlers.create;
    input.fieldChanged=k=>k===key;
    input.after.Properties[key]={Value:1};
    assert.equal(await need(),'POSSIBLE');
  }
});

// @verifies DI-027-01
test('omit actions no longer listed for Lambda functions and S3 buckets',()=>{
  for(const a of ['ecr:GetRepositoryPolicy','ecr:SetRepositoryPolicy','elasticfilesystem:DescribeAccessPoints'])
    assert.equal(propertyMap.has('AWS::Lambda::Function/'+a),false);
  assert.equal(propertyMap.has('AWS::S3::Bucket/s3:DeleteBucketTagging'),false);
});

// @verifies DI-029-01
test('scope RDS cluster parameter groups to cluster operations',async()=>{
  for(const action of ['CreateDBCluster','ModifyDBCluster','CreateDBInstance','ModifyDBInstance']){
    const {input,schema}=setup('AWS::RDS::DBCluster',{DBClusterIdentifier:'demo',DBClusterParameterGroupName:'group',
      DBSubnetGroupName:'net',OptionGroupName:'option',DBInstanceParameterGroupName:'instance'},'rds:'+action);
    if(action.startsWith('Modify')){
      schema.handlers.update=schema.handlers.create;
      input.before={Properties:{}};
      Object.assign(input.change,{change:'update',handlers:['update']});
    }
    const expected=['cluster:demo','subgrp:net','og:option'];
    if(action.endsWith('Cluster'))expected.push('cluster-pg:group');
    if(action==='ModifyDBCluster')expected.push('pg:instance');
    assert.deepEqual((await permissions(input)).map(r=>r.resource),expected.map(p=>'arn:aws:rds:us-west-2:123456789012:'+p),action);
  }
});

// @verifies DI-028-01
test('evaluate a changed CORS configuration once under its IAM action',async()=>{
  const action='s3:PutBucketCORS';
  for(const Effect of ['Allow','Deny']){
    const {input,role,schema}=setup('AWS::S3::Bucket',{BucketName:'demo',CorsConfiguration:{}});
    schema.handlers.update={permissions:['s3:DeleteBucketCors',action]};
    input.before={Properties:{BucketName:'demo'}};
    Object.assign(input.change,{change:'update',handlers:['update']});
    input.fieldChanged=k=>k==='CorsConfiguration';
    role.policies[0].document.Statement=[{Effect,Action:action,Resource:'*'}];
    let evaluations=0;
    input.simulate=async request=>{
      assert.deepEqual(request.ActionNames,[action]);
      if(!request.ContextEntries)return reply();
      evaluations++;
      return reply(Effect==='Allow'?'allowed':'explicitDeny');
    };
    const rows=await permissions(input);
    assert.equal(evaluations,1);
    assert.deepEqual(rows.map(r=>[r.action,r.necessity,r.severity]),[[action,'REQUIRED',Effect==='Allow'?'none':'error']]);
  }
});

// @verifies DI-029-01
test('map metadata reads on DynamoDB imports to GetObject',async()=>{
  const {input}=setup('AWS::DynamoDB::Table',{ImportSourceSpecification:{}},'s3:GetObjectMetadata');
  const rows=await permissions(input);
  assert.deepEqual([...new Set(rows.map(r=>r.action))],['s3:GetObject']);
  assert.ok(rows.every(r=>r.necessity==='REQUIRED'));
});

// @verifies DI-031-01
test('probe only concrete foreign resource types and keep every uncertain exclusion',async()=>{
  const other='arn:aws:iam::*:role/x-*';
  async function run(pattern,decision=()=> 'implicitDeny',notResource=false,action='sts:AssumeRole'){
    const {env,role}=setup();
    role.policies[0].document.Statement.push(notResource?
      {Effect:'Allow',Action:'*',NotResource:pattern}:{Effect:'Deny',NotAction:'iam:ListRoles',Resource:pattern});
    const calls=[];
    const simulate=async request=>{
      if(request.ContextEntries)return reply();
      calls.push(request.ResourceArns[0]);
      return reply(decision(calls.at(-1)));
    };
    const row=await roleChecks(env,simulate,arn,'demo','Unit','Example')(action,'*');
    return {calls,severity:row.severity};
  }
  const globalRole='arn:aws:iam:*:123456789012:role/x';
  const assume=await run(globalRole,r=>r===iam+'role/x'?'allowed':'implicitDeny');
  assert.deepEqual(assume,{calls:['arn:aws:iam:us-west-2:123456789012:role/x',iam+'role/x'],severity:'warning'});
  const appRunner='arn:aws:apprunner:*:*:service/*prod*';
  assert.deepEqual(await run(appRunner,undefined,false,'wafv2:AssociateWebACL'),{calls:[],severity:'warning'});
  const middle='arn:aws:elasticloadbalancing:*:*:loadbalancer/*/my-alb/*';
  assert.deepEqual(await run(middle,undefined,false,'wafv2:AssociateWebACL'),{calls:[],severity:'warning'});
  const stack=await run('arn:aws:cloudformation:*:*:stack/x-*/*');
  assert.equal(stack.severity,'none');
  assert.deepEqual(stack.calls,['x','x/x','x/x/x','x:x','x/x:x'].map(x=>
    'arn:aws:cloudformation:us-west-2:123456789012:stack/x-'+x+'/'+x));
  const elb='arn:aws:elasticloadbalancing:*:*:loadbalancer/*';
  const match=r=>r.endsWith(':loadbalancer/app/x/x')?'allowed':'implicitDeny';
  assert.equal((await run(elb,match,false,'wafv2:AssociateWebACL')).severity,'warning');
  const probes=['x','x/x','x/x/x','x:x','x/x:x'].map(x=>iam+'role/x-'+x);
  assert.deepEqual(await run(other),{calls:probes,severity:'none'});
  assert.deepEqual(await run(other,undefined,true),{calls:probes,severity:'none'});
  for(const target of probes){
    const allowed=value=>value===target?'allowed':'implicitDeny';
    assert.equal((await run(other,allowed)).severity,'warning');
    assert.equal((await run(other,allowed,true)).severity,'warning');
  }
  for(const value of [iam+'*',iam+'r?le/a',iam+'$'+'{aws:tag}/a','arn:aws:*::*:role/a',
      'arn:aws:sts:::role/a','arn:aws:iam',[other,'arn:aws:sts:::role/a']])
    assert.deepEqual(await run(value),{calls:[],severity:'warning'});
  assert.equal((await run(other,()=>{throw Error('unavailable');})).severity,'warning');
  assert.equal((await run(other,()=> 'explicitDeny')).severity,'warning');
  assert.equal((await run([other,iam+'role/ok'],r=>r.endsWith('/ok')?'allowed':'implicitDeny')).severity,'warning');
  const multi='arn:aws:lambda:*:*:function:a-?-$'+'{aws:username}-*';
  assert.deepEqual((await run(multi)).calls,['x','x/x','x/x/x','x:x','x/x:x'].map(x=>
    'arn:aws:lambda:us-west-2:123456789012:function:a-'+x+'-'+x+'-'+x));
});

// @verifies DI-031-01
test('batch applicability probes across matching stack resources and operations',async()=>{
  const {simulator}=await import('../dist/simulation.js');
  const actions=['kms:Decrypt','ec2:DescribeVpcs','cloudwatch:GetMetricData'];
  const {input,role}=setup('AWS::Example::Unit',{},...actions);
  role.policies[0].document.Statement.push({Effect:'Deny',NotAction:'iam:ListRoles',Resource:'arn:aws:iam::*:role/x-*'});
  const calls=[];
  input.simulate=simulator({async call(_,r){
    calls.push(r);
    return {EvaluationResults:r.ActionNames.map(EvalActionName=>({EvalActionName,EvalDecision:r.ContextEntries?'allowed':'implicitDeny'}))};
  }});
  const rows=(await Promise.all(Array.from({length:10},(_,i)=>
    permissions({...input,change:{...input.change,logicalId:'Unit'+i}})))).flat();
  assert.equal(rows.length,30);
  assert.ok(rows.every(r=>r.severity==='none'));
  assert.equal(calls.length,6);
  for(const call of calls)assert.deepEqual(call.ActionNames,actions);
});

// @verifies DI-028-01
test('only customer-managed runtime configuration needs an alias association',async()=>{
  for(const [props,expected] of [[{Runtime:'nodejs22.x'},'NOT_REQUIRED'],[{RuntimeConfig:{}},'REQUIRED']]){
    const {input}=setup('AWS::Lambda::Function',props,'lambda:AssociateRuntimeAlias');
    assert.equal((await permissions(input))[0].necessity,expected);
  }
});

// @verifies DI-029-01
test('complete missing trailing ARN fields before comparing resources',()=>{
  const fn='arn:aws:lambda:us-east-1:123456789012:function:demo';
  assert.equal(resourcePatternsOverlap(fn,'arn:aws:lambda'),true);
  assert.equal(resourcePatternsOverlap('arn:aws:lambda:us-east-1:123456789012',fn),true);
  assert.equal(resourcePatternsOverlap(fn,'arn:aws:iam'),false);
});

// @verifies DI-086-01
test('attribute both IAM matches by zero-based columns in the submitted policy',async()=>{
  const {role,env}=setup();
  role.policies[0].document={Version:'2012-10-17',Statement:[grant,
    {Sid:'KeepOne',Effect:'Deny',Action:'sqs:*',Resource:'*'},
    {Effect:'Deny',Action:'sqs:Send*',Resource:'*'}]};
  const match=(start,end)=>({SourcePolicyId:'PolicyInputList.1',SourcePolicyType:'IAM Policy',
    StartPosition:{Line:1,Column:start},EndPosition:{Line:1,Column:end}});
  const simulate=async req=>{
    assert.equal(req.PolicyInputList[0].length,205);
    return reply('explicitDeny',{MatchedStatements:[match(150,204),match(84,150)]});
  };
  const f=await roleChecks(env,simulate,arn,'demo','Job','AWS::Lambda::Function')('sqs:SendMessage',arn);
  assert.deepEqual(f.policies,[{policy:'base',statement:2},{policy:'base',statement:'KeepOne'}]);
  assert.match(f.message,/Policy base, statement 2/);
});

// @verifies DI-028-01
test('match update permissions to property additions, changes and removals',async()=>{
  const R='REQUIRED', P='POSSIBLE', N='NOT_REQUIRED';
  async function check(type,key,actions,old,next,expected,changed=true){
    const name={'Logs::LogGroup':'LogGroupName','IAM::Role':'RoleName','S3::Bucket':'BucketName',
      'Lambda::Function':'FunctionName','CodeBuild::Project':'Name'}[type];
    const props=value=>value===undefined?{[name]:'demo'}:{[name]:'demo',[key]:value};
    const {input,schema}=setup('AWS::'+type,props(next),...actions);
    input.before={Properties:props(old)};
    input.fieldChanged=k=>k===key?(changed??undefined):false;
    Object.assign(input.change,{change:'update',handlers:['update']});
    schema.handlers.update=schema.handlers.create;
    input.simulate=explicit;
    const rows=await permissions(input);
    assert.deepEqual(rows.map(r=>r.necessity),expected,key);
    assert.ok(rows.every(r=>r.severity===(r.necessity===R?'error':r.necessity===P?'warning':'none')),JSON.stringify(rows));
  }
  const logs='Logs::LogGroup';
  const retention=['logs:DeleteRetentionPolicy','logs:PutRetentionPolicy'];
  const webhook=['codebuild:DeleteWebhook','codebuild:CreateWebhook','codebuild:UpdateWebhook'];
  for(const [old,next,remove,create,put,changed] of [
    [7,14,P,P,R,true],[7,undefined,R,P,P,true],[undefined,14,P,R,R,true],
    [7,7,P,P,P,false],[7,'\0*',P,P,P,null],[undefined,'\0*',P,R,R,true]
  ]){
    await check(logs,'RetentionInDays',retention,old,next,[remove,put],changed);
    const trigger=value=>value===undefined?undefined:{Webhook:true,BranchFilter:String(value)};
    await check('CodeBuild::Project','Triggers',webhook,trigger(old),trigger(next),[remove,create,put],changed);
  }
  await check('Lambda::Function','CodeSigningConfigArn',['lambda:GetCodeSigningConfig'],'arn',undefined,[R]);
  await check('Lambda::Function','Code',['s3:GetObject'],{},'\0*',[P]);
  await check(logs,'KmsKeyId',['logs:DisassociateKmsKey'],undefined,'key',[P]);
  await check('Lambda::Function','ReservedConcurrentExecutions',['lambda:DeleteFunctionConcurrency'],1,2,[P]);
  await check('IAM::Role','Tags',['iam:UntagRole'],undefined,[{Key:'k',Value:'v'}],[P]);
  await check('S3::Bucket','WebsiteConfiguration',['s3:DeleteBucketWebsite'],{IndexDocument:'a'},{IndexDocument:'b'},[P]);
  await check('S3::Bucket','CorsConfiguration',['s3:PutBucketCORS'],{},undefined,[R]);
  await check(logs,'FieldIndexPolicies',['logs:DeleteIndexPolicy'],[],[{}],[P]);
  await check(logs,'ResourcePolicyDocument',['logs:DeleteResourcePolicy','logs:PutResourcePolicy'],{}, {Statement:[]},[P,R]);
  const dependent=['logs:PutResourcePolicy','firehose:TagDeliveryStream','logs:CreateLogDelivery','logs:PutDataProtectionPolicy'];
  await check(logs,'DataProtectionPolicy',dependent,{}, {Name:'new'},[P,P,P,R]);
  await check(logs,'DataProtectionPolicy',dependent,undefined,undefined,[N,N,N,N]);
  await check('EC2::SecurityGroup','SecurityGroupIngress',['ec2:UpdateSecurityGroupRuleDescriptionsIngress'],
    [{IpProtocol:'tcp'}],[{IpProtocol:'tcp'},{IpProtocol:'udp'}],[P]);
  await check('RDS::DBInstance','AutomaticBackupReplicationRegion',['rds:StopDBInstanceAutomatedBackupsReplication'],undefined,'us-west-2',[P]);
  await check('IAM::User','LoginProfile',['iam:UpdateLoginProfile'],undefined,{PasswordResetRequired:true},[P]);
  await check('IAM::User','Groups',['iam:AddUserToGroup'],['A','B'],['B'],[P]);
  await check('IAM::OIDCProvider','ClientIdList',['iam:AddClientIDToOpenIDConnectProvider'],['A','B'],['B'],[P,P]);
  await check('ECS::Cluster','ClusterSettings',['ecs:UpdateClusterSettings'],
    [{Name:'containerInsights',Value:'enabled'}],[{Name:'containerInsights',Value:'enhanced'}],[P]);
  await check('Lambda::Function','CapacityProviderConfig',['lambda:PublishVersion'],undefined,{},[P]);
  await check('Lambda::Function','PublishToLatestPublished',['lambda:PublishVersion'],false,undefined,[P]);
  await check('Lambda::Function','MemorySize',['lambda:PutFunctionScalingConfig','lambda:PublishVersion'],128,256,[N,N]);
});

// @verifies DI-028-01
test('compare effective tags and volumes by key when only the tested permission is missing',async()=>{
  const tag='iam:TagRole',untag='iam:UntagRole',put='s3:PutBucketTagging';
  const detach='ec2:DetachVolume',attach='ec2:AttachVolume';
  const R='REQUIRED',P='POSSIBLE',N='NOT_REQUIRED';
  async function check(missing,need,old={},next={},previous={},tags={}){
    const [type,actions,base]=missing===put?['AWS::S3::Bucket',[put],{BucketName:'fixture'}]:
      missing.startsWith('iam:')?['AWS::IAM::Role',[tag,untag],{RoleName:'Worker'}]:
      ['AWS::EC2::Instance',[attach,detach],{}];
    const {input,env,schema,role}=setup(type,{...base,...next},...actions);
    role.policies[0].document.Statement=[{Effect:'Allow',NotAction:missing,Resource:'*'}];
    env.stacks.demo={tags:previous,resources:[{logical_id:'Unit',type,physical_id:base.BucketName??base.RoleName??'i-1'}]};
    input.before={Type:type,Properties:{...base,...old}};
    input.tags=tags;
    Object.assign(input.change,{change:'update',handlers:['update']});
    schema.handlers.update=schema.handlers.create;
    input.simulate=async r=>reply(r.ContextEntries && r.ActionNames[0]===missing?'implicitDeny':'allowed');
    const rows=(await permissions(input)).filter(row=>row.action===missing);
    assert.ok(rows.length,missing);
    for(const row of rows)assert.deepEqual([row.necessity,row.severity],
      [need,need===N?'none':need===P || missing===put?'warning':'error'],JSON.stringify(row));
  }
  const stack={Stage:'prod'},description={Description:'new'};
  for(const action of [untag,tag]){
    await check(action,P,{},description,stack,stack);
    await check(action,N,{},description);
  }
  await check(put,P,{},{CorsConfiguration:{CorsRules:[]}},stack,stack);
  await check(tag,R,{},description,{},stack);
  await check(untag,R,{},description,stack,{});
  const a={Key:'Stage',Value:'dev'},b={Key:'Name',Value:'worker'};
  await check(untag,R,{Tags:[a,b]},{Tags:[a]});
  await check(put,R,{Tags:[a,b]},{Tags:[a]});
  const v={VolumeId:'vol-1',Device:'/dev/sdf'},w={VolumeId:'vol-2',Device:'/dev/sdg'};
  await check(detach,R,{Volumes:[v,w]},{Volumes:[v]});
  await check(attach,R,{Volumes:[v]},{Volumes:[{...v,Device:'/dev/sdh'}]});
  await check(detach,R,{Volumes:[v]},{Volumes:[{...v,Device:'/dev/sdh'}]});
  await check(detach,P,{Volumes:[v]},{Volumes:[{...v,Device:'\0*'}]});
  await check(detach,P,{Volumes:[v]},{Volumes:[v,w]});
  await check(attach,P,{Volumes:[v,w]},{Volumes:[w,v]});
  for(const action of [tag,untag]){
    await check(action,action===tag?R:P,{Tags:[a]},{Tags:[{...a,Value:'test'}]});
    await check(action,P,{Tags:[a,b]},{Tags:[b,a]},stack,{});
    await check(action,P,{Tags:[a]},{Tags:{Stage:'\0*'}});
    await check(action,P,{Tags:[a]},{Tags:[{Key:'\0*',Value:'test'}]});
    await check(action,P,{Tags:[a]},{Tags:'\0*'});
  }
  await check(tag,R,{},{Tags:[{...a,Value:'\0*'}]});
  const lost={Key:'Stage',Value:'??'},prod={Key:'Stage',Value:'本番'};
  const oldKey={Key:'??',Value:'prod'},envKey={Key:'環境',Value:'prod'};
  const count={Key:'Count',Value:1};
  await check(tag,P,{Tags:[lost]},{...description,Tags:[prod]});
  await check(put,P,{Tags:[lost]},{CorsConfiguration:{CorsRules:[]},Tags:[prod]});
  for(const action of [tag,untag]){
    await check(action,P,{Tags:[oldKey]},{...description,Tags:[envKey]});
    await check(action,action===tag?R:P,{Tags:[lost,count]},{Tags:[prod,{...count,Value:2}]});
    await check(action,action===untag?R:P,{Tags:[lost,count]},{Tags:[prod]});
    await check(action,action===tag?R:P,{Tags:[oldKey]},{Tags:[envKey,count]});
    await check(action,P,{Tags:[oldKey,{Key:'??',Value:'ops'}]},
      {...description,Tags:[envKey,{Key:'部署',Value:'ops'}]});
  }
  await check(tag,P,{Tags:[count]},{Tags:[{...count,Value:'1'}]});
  await check(tag,P,{Tags:[prod]},{Tags:[{...prod,Value:'検証'}]});
  await check(tag,P,{Tags:[envKey,{Key:'部署',Value:'ops'}]},{Tags:[count]});
});

// @verifies DI-038-01 DI-028-01 FR-017-01
test('distinguish create, delete and replacement when only one permission is missing',async()=>{
  const R='REQUIRED',P='POSSIBLE',N='NOT_REQUIRED';
  async function check(type,props,action,handlers,expected,oldTags={},tags={}){
    const {input,schema,env,role}=setup('AWS::'+type,Array.isArray(props)?props[1]:props,action);
    role.policies[0].document.Statement=[{Effect:'Allow',NotAction:action,Resource:'*'}];
    input.simulate=async r=>reply(r.ContextEntries && r.ActionNames[0]===action?'implicitDeny':'allowed');
    env.stacks.demo={tags:oldTags,resources:[]};
    input.tags=tags;
    schema.handlers.delete=schema.handlers.create;
    Object.assign(input.change,{change:handlers.length===2?'replace':handlers[0],handlers});
    if(handlers.includes('delete'))input.before=Array.isArray(props)?{...input.after,Properties:props[0]}:input.after;
    if(!handlers.includes('create'))input.after=undefined;
    const rows=await permissions(input);
    assert.ok(rows.length,action);
    for(const row of rows)assert.equal(row.necessity,expected[handlers.indexOf(row.handler)],JSON.stringify(row));
    assert.deepEqual([...new Set(rows.map(r=>r.handler))],handlers);
  }
  const create=['create'],del=['delete'],role={RoleName:'Demo',Tags:[{Key:'Stage',Value:'test'}]};
  for(const [type,name,setting,action] of [
    ['S3::Bucket','BucketName',{CorsConfiguration:{CorsRules:[]}},'s3:PutBucketCORS'],
    ['Logs::LogGroup','LogGroupName',{RetentionInDays:7},'logs:PutRetentionPolicy'],
    ['Lambda::Function','FunctionName',{ReservedConcurrentExecutions:2},'lambda:PutFunctionConcurrency'],
  ]){
    const old={[name]:'old'},next={[name]:'new'};
    await check(type,[{...old,...setting},next],action,['create','delete'],[N,P]);
    await check(type,[old,{...next,...setting}],action,['create','delete'],[R,N]);
  }
  const instance={Volumes:[{VolumeId:'vol-1',Device:'/dev/sdf'}]};
  await check('EC2::Instance',instance,'ec2:AttachVolume',create,[R]);
  await check('EC2::Instance',instance,'ec2:DetachVolume',create,[P]);
  await check('IAM::Role',role,'iam:TagRole',create,[R]);
  await check('IAM::Role',role,'iam:UntagRole',create,[P]);
  for(const action of ['iam:TagRole','iam:UntagRole']){
    await check('IAM::Role',role,action,del,[P]);
    await check('IAM::Role',{RoleName:'Demo'},action,del,[P],{Stage:'test'});
    await check('IAM::Role',{RoleName:'Demo'},action,del,[N]);
  }
  await check('IAM::Role',role,'iam:DeleteRole',del,[R]);
  await check('RDS::DBInstance',{ManageMasterUserPassword:'True'},'secretsmanager:CreateSecret',create,[R]);
  for(const [type,action] of [['IAM::Role','iam:TagRole'],['S3::Bucket','s3:PutBucketTagging']]){
    await check(type,{Tags:[]},action,create,[N]);
    await check(type,{},action,create,[N],{Stage:'test'},{});
    await check(type,{Tags:[{Key:'\0*',Value:'test'}]},action,create,[R]);
  }
  for(const [type,key] of [['ECS::TaskDefinition','TaskRoleArn'],['Events::Rule','RoleArn'],['CodeBuild::Project','ServiceRole']]){
    const props={[key]:iam+'role/Runtime'};
    await check(type,props,'iam:PassRole',del,[P]);
    await check(type,props,'iam:PassRole',['create','delete'],[R,P]);
  }
});

// @verifies DI-028-01
test('select webhook operations from the enabled state and changes to other triggers',async()=>{
  const R='REQUIRED',P='POSSIBLE',N='NOT_REQUIRED';
  for(const [old,next,expected] of [[true,false,[P,R,P]],[false,true,[R,P,R]],
    [false,'True',[R,P,R]],['TRUE','False',[P,R,P]],['False',false,[N,N,N]],
    [false,'yes',[P,P,P]],['on',false,[P,P,P]],
    [true,true,[P,P,R]],[false,false,[N,N,N]],[true,'\0*',[P,P,P]]]){
    for(const [i,verb] of ['Create','Delete','Update'].entries()){
      const action='codebuild:'+verb+'Webhook';
      const props=(Webhook,BranchFilter)=>({Name:'Demo',Triggers:{Webhook,BranchFilter}});
      const {input,schema,role}=setup('AWS::CodeBuild::Project',props(next,'new'),action);
      input.before={Properties:props(old,'old')};
      input.fieldChanged=k=>k==='Triggers';
      schema.handlers.update=schema.handlers.create;
      Object.assign(input.change,{change:'update',handlers:['update']});
      role.policies[0].document.Statement=[{Effect:'Allow',NotAction:action,Resource:'*'}];
      input.simulate=denied;
      const [row]=await permissions(input);
      assert.equal(row.necessity,expected[i],JSON.stringify(row));
    }
  }
});

// @verifies DI-028-01 DI-038-01 FR-017-01 FR-017-03 FR-016-01
test('a denial follows the property rules for every handler and setting transition',async t=>{
  const required='REQUIRED', possible='POSSIBLE', unnecessary='NOT_REQUIRED';
  const states={absent:[0,0],present:[1,1],changed:[1,2],removed:[1,0],added:[0,1],unknown:[1,3]};
  const operations={create:['create'],update:['update'],delete:['delete'],replace:['create','delete']};
  const remove=/^(Delete|Disassociate|Untag|Detach|Remove)/;
  const mappings=[...propertyMap,...Object.entries(passTo).map(([type,[,...paths]])=>[type+'/iam:PassRole',paths])];
  // These permissions can be ruled out by absence, never required by presence alone.
  const conditional={
    'AWS::Lambda::Function':'PutFunctionScalingConfig PublishVersion',
    'AWS::DynamoDB::Table':'EnableKinesisStreamingDestination DisableKinesisStreamingDestination UpdateKinesisStreamingDestination PutResourcePolicy DeleteResourcePolicy UpdateTimeToLive UpdateContinuousBackups',
    'AWS::S3::Bucket':'CreateBucketMetadataTableConfiguration DeleteBucketMetadataTableConfiguration UpdateBucketMetadataJournalTableConfiguration UpdateBucketMetadataInventoryTableConfiguration UpdateBucketMetadataAnnotationTableConfiguration PutBucketAbac PutBucketDefaultStorageClass',
    'AWS::RDS::DBInstance':'AddRoleToDBInstance RemoveRoleFromDBInstance StartDBInstanceAutomatedBackupsReplication StopDBInstanceAutomatedBackupsReplication',
    'AWS::EFS::FileSystem':'CreateReplicationConfiguration DeleteReplicationConfiguration PutFileSystemPolicy DeleteFileSystemPolicy PutLifecycleConfiguration UpdateFileSystemProtection',
    'AWS::SNS::Topic':'Subscribe Unsubscribe PutDataProtectionPolicy',
    'AWS::EC2::SecurityGroup':'AuthorizeSecurityGroupIngress RevokeSecurityGroupIngress UpdateSecurityGroupRuleDescriptionsIngress',
    'AWS::SecretsManager::Secret':'ReplicateSecretToRegions RemoveRegionsFromReplication',
    'AWS::ECS::Cluster':'UpdateClusterSettings PutClusterCapacityProviders',
    'AWS::IAM::Role':'PutRolePermissionsBoundary DeleteRolePermissionsBoundary PutRolePolicy DeleteRolePolicy',
    'AWS::CodePipeline::Pipeline':'DisableStageTransition EnableStageTransition StartPipelineExecution',
    'AWS::EC2::VPC':'ModifyVpcTenancy CreateVpcEncryptionControl',
    'AWS::Events::Rule':'PutTargets RemoveTargets',
    'AWS::IAM::OIDCProvider':'AddClientIDToOpenIDConnectProvider RemoveClientIDFromOpenIDConnectProvider',
    'AWS::IAM::User':'AddUserToGroup RemoveUserFromGroup CreateLoginProfile UpdateLoginProfile DeleteLoginProfile PutUserPermissionsBoundary DeleteUserPermissionsBoundary PutUserPolicy DeleteUserPolicy',
    'AWS::KMS::Key':'EnableKeyRotation DisableKeyRotation',
    'AWS::KinesisFirehose::DeliveryStream':'StartDeliveryStreamEncryption StopDeliveryStreamEncryption'
  };
  let cases=0;
  for(const [key,paths] of mappings)for(const spec of paths){
    const [type,pattern]=key.split('/'),action=pattern.replace(':*',':DescribeResource');
    const [,verb]=action.split(':'),[path,condition]=spec.split('=');
    const isRole=action==='iam:PassRole' && Object.hasOwn(passTo,type), code=type==='AWS::Lambda::Function'&&action.startsWith('s3:');
    const optional=action.startsWith('rum:') || (path==='DataProtectionPolicy' && verb!=='PutDataProtectionPolicy') ||
      (!isRole && ['iam:PassRole','iam:GetRole'].includes(action)) ||
      (type==='AWS::DynamoDB::Table' && (action.startsWith('kms:') ||
        (action.startsWith('dynamodb:') && path==='ImportSourceSpecification'))) ||
      conditional[type]?.split(' ').includes(verb);
    const pair=mappings.some(([k,v])=>k.startsWith(type+'/')&&v.includes(spec)&&remove.test(k.split(':').at(-1)));
    function resource(value){
      const result={Type:type,Properties:{}};
      if(!value)return result;
      const parts=path.split('.'),last=parts.pop();
      let node=parts[0]==='UpdatePolicy'?result:result.Properties;
      for(const name of parts)node=node[name]={};
      const text=value===3?'\0*':'value'+value;
      node[last]=path==='Tags'?[{Key:'k',Value:text}]:path==='Volumes'?[{VolumeId:'vol-1',Device:text}]:
        value===3?text:condition??(isRole?iam+'role/'+text:text);
      return result;
    }
    function expected(handler,old,next){
      if(handler==='create')old=0;
      if(handler==='delete')next=0;
      if(isRole)return (handler==='delete'?old:next)?handler==='delete'?possible:required:unnecessary;
      if(code&&handler==='update'&&!next)return unnecessary;
      if(!old&&!next)return unnecessary;
      if(handler==='delete'||optional)return possible;
      if(handler==='create')return remove.test(verb)||condition&&next===3?possible:required;
      if(next===3||old===next||condition&&old&&next)return possible;
      if(remove.test(verb))return old&&(!next||path==='Volumes')?required:possible;
      if(verb.startsWith('Create'))return old?possible:required;
      return next||!pair||/^(Describe|List|Get)/.test(verb)?required:possible;
    }
    for(const [change,handlers] of Object.entries(operations))for(const [state,[old,next]] of Object.entries(states)){
      const {input,schema,role}=setup(type,{},action);
      input.before=resource(old);
      input.after=resource(next);
      input.fieldChanged=()=>next!==3&&old!==next&&!(condition&&old&&next);
      Object.assign(input.change,{change,handlers});
      schema.handlers.update=schema.handlers.delete=schema.handlers.create;
      role.policies[0].document.Statement=[{Effect:'Allow',NotAction:action,Resource:'*'}];
      input.simulate=denied;
      const rows=await permissions(input);
      for(const handler of handlers){
        const want=expected(handler,old,next);
        const hits=rows.filter(row=>row.handler===handler);
        const label=[key,spec,change,state,handler].join(' ');
        if(!hits.length&&type==='AWS::CloudFormation::Stack'&&want===unnecessary)continue;
        assert.ok(hits.length,label);
        for(const row of hits){
          assert.equal(row.necessity,want,label);
          if(want===required)assert.ok(['error','warning'].includes(row.severity),label);
          else assert.equal(row.severity,want===possible?'warning':'none',label);
        }
      }
      cases++;
    }
  }
  t.diagnostic(cases+' action and property cases');
});

// @verifies DI-035-01 DI-041-01 DI-044-01
test('invalid policy syntax, non-string actions and missing role identities stay uncertain',async()=>{
  for(const document of ['{',{Statement:{Action:[false],Resource:'*',Effect:'Allow'}}]){
    const {input,role,calls}=setup();
    role.policies[0].document=document;
    const [row]=await permissions(input);
    assert.equal(row.severity,'warning');
    assert.match(row.message,/Invalid inline/);
    assert.equal(calls.length,0);
  }
  const {env,input}=setup();
  const result=await roleChecks(env,input.simulate,undefined,'stack','Unit','AWS::IAM::Role')('s3:GetObject','*');
  assert.equal(result.severity,'warning');
  assert.match(result.message,/Cannot determine/);
});

// @verifies DI-029-01 DI-028-01
test('target selection distinguishes physical ARNs, omitted properties and unknown nested values',async()=>{
  const fn='arn:aws:lambda:us-west-2:123456789012:function:test';
  for(const [kind,action,props,target] of [
    ['Lambda::Alias','lambda:CreateAlias',{FunctionName:fn},fn],
    ['Lambda::Alias','lambda:CreateAlias',{},'*'],
    ['Lambda::LayerVersion','lambda:PublishLayerVersion',{},'*'],
    ['KMS::Alias','kms:CreateAlias',{},'*'],
    ['EC2::Subnet','ec2:CreateSubnet',{},'*'],
    ['ElasticLoadBalancingV2::Listener','elasticloadbalancing:CreateListener',{},'*'],
    ['IAM::RolePolicy','iam:PutRolePolicy',{RoleName:arn},arn],
    ['IAM::RolePolicy','iam:PutRolePolicy',{RoleName:'Worker'},iam+'role/path/Worker'],
    ['ApplicationAutoScaling::ScalableTarget','cloudwatch:PutMetricAlarm',{},'arn:aws:cloudwatch:us-west-2:123456789012:alarm:TargetTracking-*-*']
  ]){
    const {input,env}=setup('AWS::'+kind,props,action);
    env.roles.Worker={arn:iam+'role/path/Worker'};
    const rows=await permissions(input);
    assert.ok(rows.some(r=>r.resource===target),kind+JSON.stringify(rows));
  }
  for(const [kind,action,props,need] of [
    ['ECR::Repository','kms:CreateGrant',{EncryptionConfiguration:'\0*'},'POSSIBLE'],
    ['StepFunctions::StateMachine','kms:Decrypt',{EncryptionConfiguration:'\0*'},'REQUIRED']
  ]){
    const {input}=setup('AWS::'+kind,props,action);
    assert.equal((await permissions(input))[0].necessity,need,kind);
  }
  const absent=setup('AWS::Lambda::Alias',{},'lambda:DeleteAlias');
  absent.input.change.handlers=['delete'];
  absent.schema.handlers.delete=absent.schema.handlers.create;
  assert.equal((await permissions(absent.input))[0].resource,'*');
  const custom=setup('Custom::Job',{});
  assert.match((await permissions(custom.input))[0].message,/service token/i);
});

// @verifies DI-029-01 DI-028-01
test('updates retain prior targets for detach, cleared groups, uncertain tags and alias deletion',async()=>{
  for(const [kind,action,old,props,expected] of [
    ['IAM::RolePolicy','iam:DeleteRolePolicy',{RoleName:'Old'},{RoleName:'New'},/role\/Old$/],
    ['EC2::Instance','ec2:ModifyInstanceAttribute',{SecurityGroupIds:['sg-a']},{SecurityGroupIds:[]},/security-group/],
    ['S3::Bucket','s3:PutBucketTagging',{Tags:[{}]},{Tags:[]},/bucket|fixture|\*/]
  ]){
    const {input,schema}=setup('AWS::'+kind,props,action);
    input.change.handlers=['update'];
    input.change.change='update';
    input.before={Type:input.after.Type,Properties:old};
    schema.handlers.update=schema.handlers.create;
    const rows=await permissions(input);
    if(kind==='S3::Bucket')assert.equal(rows[0].necessity,'POSSIBLE');
    else assert.ok(rows.some(r=>expected.test(r.resource)),kind+JSON.stringify(rows));
  }
  const {input,schema}=setup('AWS::Lambda::Alias',{},'codedeploy:GetDeploymentConfig');
  input.change.handlers=['delete'];
  input.before={...input.after,UpdatePolicy:{CodeDeployLambdaAliasUpdate:{ApplicationName:'App',DeploymentGroupName:'Group'}}};
  input.deploymentGroups={before:new Map([['Group',{ApplicationName:'App',DeploymentConfigName:'Old'}]])};
  schema.handlers.delete=schema.handlers.create;
  assert.match((await permissions(input))[0].resource,/Old$/);
});

// @verifies DI-045-01 DI-046-01 DI-080-01
test('an incomplete role retains the probe grant on a missing condition and cannot prove authorization',async()=>{
  const {env,role,input}=setup();
  delete role.policies;
  assert.match((await permissions(input))[0].message,/No identity policies/);
  role.managed_policy_arns=['absent'];
  role.policies=[{name:'guard',document:{Statement:[{...grant,Effect:'Deny',
    Condition:{StringEquals:{'aws:PrincipalTag/team':'red'},Null:null}}]}}];
  const requests=[];
  const check=roleChecks(env,async r=>{requests.push(r);return reply('allowed')},arn,'demo','Job','Example');
  const row=await check('s3:GetObject','*',undefined,true);
  assert.equal(row.handler,'unchecked');
  assert.match(row.message,/absent/);
  assert.equal(requests.length,2);
  assert.ok(requests[1].PolicyInputList.includes(requests[0].PolicyInputList.at(-1)));
  assert.equal(probeTargets(env,'s3:GetObject','arn:aws:lambda:us-*:123:function:test'),undefined);
});

// @verifies DI-039-01 DI-045-01
test('opaque deny conditions and uncertain stack tags do not establish a definite result',async()=>{
  const {env,input,schema,role}=setup('AWS::IAM::Role',{RoleName:'Demo'},'iam:DeleteRole');
  const deny={...grant,Effect:'Deny',Condition:{StringEquals:{'aws:ResourceTag/team':'\0*'}}};
  role.policies[0].document=JSON.stringify({Statement:[deny]});
  input.simulate=explicit;
  assert.equal((await permissions(input))[0].severity,'warning');
  deny.Condition.StringEquals['aws:ResourceTag/team']='red';
  role.policies[0].document={Statement:[grant,deny]};
  env.stacks.demo={resources:[],tags:{team:'\0*'}};
  input.before=input.after;
  input.change.handlers=['delete'];
  schema.handlers.delete=schema.handlers.create;
  input.simulate=async r=>reply(r.PolicyInputList[0].includes('Condition')?'explicitDeny':'allowed');
  assert.equal((await permissions(input))[0].severity,'warning');
});

// @verifies DI-031-01
test('probe paths preserve literals and avoid duplicating a partial segment',()=>{
  const service='elasticloadbalancing';
  assert.deepEqual(probePaths(service,'loadbalancer/app/x/x'),['loadbalancer/app/x/x']);
  assert.equal(probePaths(service,'*/x'),undefined);
  const paths=probePaths(service,'loadbalancer/ap*');
  assert.ok(paths.includes('loadbalancer/app/x/x'));
  assert.ok(!paths.includes('loadbalancer/apt/x/x'));
  const whole=probePaths(service,'loadbalancer/*');
  assert.equal(whole.filter(p=>p==='loadbalancer/app/x/x').length,1);
});

// @verifies DI-029-01
test('scope database groups and clusters to the matching provisioning action',async()=>{
  const prefix='arn:aws:rds:us-west-2:123456789012:';
  for(const [action,targets] of [
    ['rds:CreateDBInstance',['pg:settings','cluster:parent']],
    ['rds:CreateDBCluster',[]],
    ['rds:ModifyDBInstance',['pg:settings']]
  ]){
    const {input}=setup('AWS::RDS::DBInstance',{DBInstanceIdentifier:'instance',
      DBParameterGroupName:'Settings',DBClusterIdentifier:'Parent',OptionGroupName:''},action);
    const rows=await permissions(input);
    assert.deepEqual(rows.map(r=>r.resource),['db:instance',...targets].map(t=>prefix+t),action);
  }
});

// @verifies DI-029-01 DI-037-01
test('ignore unresolved tag keys and non-string values when building simulation context',async()=>{
  for(const [tags,expected] of [
    [[{Key:'valid',Value:'x'},{Key:'\0*',Value:'unknown'}],{}],
    [[{Key:'valid',Value:'x'},{Value:'missing'}],{}],
    [{good:'ok',bad:42,masked:'\0*','\0*':'value'},{'aws:ResourceTag/good':'ok'}],
    ['invalid',{}]
  ]){
    const {input,schema,calls}=setup('AWS::S3::Bucket',{BucketName:'fixture',Tags:tags},'s3:DeleteBucket');
    input.before=input.after;
    Object.assign(input.change,{change:'delete',handlers:['delete']});
    schema.handlers.delete=schema.handlers.create;
    await permissions(input);
    const request=calls.find(r=>r.ContextEntries);
    assert.deepEqual(Object.fromEntries(Object.entries(context(request)).filter(([k])=>k.startsWith('aws:ResourceTag/'))),expected);
  }
});

// @verifies DI-034-01 DI-035-01
test('optional checks on incomplete roles only report a definite denial or boundary restriction',async()=>{
  for(const [deny,boundary,decision,expected] of [
    [false,false,'allowed','skip'],[true,false,'implicitDeny','skip'],
    [true,false,'explicitDeny','explicitDeny'],[false,true,'implicitDeny','implicitDeny'],
    [true,true,'allowed','skip']
  ]){
    const {env,role}=setup();
    role.policies.push({name:'broken',document:null});
    if(deny)role.policies[0].document.Statement=[{...grant,Effect:'Deny'}];
    if(boundary){
      role.boundary_arn='boundary';
      env.managed_policies.boundary={document:{Statement:[grant]}};
    }
    const requests=[];
    const check=roleChecks(env,async r=>{requests.push(r);return reply(decision)},arn,'demo','Fn','Example');
    const row=await check('logs:PutLogEvents','*',undefined,true);
    assert.equal(requests.length,deny||boundary?1:0);
    assert.equal(row.handler==='unchecked'?'skip':row.decision,expected);
  }
});

// @verifies DI-034-01 DI-035-01
test('only optional denied workload actions describe lost logs or traces',async()=>{
  const {env}=setup();
  for(const optional of [true,false]){
    for(const decision of ['allowed','implicitDeny']){
      const check=roleChecks(env,async()=>reply(decision),arn,'demo','Fn','Example');
      const row=await check('logs:PutLogEvents','*',undefined,optional);
      assert.equal(row.message.includes('logs may be lost'),optional&&decision!=='allowed');
    }
  }
});

// @verifies DI-029-01 DI-031-01
test('incomplete object paths and unrelated actions never inherit a specific handler target',async()=>{
  for(const [type,props,action] of [
    ['Lambda::Function',{Code:{S3Bucket:'only'}},'s3:GetObject'],
    ['Lambda::Version',{FunctionName:'f'},'lambda:ListFunctions'],
    ['CloudWatch::Dashboard',{DashboardName:'demo'},'cloudwatch:ListDashboards'],
    ['Lambda::Function',{FunctionName:'f'},'sqs:ListQueues']
  ]){
    const {input}=setup('AWS::'+type,props,action);
    assert.deepEqual((await permissions(input)).map(f=>f.resource),['*'],action);
  }
});

// @verifies DI-031-01
test('missing probe answers stop the target check before authorization simulation',async()=>{
  const {input}=setup();
  let calls=0;
  input.simulate=async()=>{calls++;return {EvaluationResults:[]}};
  const [row]=await permissions(input);
  assert.equal(calls,1);
  assert.match(row.message,/No applicability result/);
});

// @verifies DI-029-01 DI-030-01 DI-037-01
test('attach a policy context only to managed assignments and only for changed ARNs',async()=>{
  const policy=iam+'policy/Grant';
  for(const [type,props,action,managed] of [
    ['AWS::IAM::Role',{RoleName:'R',ManagedPolicyArns:[policy]},'iam:PutRolePolicy',false],
    ['AWS::IAM::Role',{RoleName:'R',ManagedPolicyArns:[policy]},'iam:AttachRolePolicy',true],
    ['AWS::IAM::RolePolicy',{RoleName:'R',PolicyName:'Inline'},'iam:PutRolePolicy',false],
    ['AWS::IAM::ManagedPolicy',{Roles:['R'],ManagedPolicyName:'Grant'},'iam:AttachRolePolicy',true]
  ]){
    const {input,calls}=setup(type,props,action);
    const rows=await permissions(input);
    assert.equal(rows.length,1);
    const req=calls.find(r=>r.ContextEntries);
    assert.equal(context(req)['iam:PolicyARN'],managed?policy:undefined);
    if(managed||type.endsWith('Policy'))assert.equal(rows[0].necessity,'REQUIRED');
  }
  const {input,calls,schema}=setup('AWS::IAM::Role',{RoleName:'R',ManagedPolicyArns:[policy]},'iam:AttachRolePolicy');
  Object.assign(input.change,{change:'update',handlers:['update']});
  schema.handlers.update=schema.handlers.create;
  input.before=input.after;
  assert.deepEqual(await permissions(input),[]);
  assert.equal(calls.length,0);
});

// @verifies DI-029-01
test('resource-specific targets do not leak into other handler actions',async()=>{
  const cases=[
    ['ApplicationAutoScaling::ScalableTarget','application-autoscaling:RegisterScalableTarget',{ResourceId:'item'},'TargetTracking-item-*'],
    ['Lambda::Alias','lambda:ListTags',{FunctionName:'function'},':function:function'],
    ['Lambda::LayerVersion','lambda:ListLayers',{LayerName:'layer'},':layer:layer'],
    ['KMS::Alias','kms:ListAliases',{TargetKeyId:'key'},':key/key'],
    ['EC2::SecurityGroup','ec2:DescribeSecurityGroups',{VpcId:'vpc'},':vpc/vpc'],
    ['ElasticLoadBalancingV2::Listener','elasticloadbalancing:DescribeListeners',{LoadBalancerArn:'lb'},'lb'],
    ['RDS::DBInstance','rds:DescribeDBInstances',{DBSubnetGroupName:'subnets'},':subgrp:subnets']
  ];
  for(const [type,action,props,unexpected] of cases){
    const {input}=setup('AWS::'+type,props,action);
    const resources=(await permissions(input)).map(r=>r.resource);
    assert.ok(resources.length&&!resources.some(r=>r.endsWith(unexpected)),action+JSON.stringify(resources));
  }
});

// @verifies DI-028-01
test('ordinary DynamoDB updates need neither item access nor key grants for default encryption',async()=>{
  const items=['Scan','Query','GetItem','PutItem','UpdateItem','DeleteItem','BatchWriteItem'].map(v=>'dynamodb:'+v);
  const keys=['CreateGrant','DescribeKey','ListAliases','RevokeGrant','Encrypt','Decrypt'].map(v=>'kms:'+v);
  const retained=['iam:CreateServiceLinkedRole','dynamodb:UpdateTable'];
  const actions=[...items,...keys,...retained];
  const sse={SSESpecification:{SSEEnabled:true}}, source={ImportSourceSpecification:{InputFormat:'CSV'}};
  for(const [kind,before,after,possible] of [
    ['Table',{BillingMode:'PROVISIONED'},{BillingMode:'PAY_PER_REQUEST'},retained],
    ['Table',{},sse,[...keys,...retained]],
    ['Table',sse,{},[...keys,...retained]],
    ['Table',source,{},actions],
    ['Table',{},source,actions],
    ['GlobalTable',{}, {Replicas:[{Region:'eu-west-1'}]},actions]
  ]){
    const type='AWS::DynamoDB::'+kind;
    const {input,schema}=setup(type,after,...actions);
    input.before={Type:type,Properties:before};
    Object.assign(input.change,{change:'update',handlers:['update']});
    schema.handlers.update=schema.handlers.create;
    input.simulate=denied;
    const rows=await permissions(input);
    assert.deepEqual(new Set(rows.map(r=>r.action)),new Set(actions));
    for(const row of rows){
      const keep=possible.includes(row.action);
      assert.equal(row.necessity,keep?'POSSIBLE':'NOT_REQUIRED',row.action);
      assert.equal(row.severity,keep?'warning':'none',row.action);
    }
  }
});

// @verifies DI-028-01
test('keep every role source and both replica permissions possible when relevant',async()=>{
  const pass='iam:PassRole', both=[pass,'iam:GetRole'];
  for(const [name,actions,sources] of [
    ['S3::Bucket',[pass],[{ReplicationConfiguration:{Role:arn}},{MetadataConfiguration:{AnnotationTableConfiguration:{Role:arn}}}]],
    ['RDS::DBInstance',both,[{MonitoringRoleArn:arn},{AssociatedRoles:[{RoleArn:arn}]},{DomainIAMRoleName:'role'},{CustomIAMInstanceProfile:'profile'}]],
    ['EFS::FileSystem',[pass],[{ReplicationConfiguration:{Destinations:[{RoleArn:arn}]}}]],
    ['SNS::Topic',both,[{DeliveryStatusLogging:[{SuccessFeedbackRoleArn:arn}]},{DeliveryStatusLogging:[{FailureFeedbackRoleArn:arn}]}]],
    ['SNS::Subscription',both,[{SubscriptionRoleArn:arn}]],
    ['ApiGatewayV2::Integration',[pass],[{CredentialsArn:arn}]],
    ['Athena::WorkGroup',[pass],[{WorkGroupConfiguration:{ExecutionRole:arn}},{WorkGroupConfigurationUpdates:{ExecutionRole:arn}}]],
    ['DynamoDB::Table',['dynamodb:CreateTableReplica','dynamodb:AssociateTableReplica'],[{ImportSourceSpecification:{}}]]
  ])for(const props of [{},...sources]){
    const {input,schema}=setup('AWS::'+name,props,...actions);
    input.simulate=denied;
    schema.handlers.update=schema.handlers.create;
    Object.assign(input.change,{change:'update',handlers:['update']});
    input.before={Type:input.after.Type,Properties:{}};
    const rows=await permissions(input);
    assert.deepEqual(rows.map(r=>r.action),actions);
    assert.ok(rows.every(r=>r.necessity===(Object.keys(props).length?'POSSIBLE':'NOT_REQUIRED')),name);
  }
});

// @verifies DI-027-01 DI-028-01 DI-091-01
test('only declared tag operations with known equal effective tags are omitted on update',async()=>{
  const actions=['logs:TagResource','logs:UntagResource'];
  const red={Team:'red'};
  for(const [tagging,eligible] of [
    [{permissions:actions},true],
    [{permissions:actions,tagProperty:'/properties/Tags'},true],
    [{permissions:actions,tagProperty:'/properties/Labels'},false],
    [{permissions:['logs:ListTagsForResource']},false],
    [{},false]
  ])for(const [before,after,stack,equal] of [
    [{},{},{},true],
    [red,[{Key:'Team',Value:'red'}],{},true],
    [red,{Team:'blue'},{},false],
    [{Team:'\0*'},{Team:'\0*'},{},false],
    [{},{},red,false],
    [red,red,{Team:'blue'},true]
  ])for(const deny of [false,true]){
    const {input,schema}=setup('AWS::Logs::LogGroup',{Tags:after,RetentionInDays:7},...actions);
    Object.assign(input.change,{change:'update',handlers:['update']});
    input.before={Type:input.after.Type,Properties:{Tags:before,RetentionInDays:14}};
    input.tags=stack;
    schema.handlers.update=schema.handlers.create;
    schema.tagging=tagging;
    if(deny)input.simulate=denied;
    const rows=await permissions(input);
    assert.deepEqual(rows.map(r=>r.action),eligible&&equal?[]:actions);
    assert.ok(rows.every(r=>r.severity===(deny?'warning':'none')));
  }
});

// @verifies DI-091-01
test('tag operations survive unresolved or non-string values',async()=>{
  const action='logs:TagResource';
  for(const tags of [{Team:42},{Team:'\0*'},{'\0*':'red'}]){
    const {input,schema}=setup('AWS::Logs::LogGroup',{LogGroupName:'group',Tags:tags},action);
    Object.assign(input.change,{change:'update',handlers:['update']});
    input.before=input.after;
    schema.handlers.update=schema.handlers.create;
    schema.tagging={permissions:[action]};
    assert.equal((await permissions(input)).length,1);
  }
});

// @verifies DI-086-01 DI-034-01
test('a single denial names its source without simulator positions',async()=>{
  const {role,env}=setup();
  role.policies[0].document.Statement=[{...grant,Effect:'Deny'}];
  const check=roleChecks(env,async()=>reply('explicitDeny'),arn,'demo','Fn','Example');
  const row=await check('iam:GetRole',arn);
  assert.match(row.message,/Policy base, statement 0/);
  assert.doesNotMatch(row.message,/handler may need|traces may be lost/);
});

// @verifies DI-028-01 DI-029-01
test('a tag map addition accompanies the update and an invalid action result stays undecided',async()=>{
  const {input,schema}=setup('AWS::IAM::Role',{RoleName:'Receiver',Tags:{Team:'new'}},'iam:TagRole');
  Object.assign(input.change,{change:'update',handlers:['update']});
  input.before={Type:input.after.Type,Properties:{RoleName:'Receiver',Tags:{Team:'old'}}};
  schema.handlers.update=schema.handlers.create;
  const rows=await permissions(input);
  assert.equal(rows[0].necessity,'REQUIRED');
  input.simulate=async r=>{
    if(!r.ContextEntries)return reply();
    throw Object.assign(Error('invalid'),{name:'InvalidInput'});
  };
  assert.match((await permissions(input))[0].message,/No conclusive simulation result/);
});

// @verifies DI-027-01 DI-034-01
test('invalid changes and unavailable role inputs do not start a simulation',async()=>{
  const {input,calls,env}=setup();
  input.change.change='invalid';
  assert.deepEqual(await permissions(input),[]);
  const row=await roleChecks(env,input.simulate,'','demo','Unit','Example')('iam:GetRole',arn);
  assert.equal(row.message,'Cannot determine the resource role.');
  assert.deepEqual(calls,[]);
});

// @verifies DI-028-01 DI-029-01
test('package types and witness operations distinguish exact values from unrelated actions',async()=>{
  for(const [PackageType,need] of [['Zip','NOT_REQUIRED'],['Image','REQUIRED'],['*','POSSIBLE']]){
    const {input}=setup('AWS::Lambda::Function',{PackageType},'ecr:BatchGetImage');
    assert.equal((await permissions(input))[0].necessity,need);
  }
  const {input}=setup('AWS::DynamoDB::GlobalTable',{TableName:'test',GlobalTableWitnesses:[{Region:'eu-west-1'}]},
    'dynamodb:CreateTable','dynamodb:CreateGlobalTableWitness');
  const rows=await permissions(input);
  assert.match(rows[0].resource,/:table\/test$/);
  assert.equal(rows[1].resource,'*');
});

// @verifies DI-028-01 DI-029-01
test('deleting a restored database still requires the primary delete permission',async()=>{
  const {input,schema}=setup('AWS::RDS::DBInstance',{DBInstanceIdentifier:'db',DBSnapshotIdentifier:'backup'},'rds:DeleteDBInstance');
  input.before=input.after;
  Object.assign(input.change,{change:'delete',handlers:['delete']});
  schema.handlers.delete=schema.handlers.create;
  assert.equal((await permissions(input))[0].necessity,'REQUIRED');
});

// @verifies DI-029-01 DI-030-01
test('policy updates keep known attachments required and avoid redundant detachments',async()=>{
  const keep=iam+'policy/Keep',add=iam+'policy/Extra';
  for(const [type,before,after,action] of [
    ['Role',{RoleName:'Worker',ManagedPolicyArns:[keep]},{RoleName:'Worker',ManagedPolicyArns:[keep,add]},'iam:AttachRolePolicy'],
    ['ManagedPolicy',{Roles:['Keep']},{Roles:['Keep','Worker']},'iam:AttachRolePolicy'],
    ['RolePolicy',{RoleName:'Worker',PolicyName:'Same'},{RoleName:'Worker',PolicyName:'Same'},'iam:DeleteRolePolicy']
  ]){
    const {input,schema}=setup('AWS::IAM::'+type,after,action);
    input.before={Type:input.after.Type,Properties:before};
    Object.assign(input.change,{change:'update',handlers:['update']});
    schema.handlers.update=schema.handlers.create;
    const rows=await permissions(input);
    assert.deepEqual(rows.map(r=>r.necessity),type==='RolePolicy'?[]:['REQUIRED']);
  }
});

// @verifies DI-046-01 DI-086-01
test('distinguish partial, complete and irrelevant wildcard grants and denials',async()=>{
  const {role,env}=setup();
  for(const [Effect,Action,requested,decision,partial] of [
    ['Allow','s3:GetObject','s3:Get*','allowed',false],
    ['Allow','s3:GetObject','s3:Get*','implicitDeny',true],
    ['Deny','s3:Get*','s3:Get*','explicitDeny',false],
    ['Deny','s3:GetObject','s3:Get*','allowed',true],
    ['Deny','s3:GetObjectTagging','s3:GetObject','allowed',false]
  ]){
    role.policies[0].document.Statement=[{Effect,Action,Resource:'*'}];
    const check=roleChecks(env,async()=>reply(decision),arn,'demo','Unit','Example');
    const row=await check(requested,'arn:aws:s3:::b/k');
    assert.equal(row.message.includes('overlaps only part'),partial,row.message);
    if(partial)assert.match(row.message,/Policy base, statement 0/);
  }
});

// @verifies DI-035-01 DI-046-01
test('resource role denials may be covered by resource policies even with incomplete grants',async()=>{
  const {role,env}=setup();
  for(const incomplete of [false,true]){
    if(incomplete){
      role.managed_policy_arns=['missing'];
      role.boundary_arn='boundary';
      env.managed_policies.boundary={document:{Statement:[grant]}};
    }
    const check=roleChecks(env,async()=>reply('implicitDeny'),arn,'demo','Fn','AWS::Lambda::Function');
    const row=await check('s3:GetObject','arn:aws:s3:::demo/k',undefined,incomplete);
    assert.match(row.message,/resource policy may allow/);
    assert.equal(row.severity,'warning');
  }
});

// @verifies DI-029-01 DI-046-01
test('stack deletion and creation distinguish own and unrelated implicit denials',async()=>{
  for(const [action,handler,warning] of [['cloudformation:DeleteStack','delete',false],
    ['cloudformation:UpdateStack','update',false],['cloudformation:CreateStack','create',false],
    ['cloudformation:DescribeStacks','update',true]]){
    const {input,schema,env}=setup('AWS::CloudFormation::Stack',{},action);
    env.stacks.demo={resources:[{logical_id:'Unit',physical_id:'arn:aws:cloudformation:us-west-2:123456789012:stack/sub/id'}]};
    input.before=input.after;
    input.simulate=async()=>reply('implicitDeny');
    Object.assign(input.change,{change:handler,handlers:[handler]});
    schema.handlers[handler]=schema.handlers.create;
    const [row]=await permissions(input);
    assert.equal(row.message.includes('resource policy may allow'),warning,action+' '+row.message);
  }
});

// @verifies DI-029-01 DI-037-01 DI-038-01
test('scope API operations to resource and handler and report implicit SAM roles',async()=>{
  for(const [type,props,action,pattern] of [
    ['Route53::RecordSet',{HostedZoneId:'ZONE'},'ec2:DescribeVpcs',/^\*$/],
    ['S3::Bucket',{BucketName:'named'},'route53:ListHostedZones',/^\*$/],
    ['CloudFormation::Stack',{},'s3:GetObject',/^\*$/],
    ['SNS::Topic',{},'cloudformation:DescribeStacks',/^\*$/],
    ['DynamoDB::GlobalTable',{TableName:'demo',Replicas:[{Region:'eu-west-1'}]},'kms:DescribeKey',/^\*$/],
    ['ApiGateway::RestApi',{Name:'demo'},'apigateway:GET',/\/restapis\//],
    ['Serverless::Function',{},'iam:PassRole',/:role\//]
  ]){
    const {input,env,schema}=setup('AWS::'+type,props,action);
    if(type==='Serverless::Function')env.schemas['AWS::Lambda::Function']=schema;
    const rows=await permissions(input);
    assert.equal(rows.length,1,action);
    assert.match(rows[0].resource,pattern,action);
    if(action==='iam:PassRole')assert.equal(rows[0].necessity,'REQUIRED');
  }
});

// @verifies DI-035-01 DI-040-01 DI-045-01
test('distinguish opaque deny conditions from literal wildcard conditions',async()=>{
  for(const [statement,substituted] of [
    [{...grant,Effect:'Deny',Condition:{StringLike:{'aws:RequestedRegion':'us-*'}}},false],
    [{...grant,Effect:'Deny',Condition:{StringLike:{'aws:RequestedRegion':'\0*'}}},true],
    [{NotAction:'s3:Get-\0*\u0001',Resource:'*',Effect:'Deny'},true],
    [{NotAction:'s3:GetObject',Resource:'*',Effect:'Deny',Condition:{StringLike:{'aws:RequestedRegion':'\0*'}}},false],
    [{NotAction:'iam:GetRole',Resource:'*',Effect:'Deny',Condition:{StringLike:{'aws:RequestedRegion':'\0*'}}},true]
  ]){
    const {role,env}=setup();
    role.policies[0].document.Statement=[statement];
    const check=roleChecks(env,async()=>reply('explicitDeny'),arn,'demo','Job','Example');
    const row=await check('s3:GetObject','arn:aws:s3:::demo/key');
    assert.equal(row.message.includes('Substituted unresolved'),substituted,row.message);
  }
});

// @verifies DI-045-01 DI-046-01
test('missing context preserves the first spelling and possible handlers explain their denial',async()=>{
  const {role,env,input}=setup('AWS::S3::Bucket',{BucketName:'named'},'s3:ListBucket');
  role.policies[0].document.Statement=['Team','TEAM'].map(k=>({...grant,Condition:{StringEquals:{['aws:PrincipalTag/'+k]:'red'}}}));
  const check=roleChecks(env,async()=>reply('allowed'),arn,'demo','Job','Example');
  const row=await check('s3:GetObject','arn:aws:s3:::demo/key');
  assert.deepEqual(row.missingContextValues,['aws:PrincipalTag/Team']);
  input.simulate=explicit;
  assert.match((await permissions(input))[0].message,/handler may need this action/);
});


// @verifies DI-035-01 DI-047-01
test('skip unreadable boundaries and preserve overlapping denials within a scoped wildcard',async()=>{
  const {role,env}=setup();
  role.boundary_arn='missing';
  const simulate=async r=>reply(r.ContextEntries?'allowed':'implicitDeny');
  const check=()=>roleChecks(env,role.boundary_arn?denied:simulate,arn,'demo','Fn','Example');
  assert.equal((await check()('logs:PutLogEvents','*',undefined,true)).handler,'unchecked');
  delete role.boundary_arn;
  const scope='arn:aws:lambda:us-west-2:123456789012:function:';
  role.policies[0].document.Statement.push({Effect:'Deny',Action:'s3:GetObject',Resource:scope+'demo'});
  assert.match((await check()('s3:GetObject',scope+'*')).message,/scoped denial/);
});

// @verifies DI-029-01 DI-030-01
test('avoid unrelated IAM condition keys and keep inline updates independent of managed policies',async()=>{
  for(const [type,props,action,key] of [
    ['User',{UserName:'alice',PermissionsBoundary:iam+'policy/b'},'iam:CreateUser','iam:PermissionsBoundary'],
    ['Policy',{Roles:['dev'],PolicyName:'inline'},'iam:PutRolePolicy','iam:PolicyARN'],
    ['Role',{RoleName:'dev',ManagedPolicyArns:[iam+'policy/a']},'iam:PutRolePolicy','iam:PolicyARN'],
    ['User',{UserName:'alice',ManagedPolicyArns:[iam+'policy/a']},'iam:AttachRolePolicy','iam:PolicyARN']
  ]){
    const {input,schema}=setup('AWS::IAM::'+type,props,action);
    if(type==='Role'){
      input.before=input.after;
      input.after={...input.after,Properties:{...props,Policies:[{PolicyName:'inline'}]}};
      Object.assign(input.change,{change:'update',handlers:['update']});
      schema.handlers.update=schema.handlers.create;
    }
    input.simulate=async r=>reply(r.ContextEntries && key in context(r)?'explicitDeny':'allowed');
    assert.deepEqual((await permissions(input)).map(r=>r.decision),['allowed'],type+action);
  }
});

// @verifies DI-029-01
test('fall back to the global target for inapplicable local table actions',async()=>{
  const {input}=setup('AWS::DynamoDB::Table',{TableName:'demo'},'dynamodb:ListTables');
  input.simulate=async r=>reply(r.ContextEntries?'allowed':'implicitDeny');
  assert.equal((await permissions(input))[0].resource,'*');
  const {input:replica}=setup('AWS::DynamoDB::Table',{TableName:'demo'},'dynamodb:UpdateTable');
  replica.env.stacks.demo={resources:[{logical_id:'Unit',physical_id:'arn:aws:dynamodb:eu-west-1:123456789012:table/demo'}]};
  replica.before=replica.after;
  replica.env.schemas[replica.after.Type].handlers.update={permissions:['dynamodb:UpdateTable']};
  Object.assign(replica.change,{change:'update',handlers:['update']});
  assert.match((await permissions(replica))[0].resource,/:eu-west-1:/);
});

// @verifies DI-027-01
test('handle hyphenated actions and warn on unrecognized handler names',async()=>{
  const action='vpc-lattice:AssociateViaAWSService-EventsAndStates';
  const {input,calls}=setup('AWS::Events::Connection',{},action,'','s3:REST.PUT.OBJECT','bad\nname');
  const findings=await permissions(input);
  assert.ok(calls.some(r=>r.ActionNames.includes(action)));
  assert.deepEqual(findings.filter(f=>f.severity==='warning').map(f=>f.message),['Unrecognized handler action, not checked: bad\nname']);
});

// @verifies DI-037-01
test('regional allow and deny conditions use the endpoint or report an unknown context',async()=>{
  const {endpoints}=await import('../dist/permissions.js');
  const west=['globalaccelerator','route53-recovery-control-config','route53-recovery-readiness','networkmanager'];
  const east=['notifications-contacts','iam','cloudfront','route53','organizations','billingconductor','ce','budgets','bcm-data-exports'];
  for(const prefix of [...endpoints.keys(),'lambda'])for(const Effect of ['Allow','Deny']){
    const action=prefix+':Example';
    const expected=west.includes(prefix)?'us-west-2':east.includes(prefix)?'us-east-1':['lambda','notifications'].includes(prefix)?'eu-west-1':undefined;
    const {input,env,role}=setup();
    env.region='eu-west-1';
    const key='aws:RequestedRegion';
    const restricted={...grant,Action:action,Effect,Condition:{StringEquals:{[key]:expected??'us-east-1'}}};
    role.policies[0].document.Statement=Effect==='Allow'?[restricted]:[grant,restricted];
    const simulate=async request=>{
      const region=context(request)[key];
      assert.equal(region,expected,prefix);
      const applies=!!request.PolicyInputList.find(p=>p.includes(key))&&region===expected;
      return reply(Effect==='Deny'?(applies?'explicitDeny':'allowed'):(applies?'allowed':'implicitDeny'));
    };
    const finding=await roleChecks(env,simulate,arn,'demo','Item','AWS::Lambda::Function')(action,'arn:aws:lambda:eu-west-1:123456789012:function:demo');
    assert.equal(finding.severity,!expected?'warning':Effect==='Allow'?'none':'error',prefix+' '+JSON.stringify(finding));
    if(!expected){
      role.policies[0].document.Statement=[grant];
      assert.equal((await roleChecks(env,input.simulate,arn,'demo','Item','AWS::Lambda::Function')(action,'arn:aws:lambda:eu-west-1:123456789012:function:demo')).severity,'none');
    }
  }
});

// @verifies DI-037-01
test('skip endpoint review lookups without regional conditions or permission targets',async t=>{
  const {endpoints}=await import('../dist/permissions.js');
  const review=t.mock.method(endpoints,'has');
  const {input,role}=setup();
  input.regions=new Set();
  await permissions(input);
  assert.equal(review.mock.callCount(),0);
  const empty=setup('AWS::CloudFormation::Stack',{},'iam:PassRole');
  empty.role.policies[0].document.Statement=[{...grant,Condition:{StringEquals:{'aws:RequestedRegion':'us-east-1'}}}];
  assert.deepEqual(await permissions(empty.input),[]);
  assert.equal(review.mock.callCount(),0);
  role.policies[0].document=empty.role.policies[0].document;
  await permissions(input);
  assert.equal(review.mock.callCount(),1);
  assert.deepEqual([...input.regions],['s3']);
});

// @verifies DI-028-01
test('keep primary operation denials visible without optional settings',async()=>{
  // One baseline request per public type, independent of the property registry.
  const primary=[
    ['Lambda::Function','lambda:UpdateFunctionConfiguration','update'],
    ['DynamoDB::Table','dynamodb:UpdateTable','update'],
    ['S3::Bucket','s3:CreateBucket','create'],
    ['RDS::DBInstance','rds:ModifyDBInstance','update'],
    ['EFS::FileSystem','elasticfilesystem:UpdateFileSystem','update'],
    ['SNS::Topic','sns:SetTopicAttributes','update'],
    ['SNS::Subscription','sns:SetSubscriptionAttributes','update'],
    ['CloudFront::Distribution','cloudfront:UpdateDistribution','update'],
    ['ApiGatewayV2::Integration','apigateway:PATCH','update'],
    ['ApiGatewayV2::Stage','apigateway:PATCH','update'],
    ['ApiGatewayV2::Route','apigateway:PATCH','update'],
    ['EC2::SecurityGroup','ec2:CreateSecurityGroup','create'],
    ['SecretsManager::Secret','secretsmanager:UpdateSecret','update'],
    ['ECS::Cluster','ecs:UpdateCluster','update'],
    ['ECS::Service','ecs:UpdateService','update'],
    ['IAM::Role','iam:UpdateRole','update'],
    ['CloudFront::OriginAccessControl','cloudfront:UpdateOriginAccessControl','update'],
    ['CloudFront::KeyGroup','cloudfront:UpdateKeyGroup','update'],
    ['CloudFront::PublicKey','cloudfront:UpdatePublicKey','update'],
    ['CloudWatch::Alarm','cloudwatch:PutMetricAlarm','update'],
    ['CodePipeline::Pipeline','codepipeline:UpdatePipeline','update'],
    ['EC2::InternetGateway','ec2:CreateInternetGateway','create'],
    ['EC2::Route','ec2:ReplaceRoute','update'],
    ['EC2::RouteTable','ec2:CreateRouteTable','create'],
    ['EC2::Subnet','ec2:ModifySubnetAttribute','update'],
    ['EC2::SubnetRouteTableAssociation','ec2:ReplaceRouteTableAssociation','create'],
    ['EC2::VPC','ec2:ModifyVpcAttribute','update'],
    ['EC2::VPCEndpoint','ec2:ModifyVpcEndpoint','update'],
    ['EC2::VPCGatewayAttachment','ec2:AttachInternetGateway','update'],
    ['Events::Rule','events:PutRule','update'],
    ['Glue::Database','glue:UpdateDatabase','update'],
    ['Athena::WorkGroup','athena:UpdateWorkGroup','update'],
    ['IAM::ManagedPolicy','iam:CreatePolicyVersion','update'],
    ['IAM::OIDCProvider','iam:UpdateOpenIDConnectProvider','update'],
    ['IAM::User','iam:UpdateUser','update'],
    ['KMS::Key','kms:PutKeyPolicy','update'],
    ['KMS::Alias','kms:UpdateAlias','update'],
    ['KinesisFirehose::DeliveryStream','firehose:UpdateDestination','update'],
    ['Lambda::Permission','lambda:AddPermission','create'],
    ['Logs::LogGroup','logs:CreateLogGroup','create'],
    ['Route53::RecordSet','route53:ChangeResourceRecordSets','update'],
    ['S3::BucketPolicy','s3:PutBucketPolicy','update'],
    ['SQS::Queue','sqs:SetQueueAttributes','update'],
  ];
  for(const [name,action,handler] of primary){
    const type='AWS::'+name;
    const {input,schema}=setup(type,{},action);
    schema.handlers[handler]=schema.handlers.create;
    if(handler==='update')input.before={Type:type,Properties:{}};
    Object.assign(input.change,{change:handler,handlers:[handler]});
    input.simulate=denied;
    const rows=await permissions(input);
    assert.ok(rows.some(row=>row.action===action && row.severity!=='none'),name+' '+action);
  }
});

// @verifies DI-028-01
test('only the documented settings suppress optional operations',async()=>{
  const cases=[
    ['Lambda::Function','lambda:PutFunctionScalingConfig','FunctionScalingConfig'],
    ['DynamoDB::Table','dynamodb:EnableKinesisStreamingDestination','KinesisStreamSpecification'],
    ['DynamoDB::Table','dynamodb:PutResourcePolicy','ResourcePolicy'],
    ['DynamoDB::Table','dynamodb:PutResourcePolicy','StreamSpecification.ResourcePolicy'],
    ['S3::Bucket','s3:CreateBucketMetadataTableConfiguration','MetadataConfiguration'],
    ['S3::Bucket','s3:CreateBucketMetadataTableConfiguration','MetadataTableConfiguration'],
    ['RDS::DBInstance','rds:AddRoleToDBInstance','AssociatedRoles'],
    ['EFS::FileSystem','elasticfilesystem:PutFileSystemPolicy','FileSystemPolicy'],
    ['SNS::Topic','sns:Subscribe','Subscription'],
    ['EC2::SecurityGroup','ec2:AuthorizeSecurityGroupIngress','SecurityGroupIngress'],
    ['SecretsManager::Secret','secretsmanager:ReplicateSecretToRegions','ReplicaRegions'],
    ['ECS::Cluster','ecs:PutClusterCapacityProviders','DefaultCapacityProviderStrategy'],
    ['IAM::Role','iam:PutRolePermissionsBoundary','PermissionsBoundary'],
    ['CodePipeline::Pipeline','codepipeline:DisableStageTransition','DisableInboundStageTransitions'],
    ['EC2::VPC','ec2:ModifyVpcTenancy','InstanceTenancy'],
    ['Events::Rule','events:PutTargets','Targets'],
    ['IAM::OIDCProvider','iam:AddClientIDToOpenIDConnectProvider','ClientIdList'],
    ['IAM::User','iam:CreateLoginProfile','LoginProfile'],
    ['KMS::Key','kms:EnableKeyRotation','EnableKeyRotation'],
    ['KinesisFirehose::DeliveryStream','firehose:StartDeliveryStreamEncryption','DeliveryStreamEncryptionConfigurationInput']
  ];
  for(const [name,action,property] of cases){
    const type='AWS::'+name;
    for(const present of [false,true]){
      const props=present?property.split('.').reduceRight((value,key)=>({[key]:value}),true):{};
      const {input,schema}=setup(type,props,action);
      input.before={Type:type,Properties:{}};
      Object.assign(input.change,{change:'update',handlers:['update']});
      schema.handlers.update=schema.handlers.create;
      input.fieldChanged=key=>Object.hasOwn(props,key);
      input.simulate=denied;
      const hits=(await permissions(input)).filter(row=>row.action===action);
      assert.ok(hits.length && hits.every(row=>(row.severity!=='none')===present),name+' '+action+' '+present);
    }
  }
});
