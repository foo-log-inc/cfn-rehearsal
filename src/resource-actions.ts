import {uncertain} from './template.js';
import type {Doc,Environment} from './model.js';

// Each entry links the role to the action targets documented by the service.
// @implements DI-081
export type Use={role?:string;service:string;action?:string;arn:string;notice?:string;unresolved?:boolean;optional:boolean};
// @implements DI-081
export const functionType='AWS::Lambda::Function';
// @implements DI-081
export const taskType='AWS::ECS::TaskDefinition';
// Strip ECS selectors without splitting the stack:id marker in a generated secret ARN.
// @implements DI-081
const secretArn=(value:string)=>value.replace(/(:secret:(?:\u0002\[[^\]]+\]|[^:\u0002])+):.*$/,'$1');
// @implements DI-081
export function resourceActions(resource:Doc,env:Environment,fnRole?:(name:string)=>string|undefined,ref?:string){
  const uses:Use[]=[];
  if(!/^AWS::(?:Lambda::(?:Function|EventSourceMapping|EventInvokeConfig)|StepFunctions::StateMachine|ECS::TaskDefinition|Events::Rule|Scheduler::Schedule)$/.test(resource.Type))return uses;
  const {Type,Properties:p={}}=resource;
  const prefix=(service:string)=>'arn:'+env.partition+':'+service+':'+env.region+':'+env.account+':';
  function add(role:string|undefined,service:string,actions:string,arn='*',optional=false){
    for(const action of actions.split(' '))uses.push({role,service,action:action||undefined,arn,optional});
  }
  function skip(label:string,value:unknown,role?:string,service='lambda'){
    const unresolved=typeof value!=='string'||uncertain(value);
    uses.push({role,service,optional:false,arn:'*',unresolved,
      notice:unresolved?'Cannot determine '+label+'.':'Unsupported '+label+': '+value});
  }
  // https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
  function destination(role:string|undefined,arn:string){
    if(arn==null)return;
    const action=typeof arn==='string'&&({s3:'s3:PutObject',sqs:'sqs:SendMessage',sns:'sns:Publish',events:'events:PutEvents',lambda:'lambda:InvokeFunction'} as Doc)[arn.split(':')[2]];
    if(action==='s3:PutObject')add(role,'lambda','s3:ListBucket',arn);
    if(action)add(role,'lambda',action,action==='s3:PutObject'?arn+'/*':arn);
    else skip('Lambda destination',arn,role);
  }
  const rules:Record<string,()=>void>={
    [functionType](){
      // https://docs.aws.amazon.com/lambda/latest/dg/configuration-vpc.html
      if(p.VpcConfig&&!(Array.isArray(p.VpcConfig.SubnetIds)&&p.VpcConfig.SubnetIds.length===0))add(p.Role,'lambda','ec2:CreateNetworkInterface ec2:DescribeNetworkInterfaces ec2:DescribeSubnets ec2:DeleteNetworkInterface ec2:AssignPrivateIpAddresses ec2:UnassignPrivateIpAddresses','*');
      // https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
      destination(p.Role,p.DeadLetterConfig?.TargetArn);
      // https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AWSXRayDaemonWriteAccess.html
      if(p.TracingConfig?.Mode==='Active')add(p.Role,'lambda','xray:PutTraceSegments xray:PutTelemetryRecords','*',true);
      // https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AWSLambdaBasicExecutionRole.html
      if(p.Code||p.LoggingConfig||p.FunctionName){
        const group=p.LoggingConfig?.LogGroup??('/aws/lambda/'+(p.FunctionName??(ref&&!uncertain(ref)?ref:'*')));
        const arn=prefix('logs')+'log-group:'+group;
        add(p.Role,'lambda','logs:CreateLogGroup',arn,true);
        add(p.Role,'lambda','logs:CreateLogStream logs:PutLogEvents',arn+':log-stream:*',true);
      }
    },
    'AWS::Lambda::EventSourceMapping'(){
      const arn=p.EventSourceArn;
      const role=fnRole?.(p.FunctionName);
      destination(role,p.DestinationConfig?.OnFailure?.Destination);
      if(typeof arn!=='string'||!['sqs','kinesis','dynamodb'].includes(arn.split(':')[2])){
        skip('event source',p.SelfManagedEventSource?'self-managed':arn,role);
        return;
      }
      // https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AWSLambdaSQSQueueExecutionRole.html
      if(arn.includes(':sqs:'))add(role,'lambda','sqs:ReceiveMessage sqs:DeleteMessage sqs:GetQueueAttributes',arn);
      // https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AWSLambdaKinesisExecutionRole.html
      if(arn.includes(':kinesis:')){
        add(role,'lambda','kinesis:DescribeStream kinesis:DescribeStreamSummary kinesis:GetRecords kinesis:GetShardIterator kinesis:ListShards',arn.split('/consumer/')[0]);
        if(arn.includes('/consumer/'))add(role,'lambda','kinesis:SubscribeToShard',arn);
      }
      // https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AWSLambdaDynamoDBExecutionRole.html
      if(arn.includes(':dynamodb:')){
        add(role,'lambda','dynamodb:DescribeStream dynamodb:GetRecords dynamodb:GetShardIterator',arn);
      }
    },
    // https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
    'AWS::Lambda::EventInvokeConfig'(){
      const role=fnRole?.(p.FunctionName);
      destination(role,p.DestinationConfig?.OnFailure?.Destination);
      destination(role,p.DestinationConfig?.OnSuccess?.Destination);
    },
    // https://docs.aws.amazon.com/step-functions/latest/dg/cw-logs.html
    'AWS::StepFunctions::StateMachine'(){
      // https://docs.aws.amazon.com/step-functions/latest/dg/concepts-xray-tracing.html
      if(p.TracingConfiguration?.Enabled)add(p.RoleArn,'states','xray:PutTraceSegments xray:PutTelemetryRecords xray:GetSamplingRules xray:GetSamplingTargets','*',true);
      if(p.LoggingConfiguration&&p.LoggingConfiguration.Level!=='OFF')
        add(p.RoleArn,'states','logs:CreateLogDelivery logs:GetLogDelivery logs:UpdateLogDelivery logs:DeleteLogDelivery logs:ListLogDeliveries logs:PutResourcePolicy logs:DescribeResourcePolicies logs:DescribeLogGroups','*');
      else add(p.RoleArn,'states','');
    },
    [taskType](){
      if(p.TaskRoleArn)add(p.TaskRoleArn,'ecs-tasks','');
      if(p.ExecutionRoleArn)add(p.ExecutionRoleArn,'ecs-tasks','');
      const execution=p.ExecutionRoleArn||p.RequiresCompatibilities?.includes('FARGATE');
      for(const c of p.ContainerDefinitions??[]){
        // https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonECSTaskExecutionRolePolicy.html
        const image=execution&&/^(\d+)\.dkr\.ecr\.([^.]+)\.amazonaws\.com(?:\.cn)?\/([^:@]+)/.exec(c.Image);
        if(image){
          add(p.ExecutionRoleArn,'ecs-tasks','ecr:GetAuthorizationToken');
          add(p.ExecutionRoleArn,'ecs-tasks','ecr:GetDownloadUrlForLayer ecr:BatchGetImage',
            'arn:'+env.partition+':ecr:'+image[2]+':'+image[1]+':repository/'+image[3]);
        }else if(execution&&uncertain(c.Image))skip('ECS image',c.Image,p.ExecutionRoleArn,'ecs-tasks');
        const log=c.LogConfiguration;
        // https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_LogConfiguration.html
        if(execution&&log?.LogDriver==='awslogs'){
          const group=prefix('logs')+'log-group:'+(log.Options?.['awslogs-group']??'*');
          if(String(log.Options?.['awslogs-create-group'])==='true')add(p.ExecutionRoleArn,'ecs-tasks','logs:CreateLogGroup',group);
          add(p.ExecutionRoleArn,'ecs-tasks','logs:CreateLogStream logs:PutLogEvents',group+':log-stream:*');
        }
        // https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html
        const credentials=c.RepositoryCredentials?.CredentialsParameter;
        if(credentials)add(p.ExecutionRoleArn,'ecs-tasks','secretsmanager:GetSecretValue',
          credentials.startsWith('arn:')?secretArn(credentials):prefix('secretsmanager')+'secret:'+credentials+'-*');
        for(const {Type,Value} of c.EnvironmentFiles??[])if(Type==='s3'&&typeof Value==='string'){
          add(p.ExecutionRoleArn,'ecs-tasks','s3:GetObject',Value);
          add(p.ExecutionRoleArn,'ecs-tasks','s3:GetBucketLocation',Value.split('/')[0]);
        }
        for(const item of [...c.Secrets??[],...log?.SecretOptions??[]]){
          const value=item.ValueFrom;
          if(typeof value!=='string')continue;
          const secret=value.includes(':secretsmanager:');
          add(p.ExecutionRoleArn,'ecs-tasks',secret?'secretsmanager:GetSecretValue':'ssm:GetParameters',
            secret?secretArn(value):value.startsWith('arn:')?value:prefix('ssm')+'parameter/'+value.replace(/^\//,''));
        }
      }
    },
    // https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-events-iam-roles.html
    // https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html
    'AWS::Events::Rule'(){
      for(const t of p.Targets??[]){
        const role=t.RoleArn??p.RoleArn;
        if(!role){
          if(typeof t.Arn==='string' && /^arn:[^:]+:(?:states:|kinesis:|ecs:|events:[^:]*:[^:]*:api-destination\/)/.test(t.Arn))
            uses.push({service:'events',optional:false,arn:t.Arn,unresolved:true,
              notice:'EventBridge target '+t.Id+' requires RoleArn.'});
          continue;
        }
        const actions:Record<string,string>={states:'states:StartExecution',kinesis:'kinesis:PutRecord',
          lambda:'lambda:InvokeFunction',sns:'sns:Publish',sqs:'sqs:SendMessage',logs:'logs:CreateLogStream logs:PutLogEvents',
          events:t.Arn?.includes(':api-destination/')?'events:InvokeApiDestination':'events:PutEvents',ecs:'ecs:RunTask'};
        const ecs=t.EcsParameters?.TaskDefinitionArn;
        const action=actions[t.Arn?.split(':')[2]];
        if(!action)skip('EventBridge target',t.Arn,role,'events');
        else add(role,'events',action,ecs??t.Arn);
      }
    },
    // https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-templated.html
    'AWS::Scheduler::Schedule'(){
      const t=p.Target;
      if(!t)return;
      // https://docs.aws.amazon.com/scheduler/latest/UserGuide/configuring-schedule-dlq.html
      if(t.DeadLetterConfig?.Arn)add(t.RoleArn,'scheduler','sqs:SendMessage',t.DeadLetterConfig.Arn);
      const actions:Record<string,string>={states:'states:StartExecution',sqs:'sqs:SendMessage',lambda:'lambda:InvokeFunction',
        sns:'sns:Publish',kinesis:'kinesis:PutRecord',firehose:'firehose:PutRecord',events:'events:PutEvents',
        ecs:'ecs:RunTask',codepipeline:'codepipeline:StartPipelineExecution',sagemaker:'sagemaker:StartPipelineExecution'};
      const action=actions[t.Arn?.split(':')[2]];
      if(!action)skip('Scheduler target',t.Arn,t.RoleArn,'scheduler');
      else add(t.RoleArn,'scheduler',action,t.EcsParameters?.TaskDefinitionArn??t.Arn);
    }
  };
  if(Object.hasOwn(rules,Type))rules[Type]();
  return uses;
}
