import type * as library from '@foo-log-inc/cfn-rehearsal';
import { createRequire } from 'node:module';
export const role = 'arn:aws:iam::123456789012:role/CfnDeploy';
export const connection: NonNullable<NonNullable<Parameters<typeof library.run>[2]>['connection']> = {
  region: 'us-east-1',
  async call(operation, input) {
    switch (operation) {
      case 'cloudformation:DescribeStacks':
        if (input.StackName === 'old') return { Stacks: [{ StackStatus: 'CREATE_COMPLETE', EnableTerminationProtection: false }] };
        throw Error('Stack does not exist');
      case 'cloudformation:GetTemplate': return { TemplateBody: { Resources: {} } };
      case 'cloudformation:ListStackResources': return { StackResourceSummaries: [] };
      case 'cloudformation:DetectStackDrift': return { StackDriftDetectionId: 'sample' };
      case 'cloudformation:DescribeStackDriftDetectionStatus':
        return { Timestamp: 10, DetectionStatus: 'DETECTION_COMPLETE' };
      case 'cloudformation:DescribeStackResourceDrifts': return { StackResourceDrifts: [] };
      case 'cloudformation:ListExports': return { Exports: [] };
      case 'cloudformation:GetResource': throw Object.assign(Error('Not found'), { name: 'ResourceNotFoundException' });
      case 'cloudformation:DescribeType':
        return { Schema: JSON.stringify({ primaryIdentifier: ['/properties/LogGroupName'], handlers: { create: { permissions: ['logs:CreateLogGroup', 'logs:PutRetentionPolicy', 'logs:AssociateKmsKey'] } } }) };
      case 'iam:GetRole': return { Role: { Arn: role } };
      case 'iam:ListRolePolicies': return { PolicyNames: ['grant'] };
      case 'iam:ListAttachedRolePolicies': return { AttachedPolicies: [] };
      case 'iam:GetRolePolicy':
        return { PolicyDocument: JSON.stringify({ Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] }) };
      case 'iam:SimulateCustomPolicy':
        return { EvaluationResults: input.ActionNames.map((EvalActionName: string) => ({ EvalActionName,
          EvalDecision: !input.ContextEntries || EvalActionName === 'logs:CreateLogGroup' ? 'allowed' : 'implicitDeny' })) };
      default: throw Error('Unexpected operation: ' + operation);
    }
  }
};

// The installed CLI uses the same local AWS responses as the API checks.
const sdk = createRequire(import.meta.resolve('@foo-log-inc/cfn-rehearsal'));
for (const [service, client] of Object.entries({cloudcontrol:'CloudControlClient',cloudformation:'CloudFormationClient',iam:'IAMClient',ssm:'SSMClient'})) {
  const Client = sdk('@aws-sdk/client-' + service)[client];
  Client.prototype.send = async (command: {constructor:{name:string},input:Record<string,unknown>}) => {
    const op = (service === 'cloudcontrol' ? 'cloudformation' : service) + ':' + command.constructor.name.replace(/Command$/, '');
    return connection.call(op as Parameters<typeof connection.call>[0], command.input);
  };
}
