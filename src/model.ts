import type { Change, Finding, Plan } from './generated/types.js';
import type { SimulateCustomPolicyCommandInput, SimulateCustomPolicyCommandOutput } from '@aws-sdk/client-iam';

// @implements DI-055
export type Doc = Record<string, any>;
// @implements DI-001
export type StackInput = NonNullable<Plan['steps']>[number]['stacks'][number];
// @implements DI-010
export type Resource = { logical_id: string; type: string; physical_id: string; arn?: string };
// @implements DI-024
export interface Stack {
  capabilities?:string[];
  status?: string;
  termination_protection?: boolean;
  inputOrigins?: Map<string,string>;
  changedUnknownOutputs?: Set<string>;
  template: Doc;
  parameters: Doc;
  resources: Resource[];
  exports: Record<string, string>;
  tags: Record<string,string>;
  role?: string;
  ssm_equal?: Record<string, boolean | null>;
  undecidedOutputs?: Set<string>;
  outputs?: Record<string,string>;
}
// @implements DI-035
export interface Role {
  arn: string;
  policies: {name:string;document:Doc}[];
  managed_policy_arns: string[];
  trust?: Doc;
  boundary_arn?: string | null;
}
// @implements DI-024
export interface Environment {
  resource_checks?:Record<string,{status:"present"|"absent"|"unknown"|"too_many";action?:string}>;
  account: string;
  region: string;
  partition: string;
  stacks: Record<string,Stack>;
  stack_errors?: Record<string,string>;
  absent_stacks?: string[];
  pending_change_sets?: string[];
  unreadable_roles?: string[];
  roles: Record<string,Role>;
  managed_policies: Record<string,{document:Doc}>;
  ssm_parameters: string[];
  exports: Record<string,{value:string;stack:string;importers:string[]}>;
  schemas: Record<string,Doc>;
}
// @implements DI-036
export type Simulate = (input:SimulateCustomPolicyCommandInput)=>Promise<SimulateCustomPolicyCommandOutput>;
// @implements DI-014
export interface Evaluation {
  inlineTransform?:boolean;
  ambiguousExports?: Set<string>;
  uncheckedText?:Set<string>;
  // Track dependency changes through parameters and child outputs for this evaluation only.
  impacts?:Map<string,'same'|'changed'|'unknown'>;
  inputOrigins?: Map<string,string>;
  identities: Map<string,import('./names.js').Identity>;
  template: Doc;
  findings: Finding[];
  imports: string[];
  ssm: string[];
  undecidedOutputs?: Set<string>;
  ssmInputs?: Set<string>;
  exports: Record<string,string>;
}
// @implements DI-027
export interface PermissionInput {
  execution?:{identity:Role;managed:Environment['managed_policies']};
  regions?:Set<string>;
  env: Environment;
  role?: string;
  change: Change;
  before?: Doc;
  after?: Doc;
  stack: string;
  tags: Record<string,string>;
  fieldChanged?: (key:string)=>boolean|undefined;
  deploymentGroups?: {before: Map<string,Doc|undefined>; after: Map<string,Doc|undefined>};
  localRoles?: Map<string,string>;
  simulate: Simulate;
}
