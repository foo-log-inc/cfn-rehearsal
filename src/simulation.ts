import type { EvaluationResult, SimulateCustomPolicyCommandInput as Request } from '@aws-sdk/client-iam';
import type { Connection } from './aws.js';
import type { Simulate } from './model.js';
import { simulationKey } from './permissions.js';

// @implements DI-036
type Reply = Awaited<ReturnType<Simulate>>;
// @implements DI-036
type Pending = {
  resolve: (value: Reply) => void;
  reject: (error: unknown) => void;
};

// Keep the single-action interface for both applicability and role decisions.
// @implements DI-026 DI-031 DI-036 DI-072
export function simulator(connection: Connection): Simulate {
  const groups = new Map<string, {
    results: Map<string, Promise<Reply>>;
    pending: Map<string, Pending>;
  }>();

  async function send(input: Request, pending: Map<string, Pending>, actions: string[]): Promise<void> {
    const results = new Map<string, EvaluationResult>();
    try {
      let marker: string | undefined;
      do {
        const page = await connection.call('iam:SimulateCustomPolicy', {
          ...input, ActionNames: actions, ...(marker ? {Marker: marker} : {})
        });
        for (const row of page.EvaluationResults ?? []) {
          if (row.EvalActionName) results.set(row.EvalActionName.toLowerCase(), row);
        }
        marker = page.IsTruncated ? page.Marker : undefined;
      } while (marker);
      for (const action of actions) {
        const row = results.get(action.toLowerCase());
        pending.get(action)!.resolve({$metadata:{}, EvaluationResults: row ? [row] : []});
      }
    } catch (error) {
      if(actions.length===1 && actions[0].includes('*') && error instanceof Error &&
          ['InvalidInput','InvalidInputException','ValidationError'].includes(error.name)){
        pending.get(actions[0])!.resolve({$metadata:{},EvaluationResults:[]});
      } else if (actions.length > 1 && error instanceof Error &&
          (error.name === 'InvalidInput' || error.name === 'InvalidInputException')) {
        const mid = Math.floor(actions.length / 2);
        await Promise.all([send(input,pending,actions.slice(0,mid)),send(input,pending,actions.slice(mid))]);
      } else {
        for (const action of actions) pending.get(action)!.reject(error);
      }
    }
  }

  return input => {
    const action = input.ActionNames![0];
    const key = simulationKey(action.includes('*') ? input : {...input,ActionNames:[]});
    let group = groups.get(key);
    if (!group) {
      group = {results:new Map(), pending:new Map()};
      groups.set(key,group);
    }
    const existing = group.results.get(action);
    if (existing) return existing;
    const pending = group.pending;
    if (!pending.size) {
      queueMicrotask(() => {
        group.pending = new Map();
        void send(input,pending,[...pending.keys()]);
      });
    }
    const result = new Promise<Reply>((resolve,reject)=>pending.set(action,{resolve,reject}));
    group.results.set(action,result);
    return result;
  };
}
