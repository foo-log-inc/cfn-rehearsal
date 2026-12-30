import upstream from './StatefulResources.json' with {type:'json'};
import exclusions from './stateful-exclusions.json' with {type:'json'};
import additions from './stateful-additions.json' with {type:'json'};
import type {Plan,Result} from './generated/types.js';
import type {Proposal} from './ledger.js';

// @implements DI-093
export const stateful=new Set([...Object.keys(upstream.ResourceTypes),...Object.keys(additions)]);
// @implements DI-093
stateful.delete('AWS::CloudFormation::Stack');

// @implements DI-093
export const excludedTypes=new Set(exclusions.flatMap(group=>group.types));

// @implements DI-093
const policies:Record<string,string|{operations:Partial<Record<'delete'|'replace',string>>}>=additions;

// @implements DI-094
export function dataLoss(declarations:Plan['acceptedDataLoss'],result:Result){
  const key=(stack:string,id:string,op:string)=>JSON.stringify([stack,id,op]);
  const accepted=new Map<string,{indices:number[];next:number;lastStep?:number}>();
  const used=new Set<number>();
  declarations?.forEach((d,index)=>{
    const id=key(d.stack,d.resource,d.change);
    const queue=accepted.get(id);
    if(queue)queue.indices.push(index);
    else accepted.set(id,{indices:[index],next:0});
  });
  const unchecked=new Map<string,Set<string>>();
  return {
    check({stack,changes,findings,possibleReplacements}:Proposal,step:number){
      for(const {logicalId,type,change,handlers} of changes){
        if(change!=='replace' && !(change==='delete' && handlers.includes('delete')))continue;
        const possible=change==='replace' && possibleReplacements?.has(logicalId);
        if(!stateful.has(type)){
          if(!excludedTypes.has(type)){
            if(!unchecked.has(stack))unchecked.set(stack,new Set());
            unchecked.get(stack)!.add((possible?'possible ':'')+change+' '+logicalId+' ('+type+')');
          }
          continue;
        }
        const policy=policies[type];
        const operations=typeof policy==='object'?policy.operations:undefined;
        if(operations && !operations[change])continue;
        const id=key(stack,logicalId,change);
        const queue=accepted.get(id);
        const risk=operations?.[change]??(type==='AWS::CloudFormation::StackSet' || type==='AWS::ServiceCatalog::CloudFormationProvisionedProduct'?
          'This operation may delete data. Resources inside this container were not inspected':
          change==='delete'?'Data will be deleted':
          possible?'Replacement may start with empty storage':'Replacement will start with empty storage');
        const row={check:'data' as const,logicalId,dataChange:change};
        const label=type+' '+change+' '+stack+'/'+logicalId;
        if(queue && queue.next<queue.indices.length){
          const index=queue.indices[queue.next++];
          const entry=declarations![index];
          used.add(index);
          queue.lastStep=step;
          result.summary.acceptedDataLoss=(result.summary.acceptedDataLoss??0)+1;
          findings.push({...row,severity:'none',acceptedReason:entry.reason,
            message:'Accepted data loss: '+label+' — '+entry.reason});
        }else{
          const example=JSON.stringify([{stack,resource:logicalId,change,reason:'Explain why this is intended'}]);
          const source=upstream.ResourceTypes[type as keyof typeof upstream.ResourceTypes];
          const empty=source && 'DeleteRequiresEmptyResource' in source && handlers.includes('delete');
          findings.push({...row,severity:possible?'warning':'error',
            message:risk+'. '+label+'. '+
              (queue?'The last matching declaration was used in step '+queue.lastStep+'. ':'')+
              'Add to plan: acceptedDataLoss: '+example+
              (empty?' Deletion fails unless the resource is empty.':'')});
        }
      }
    },
    finish(){
      for(const [stack,items] of unchecked)
        (result.unchecked??=[]).push(stack+': stored data not reviewed for '+[...items].join(', '));
      for(const [index,d] of (declarations??[]).entries())if(!used.has(index))
        (result.unusedDataLoss??=[]).push(d.stack+'/'+d.resource+' '+d.change+' — '+d.reason);
    }
  };
}
