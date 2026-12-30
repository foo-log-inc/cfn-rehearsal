import type {Doc,Environment} from './model.js';
import type {Finding} from './generated/types.js';
import {evaluate,uncertain} from './template.js';

// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/intrinsic-function-reference-foreach.html
// @implements DI-082
export function extensions(source:Doc, parameters:Doc, env:Environment, stack:string, findings:Finding[]) {
  if(!source.Transform)return source;
  const transforms=[source.Transform].flat();
  const index=transforms.indexOf('AWS::LanguageExtensions');
  if(index<0)return source;
  const sam=transforms.indexOf('AWS::Serverless-2016-10-31');
  if(sam>=0 && sam<index)findings.push({check:'template',severity:'warning',message:'Unsupported transform order'});
  const result:Doc={...source,Transform:transforms.filter(t=>t!=='AWS::LanguageExtensions')};
  function evaluateValue(expression:any){
    const probe={Parameters:source.Parameters,Mappings:source.Mappings,Resources:{},
      Outputs:{Items:{Value:expression}}};
    return evaluate(probe,parameters,{...env,stacks:env.stacks??{}},stack,false).template.Outputs.Items.Value;
  }
  function expand(node:any, vars:Record<string,string>):any {
    const substitute=(s:string)=>s.replace(/([$&])\{([^{}]+)\}/g,(token,kind,k)=>{
      if(!Object.hasOwn(vars,k))return token;
      return kind==='&'?vars[k].replace(/[^a-zA-Z0-9]/g,''):vars[k];
    });
    if(typeof node==='string')return substitute(node);
    if(!node || typeof node!=='object')return node;
    if(Array.isArray(node))return node.map(v=>expand(v,vars));
    if(Object.keys(node).length===1 && typeof node.Ref==='string' && Object.hasOwn(vars,node.Ref))return vars[node.Ref];
    const out:Doc={};
    function put(key:string,value:any){
      if(Object.hasOwn(out,key)) throw Error('Duplicate expanded key '+key);
      Object.defineProperty(out,key,{value,enumerable:true,writable:true,configurable:true});
    }
    for(const [key,value] of Object.entries<any>(node)){
      if(!key.startsWith('Fn::ForEach::')){
        put(substitute(key),expand(value,vars));
        continue;
      }
      if(!Array.isArray(value)||value.length!==3 || typeof value[0]!=='string')throw Error('Invalid '+key);
      const [name,collection,fragment]=value;
      const items=evaluateValue(expand(collection,vars));
      if(!Array.isArray(items)||uncertain(items)){
        findings.push({check:'template',severity:'warning',message:'Unsupported unresolved collection: '+key});
        continue;
      }
      for(const item of items){
        for(const [k,v] of Object.entries(expand(fragment,{...vars,[name]:String(item)}))) put(k,v);
      }
    }
    // Fold only values known before SAM expansion.
    if(Object.keys(out).length===1 && (out['Fn::Length']!=null || out['Fn::ToJsonString']!=null ||
        out['Fn::FindInMap']?.length===4)){
      const resolved=evaluateValue(out);
      if(resolved!==undefined && !uncertain(resolved))return resolved;
    }
    return out;
  }
  for(const section of ['Conditions','Resources','Outputs']){
    if(source[section])result[section]=expand(source[section],{});
  }
  return result;
}
