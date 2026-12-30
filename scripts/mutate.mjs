// Run from the project root after building. Never edit the files under dist.
import {spawn} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {SourceMap} from 'node:module';
import {availableParallelism} from 'node:os';
import {pathToFileURL} from 'node:url';
import ts from 'typescript';

// @implements DI-090
const suites={
  preflight:['preflight'],
  'execution-role':['execution-role','engine'],
  simulation:['engine','permissions'], 'data-loss':['template','engine'],
  changes:['template','engine'], ledger:['template','engine','preflight'],
  template:['template','engine','permissions'], permissions:['permissions','engine']
};
// @implements DI-090
const flip={'===':'!==','!==':'===','&&':'||','||':'&&','>':'>=','<':'<=','<=':'<','>=':'>','true':'false','false':'true'};
// @implements DI-090
const known=JSON.parse(readFileSync('scripts/equivalent.json','utf8'));
// @implements DI-090
const args=process.argv.slice(2);
// @implements DI-090
if(args.some(arg=>!Object.hasOwn(suites,arg))&&!(args.length===1&&args[0]==='--diff')){
  throw Error('Expected --diff or module names: '+Object.keys(suites).join(', '));
}
// @implements DI-090
const diff=args[0]==='--diff'?readFileSync(0,'utf8'):undefined;
// @implements DI-090
const lines=new Set();
// @implements DI-090
if(diff!==undefined){
  let file;
  for(const row of diff.split('\n')){
    if(row.startsWith('+++ '))file=row.slice(4).replace(/^b\//,'');
    const range=/^@@ .*? \+(\d+)(?:,(\d+))? @@/.exec(row);
    if(range)for(let i=0;i<Number(range[2]??1);i++)lines.add(file+':'+(Number(range[1])+i));
  }
}

// @implements DI-090
function mutations(name){
  const file='src/'+name+'.ts';
  const source=readFileSync(file,'utf8');
  const {outputText,sourceMapText}=ts.transpileModule(source,{fileName:file,compilerOptions:{
    target:ts.ScriptTarget.ES2023,module:ts.ModuleKind.ESNext,sourceMap:true
  }});
  const js=readFileSync('dist/'+name+'.js','utf8');
  if(outputText.split('//# sourceMappingURL=')[0]!==js)throw Error('Rebuild '+file);
  const map=new SourceMap(JSON.parse(sourceMapText));
  const ast=ts.createSourceFile(name+'.js',js,ts.ScriptTarget.Latest,true);
  const result=[],seen=new Map();
  function add(node,to){
    const start=node.getStart();
    function original(pos){
      const {line,character}=ast.getLineAndCharacterOfPosition(pos);
      return map.findEntry(line,character).originalLine+1;
    }
    const line=original(start),end=original(node.end-1);
    const from=node.getText();
    const context=(ts.isBinaryExpression(node.parent)?node.parent:node).getText();
    const key=[name,context,from,to].join('|');
    const index=(seen.get(key)??0)+1;
    seen.set(key,index);
    if(diff!==undefined){
      let i=line;
      while(i<=end&&!lines.has(file+':'+i))i++;
      if(i>end)return;
    }
    result.push({file,line,id:key+'|'+index,start,from,to});
  }
  function visit(node){
    if(ts.isIfStatement(node)){
      add(node.expression,'true');
      add(node.expression,'false');
    }
    if(ts.isBinaryExpression(node)){
      const op=node.operatorToken;
      if(Object.hasOwn(flip,op.getText()))add(op,flip[op.getText()]);
    }
    if(node.kind===ts.SyntaxKind.TrueKeyword||node.kind===ts.SyntaxKind.FalseKeyword)add(node,flip[node.getText()]);
    ts.forEachChild(node,visit);
  }
  visit(ast);
  return result;
}

// A fresh process isolates module state, timers and failures such as endless loops.
// @implements DI-090
const hook=`
import {registerHooks} from 'node:module';
const {target,start,from,to}=JSON.parse(process.env.MUTATION);
let loaded=false;
registerHooks({load(url,ctx,next){
  const result=next(url,ctx);
  if(url!==target)return result;
  const js=result.source.toString();
  if(js.slice(start,start+from.length)!==from)throw Error('Stale build');
  loaded=true;
  return {...result,source:js.slice(0,start)+to+js.slice(start+from.length)};
}});
process.on('exit',()=>{if(!loaded)process.exitCode=2});
`;
// @implements DI-090
function check(name,suite,{start=0,from='',to=''}={}){
  const target=pathToFileURL('dist/'+name+'.js').href;
  return new Promise((resolve,reject)=>{
    const child=spawn(process.execPath,['--max-old-space-size=192','--import','data:text/javascript,'+encodeURIComponent(hook),
      '--test','--test-isolation=none','--test-reporter=tap','test/'+suite+'.test.mjs'],{
      env:{...process.env,MUTATION:JSON.stringify({target,start,from,to})},timeout:20000,killSignal:'SIGKILL'
    });
    let output='',err='',failed=false;
    child.stdout.on('data',b=>{
      output+=b;
      if(/(^|\n)not ok \d+ /.test(output)){
        failed=true;
        child.kill('SIGKILL');
      }
    });
    child.stderr.on('data',b=>err+=b);
    child.on('error',reject);
    child.on('close',(code,signal)=>{
      if(failed)resolve(true);
      else if(code===0&&/# pass [1-9]/.test(output))resolve(false);
      else if(code===1&&/# fail [1-9]/.test(output))resolve(true);
      else reject(Error(JSON.stringify({name,suite,start,code,signal,err,tail:output.slice(-400)})));
    });
  });
}
// @implements DI-090
const jobs=[];
// @implements DI-090
for(const [name,tests] of Object.entries(suites)){
  if(args.length&&diff===undefined&&!args.includes(name))continue;
  const items=mutations(name);
  if(!items.length)continue;
  console.error(name,items.length);
  for(const suite of tests)if(await check(name,suite))throw Error('Failing baseline '+suite);
  for(const item of items)jobs.push({name,tests,item});
}
console.error(jobs.length,'mutations selected');
// @implements DI-090
const counts={killed:0,equivalent:0,survived:0,errors:0};
// @implements DI-090
const stale=diff===undefined&&(!args.length||Object.keys(suites).every(name=>args.includes(name)))
  ?new Set(Object.keys(known)):undefined;
// @implements DI-090
const pending=jobs.values();
// @implements DI-090
async function worker(){
  next:for(const {name,tests,item} of pending){
    try{
      for(const suite of tests)if(await check(name,suite,item)){
        counts.killed++;
        continue next;
      }
      stale?.delete(item.id);
      if(known[item.id])counts.equivalent++;
      else {counts.survived++;console.log(JSON.stringify(item));}
    }catch(error){
      stale?.delete(item.id);
      counts.errors++;
      console.error(JSON.stringify({item,error:error.message}));
    }
  }
}
// @implements DI-090
await Promise.all(Array.from({length:Math.min(availableParallelism(),6)},worker));
console.error(counts);
// @implements DI-090
if(stale?.size)for(const id of stale)console.error('Stale equivalence reason:',id);
if(counts.errors||counts.survived||stale?.size)process.exitCode=1;
