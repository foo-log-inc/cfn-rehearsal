import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync,spawn} from 'node:child_process';
import {once} from 'node:events';
import {closeSync,globSync,writeFileSync,mkdtempSync,openSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {parse} from 'yaml';

const entry=['--import','./test/cli-fixture.mjs','dist/cli.js'];
const single=['run','--stack','app','--template','examples/app.yaml'];
const env=mode=>({...process.env,TEST_REHEARSAL:mode});
function cli(args,status=0,mode='',stdio='pipe'){
  const child=spawnSync(process.execPath,[...entry,...args],{env:env(mode),encoding:'utf8',maxBuffer:2**21,stdio});
  assert.ifError(child.error);
  assert.equal(child.status,status,child.stderr);
  return child;
}

// @verifies FR-008-02
test('npx examples use the installed command or the versioned scoped package',()=>{
  const {name,version}=JSON.parse(readFileSync('package.json','utf8'));
  const local='--no-install cfn-rehearsal';
  const remote=name+'@'+version;
  function check(source,text){
    for(const [,invocation] of text.matchAll(/\bnpx\s+([^\n`]+)/g)){
      assert.ok([local,remote].some(prefix=>invocation===prefix||invocation.startsWith(prefix+' ')),source+' '+invocation);
    }
  }
  for(const file of globSync(['README.md','docs/guide.md','docs/cli-reference.md','contracts/cli-contract.yaml','examples/**/*'],{withFileTypes:true})){
    if(!file.isFile())continue;
    const text=readFileSync(join(file.parentPath,file.name),'utf8');
    check(file.name,text);
    if(['README.md','guide.md'].includes(file.name))assert.ok(text.includes('npx '+remote+' --help'));
  }
  for(const args of [[],['run'],['snapshot'],['drift']])check(args+' --help',cli([...args,'--help']).stdout);
});

// @verifies DI-070-01 DI-075-01
test('normal output drains to pipes and files and failures return nonzero',t=>{
  const dir=mkdtempSync(join(tmpdir(),'rehearsal-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const expected='a'.repeat(2**20)+'END\n';
  assert.equal(cli(single,0,'large').stdout,expected);
  const file=join(dir,'report.txt'),fd=openSync(file,'w');
  try{cli(single,0,'large',['ignore',fd,'pipe']);}finally{closeSync(fd);}
  assert.equal(readFileSync(file,'utf8'),expected);
  const blocked=cli(single,1,'blocked');
  assert.equal(blocked.stdout,'BLOCKED\n');
  assert.equal(blocked.stderr,'failure\n');
  const diagnostic=join(dir,'diagnostic.txt'),err=openSync(diagnostic,'w');
  try{cli(['snapshot','--unknown-inputMARK'],2,'load',['ignore','pipe',err]);}finally{closeSync(err);}
  const message=readFileSync(diagnostic,'utf8');
  assert.match(message,/unknown option/);
  assert.doesNotMatch(message,/inputMARK|load failed/);
  for(const mode of ['load','exception'])assert.match(cli(single,1,mode).stderr,/failed/);
});

// @verifies DI-070-01
test('closed output and interrupted rehearsals never signal success',{timeout:15000},async()=>{
  for(const signal of ['SIGINT','SIGTERM',null]){
    const child=spawn(process.execPath,[...entry,...single],{env:env(signal?'pause':'large')});
    const closed=once(child,'close');
    if(signal){
      await once(child.stderr,'data');
      child.kill(signal);
    }else child.stdout.destroy();
    const [status,reason]=await closed;
    assert.ok(status!==0&&(reason||status>0));
  }
});

// @verifies DI-074-01 DI-075-01 FR-007-02
test('the installed npm executable honors the CLI contract',t=>{
  const cwd=mkdtempSync(join(tmpdir(),'rehearsal-bin-'));
  t.after(()=>rmSync(cwd,{recursive:true,force:true}));
  const pkg=JSON.parse(readFileSync('package.json','utf8'));
  const contract=parse(readFileSync('contracts/cli-contract.yaml','utf8'));
  const [bin]=Object.keys(contract.command_sets);
  const {commands,global_options:globals}=contract.command_sets[bin];
  const npm=(args,dir)=>{
    const options={cwd:dir,encoding:'utf8'};
    const result=spawnSync('npm',args,options);
    assert.ifError(result.error);
    assert.equal(result.status,0,result.stderr);
    return result.stdout;
  };
  const [archive]=JSON.parse(npm(['pack','--ignore-scripts','--json','--pack-destination',cwd],process.cwd()));
  // Reuse the four dependencies installed by npm ci. Only the product comes from the tarball.
  const dependencies=Object.fromEntries(Object.keys(pkg.dependencies).map(name=>
    [name,'file:'+resolve('node_modules',name).replaceAll('\\','/')]));
  dependencies[pkg.name]='file:./'+archive.filename;
  writeFileSync(join(cwd,'package.json'),JSON.stringify({private:true,dependencies}));
  npm(['install','--offline','--ignore-scripts','--no-audit','--no-fund'],cwd);
  const preload=pathToFileURL(resolve('test/cli-fixture.mjs')).href;
  const executable=join('node_modules','.bin',bin);
  function invoke(args,status,mode=''){
    const options={cwd,encoding:'utf8',env:{...env(mode),NODE_OPTIONS:'--import='+preload}};
    const child=spawnSync(executable,args,options);
    assert.ifError(child.error);
    assert.equal(child.status,status,JSON.stringify(args)+' '+child.stderr);
    return child;
  }
  const exits=Object.fromEntries(Object.entries(commands.run.exits)
    .flatMap(([code,spec])=>spec['x-results'].map(verdict=>[verdict,Number(code)])));
  assert.equal(invoke(['--version'],exits.PASS,'load').stdout.trim(),pkg.version);
  const help=invoke(['--help'],exits.PASS,'load').stdout;
  assert.match(help,/Usage: cfn-rehearsal/);
  assert.doesNotMatch(help,/\bextract\b/);
  function invalid(args){
    const result=invoke(args,exits.INVALID_ARGUMENTS,'load');
    assert.ok(result.stderr);
    assert.doesNotMatch(result.stderr,/inputMARK|load failed/);
    assert.equal(result.stdout,'');
  }
  invalid(['extract']);
  const values={plan:'計画.yaml',template:'app.yaml',out:'env.json',snapshot:'env.json',
    stack:'sample',param:'A=B=C',region:'us-east-1',profile:'開発'};
  const value=o=>o.schema.type==='boolean'?true:values[o.name]??o.schema.enum?.[0]??'sample';
  const flags=entries=>Object.entries(entries).flatMap(([key,v])=>
    [v].flat().flatMap(item=>item===true?['--'+key]:['--'+key,item]));
  const context=Object.fromEntries(globals.map(o=>[o.name,value(o)]));
  for(const [name,cmd] of Object.entries(commands)){
    const positions=cmd.arguments??[], options=cmd.options??[];
    const required=[...positions,...options].filter(o=>o.required).map(o=>o.name);
    const {requiredOneOf:one=[],requiredTogether:together=[],mutuallyExclusive:exclusive=[]}=cmd.constraints??{};
    assert.deepEqual(Object.keys(cmd.exits),Object.keys(commands.run.exits));
    assert.ok(invoke([name,'--help'],exits.PASS,'load').stdout.includes(bin+' '+name));
    // Choose the smallest compatible invocation for each field, without enumerating a power set.
    function form(seed=[]){
      const keys=new Set([...required,...seed]);
      for(const group of together)if(group.some(k=>keys.has(k)))for(const k of group)keys.add(k);
      if(one.length&&!one.some(k=>keys.has(k))){
        const choice=one.find(k=>!exclusive.some(g=>g.includes(k)&&g.some(x=>keys.has(x))));
        assert.ok(choice,name+' '+seed);
        return form([...keys,choice]);
      }
      return keys;
    }
    function argsOf(keys){
      const args={},opts={};
      for(const o of positions)if(keys.has(o.name))args[o.name]=value(o);
      for(const o of options)if(keys.has(o.name)){
        opts[o.name]=o.repeatable?[value(o),o.name==='param'?'Stage=日本語':o.schema.enum?.[1]??'second']:value(o);
      }
      return {args,opts,argv:[name,...Object.values(args),...flags(opts)]};
    }
    const visited=new Set();
    for(const seed of [[],...[...positions,...options].map(o=>[o.name])]){
      const {args,opts,argv}=argsOf(form(seed));
      const key=JSON.stringify(argv);
      if(visited.has(key))continue;
      visited.add(key);
      const expected={command:name,args,options:opts,context};
      const result=invoke([...argv,...flags(context)],exits.PASS);
      assert.deepEqual(JSON.parse(result.stdout),expected);
      if(!seed.length){
        assert.deepEqual(JSON.parse(invoke([...flags(context),...argv],exits.PASS).stdout),expected);
        assert.equal(invoke(argv,exits.BLOCKED,'blocked').stdout,'BLOCKED\n');
        invalid([...argv,'--unknown-inputMARK']);
        invalid([...argv,'inputMARK']);
      }
    }
    for(const o of [...options,...globals]){
      if(o.schema.type==='boolean')continue;
      const keys=form([o.name]);
      keys.delete(o.name);
      const base=argsOf(keys).argv,flag='--'+o.name;
      invalid([...base,flag]);
      if(o.repeatable)continue;
      invalid([...base,flag,'inputMARK1',flag,'inputMARK2']);
      invalid([...base,flag,'inputMARK1',flag,'inputMARK1']);
      invalid([...base,flag+'=inputMARK1',flag+'=inputMARK2']);
    }
    for(const key of required){
      const keys=form();
      keys.delete(key);
      invalid(argsOf(keys).argv);
    }
    if(one.length)invalid(argsOf(new Set(required)).argv);
    for(const group of together)for(const key of group){
      const keys=form(group);
      keys.delete(key);
      invalid(argsOf(keys).argv);
    }
    for(const group of exclusive)invalid(argsOf(form(group)).argv);
  }
  const plan='-計画.yaml';
  assert.deepEqual(JSON.parse(invoke(['run','--',plan],exits.PASS).stdout).args,{plan});
  for(const input of ['', 'inputMARK'])invalid([...single,'--param',input]);
  const params=['A=B=C','Stage=日本語','-Key=value'];
  assert.deepEqual(JSON.parse(invoke([...single,...flags({param:params})],exits.PASS).stdout).options.param,params);
});

// @verifies DI-075-01
test('repeatable capability choices apply to every occurrence',()=>{
  const values=['CAPABILITY_IAM','CAPABILITY_NAMED_IAM','CAPABILITY_AUTO_EXPAND'];
  const args=values.flatMap(value=>['--capability',value]);
  assert.deepEqual(JSON.parse(cli([...single,...args]).stdout).options.capability,values);
  for(const prefix of [[],args])
    assert.match(cli([...single,...prefix,'--capability','BAD'],2).stderr,/CAPABILITY_NAMED_IAM/);
});
