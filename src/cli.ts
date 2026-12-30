#!/usr/bin/env node
import { createRequire } from 'node:module';
import type {RunOptions} from './generated/types.js';
import { createProgram } from './generated/program.js';

// @implements DI-070 DI-075
function report(response:{exitCode:number;stdout?:string;stderr?:string}){
  process.exitCode=response.exitCode;
  if(response.stdout)process.stdout.write(response.stdout);
  if(response.stderr)process.stderr.write(response.stderr+'\n');
}

// @implements DI-074 DI-075
const program=createProgram(async()=>{
  const {run,drift,snapshot}=await import('./index.js');
  return {
    // The parser checks each choice before passing raw strings to this handler.
    async run(plan,options,{region,profile}){report(await run({plan},options as RunOptions,{region,profile}));},
    async drift(plan,options,{region,profile}){report(await drift({plan},options,{region,profile}));},
    async snapshot(plan,options,{region,profile}){report(await snapshot({plan},options,{region,profile}));}
  };
},createRequire(import.meta.url)('../package.json').version,{
  onUsageError(error){
    process.stderr.write(error.message+'\n');
    return 2;
  }
});

// @implements DI-075
await program.parse();
