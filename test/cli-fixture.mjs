// Exercise the real executable and parser without contacting AWS.
import {registerHooks} from 'node:module';
registerHooks({
  resolve(specifier,context,next){
    if(specifier!=='./index.js'||!context.parentURL?.endsWith('/dist/cli.js'))return next(specifier,context);
    if(process.env.TEST_REHEARSAL==='load')throw Error('load failed');
    return {shortCircuit:true,url:import.meta.url};
  }
});
async function respond(command,args,options,context){
  switch(process.env.TEST_REHEARSAL){
    case 'exception': throw Error('handler failed');
    case 'pause':
      process.stderr.write('ready');
      await new Promise(()=>setInterval(()=>{},60000));
      break;
    case 'large': return {exitCode:0,stdout:'a'.repeat(2**20)+'END\n'};
    case 'blocked': return {exitCode:1,stdout:'BLOCKED\n',stderr:'failure'};
  }
  return {exitCode:0,stdout:JSON.stringify({command,args,options,context})};
}
export const run=respond.bind(null,'run');
export const drift=respond.bind(null,'drift');
export const snapshot=respond.bind(null,'snapshot');
