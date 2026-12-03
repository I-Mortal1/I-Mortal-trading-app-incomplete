// Test-only loader: executes exact transformed bytes and permits one dependency.
import {readFile} from 'node:fs/promises';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import * as ethers from 'ethers';
export async function recoveryIntentFixture(candidate){
 if(!candidate)return import('./recovery-v3.mjs');
 const {SourceTextModule,SyntheticModule}=await import('node:vm');
 const file=resolve(candidate),source=await readFile(file,'utf8');
 const module=new SourceTextModule(source,{identifier:pathToFileURL(file).href});
 await module.link(specifier=>{
  if(specifier!=='ethers')throw Error('UNEXPECTED_INTENT_DEPENDENCY');
  return new SyntheticModule(Object.keys(ethers),function(){for(const [name,value]of Object.entries(ethers))this.setExport(name,value);});
 });
 await module.evaluate();return module.namespace;
}
