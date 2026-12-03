// Test-only exact-byte transformed candidate loader. Not a production transport.
import {readFile} from 'node:fs/promises';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import * as crypto from 'node:crypto';
import * as ethers from 'ethers';
import * as mpt from '@ethereumjs/mpt';
export async function deploymentProofFixture(candidate){
 if(!candidate)return import('./deployment-proof-v3.mjs');
 const {SourceTextModule,SyntheticModule}=await import('node:vm');
 const file=resolve(candidate),module=new SourceTextModule(await readFile(file,'utf8'),{identifier:pathToFileURL(file).href});
 const allowed=new Map([['node:crypto',crypto],['ethers',ethers],['@ethereumjs/mpt',mpt]]);
 await module.link(specifier=>{
  const exports=allowed.get(specifier);if(!exports)throw Error('UNEXPECTED_PROOF_DEPENDENCY');
  return new SyntheticModule(Object.keys(exports),function(){for(const [name,value]of Object.entries(exports))this.setExport(name,value);});
 });
 await module.evaluate();return module.namespace;
}
