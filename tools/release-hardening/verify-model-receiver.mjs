// Offline operator verifier. A matching hash is not code/boot attestation.
import {lstat,readdir,realpath} from 'node:fs/promises';
import {resolve,dirname,relative,sep} from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {tokenizer} from 'acorn';
import {snapshot,RECEIVER_SOURCES,CHANNEL_SOURCE} from './build-model-receiver.mjs';
const sha=b=>createHash('sha256').update(b).digest('hex');
const HEX=/^[a-f0-9]{64}$/;
const record=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
const exactFields=(value,expected)=>record(value)&&Object.keys(value).length===expected.length&&expected.every(name=>Object.hasOwn(value,name));
const hashPin=value=>typeof value==='string'&&HEX.test(value);
function parseManifest(raw) {
 const source=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw);
 const manifest=JSON.parse(source);
 const containers=[];
 let previous;
 // JSON.parse validates syntax. The tokenizer preserves keys discarded by JSON.parse.
 for(const token of tokenizer(source,{ecmaVersion:2022})){
  const label=token.type.label;
  if(label==='{'||label==='[')containers.push(label==='{'?new Set():null);
  else if(label==='}'||label===']')containers.pop();
  else if(label===':'){
   const keys=containers.at(-1);
   if(keys.has(previous.value))throw Error('DUPLICATE_MANIFEST_FIELD');
   keys.add(previous.value);
  }
  previous=token;
 }
 return manifest;
}
export async function verifyModelReceiver({folder,manifestSha256}){
 folder=resolve(folder);
 if(!hashPin(manifestSha256)||await realpath(folder)!==folder)throw Error('PINNED_CANONICAL_COMPONENT_REQUIRED');
 const raw=await snapshot(resolve(folder,'manifest.json'),1024*1024);if(sha(raw)!==manifestSha256)throw Error('COMPONENT_MANIFEST_PIN_MISMATCH');
 let m;try{m=parseManifest(raw);}catch{throw Error('INVALID_COMPONENT_MANIFEST');}
 if(!record(m))throw Error('INVALID_COMPONENT_MANIFEST');
 const channel=m.protocol==='imortal-model-receiver-component-v2';
 const expectedBuiltins=['node:crypto','node:fs','node:module','node:path','node:sqlite','node:url','node:util','node:perf_hooks',...(channel?['node:stream','node:events']:[])].sort();
 const expectedExports=['ModelCompletionLedger','createBankrModelBroker','createModelCompletionReceiver',...(channel?['serveModelReceiverChannel']:[])];
 const fields=['protocol','target','entry','exports','files','sources','builtins','tools','node_runtime_packaged','operating_system_packaged','release_approved','production_ready','live_signing_enabled','loaded_code_attestation_established','all_five_platforms_accepted'];
 if(!exactFields(m,fields)||JSON.stringify(m.builtins)!==JSON.stringify(expectedBuiltins))throw Error('EXACT_COMPONENT_PROFILE_REQUIRED');
 if(!['imortal-model-receiver-component-v1','imortal-model-receiver-component-v2'].includes(m.protocol)||!['windows','linux'].includes(m.target)||m.entry!=='service.mjs'||JSON.stringify(m.exports)!==JSON.stringify(expectedExports)||!exactFields(m.tools,['acorn','obfuscator'])||m.tools.acorn!=='8.15.0'||m.tools.obfuscator!=='5.9.0')throw Error('COMPONENT_PROFILE_MISMATCH');
 for(const name of ['node_runtime_packaged','operating_system_packaged','release_approved','production_ready','live_signing_enabled','loaded_code_attestation_established','all_five_platforms_accepted'])if(m[name]!==false)throw Error('COMPONENT_CANNOT_AUTHORIZE_PRODUCTION');
 if(!m.files||Array.isArray(m.files)||Object.keys(m.files).length<3||Object.keys(m.files).length>256)throw Error('COMPLETE_COMPONENT_INVENTORY_REQUIRED');
 const expectedSources=[...RECEIVER_SOURCES,...(channel?[CHANNEL_SOURCE]:[]),...(m.target==='windows'?['components/local-trading-agent/native/bin/windows-private-store.node','components/local-trading-agent/native/bin/windows-private-store.node.json']:[])].sort();
 if(!exactFields(m.sources,expectedSources)||Object.values(m.sources).some(pin=>!hashPin(pin))||!exactFields(m.files,[...expectedSources,'package.json','service.mjs']))throw Error('REVIEWED_COMPONENT_CLOSURE_REQUIRED');
 const expectedDirs=new Set();
 for(const [name,item] of Object.entries(m.files)){
  if(!name||name.includes('\\')||name.split('/').some(p=>!p||['.','..','tests','node_modules','protected security','credentials','secrets','artifacts'].includes(p))||!['service.mjs','package.json'].includes(name)&&!name.startsWith('components/')||!exactFields(item,['sha256','size'])||!hashPin(item.sha256)||!Number.isSafeInteger(item.size)||item.size<0||item.size>8*1024*1024)throw Error('SAFE_COMPONENT_INVENTORY_REQUIRED');
  let parent=dirname(name).split(sep).join('/');while(parent!=='.'){expectedDirs.add(parent);parent=dirname(parent).split(sep).join('/');}
 }
 const root=resolve(folder,'component');if(await realpath(root)!==root||!(await lstat(root)).isDirectory())throw Error('CANONICAL_COMPONENT_TREE_REQUIRED');
 const actual=new Set(),dirs=new Set(),queue=[root];
 while(queue.length){const parent=queue.pop();for(const file of await readdir(parent)){const path=resolve(parent,file),name=relative(root,path).split(sep).join('/'),meta=await lstat(path);if(actual.size+dirs.size>=1024||meta.isSymbolicLink())throw Error('UNEXPECTED_COMPONENT_TREE');if(meta.isDirectory()){dirs.add(name);queue.push(path);}else if(meta.isFile()&&meta.nlink===1)actual.add(name);else throw Error('UNEXPECTED_COMPONENT_TREE');}}
 if(actual.size!==Object.keys(m.files).length||[...actual].some(n=>!Object.hasOwn(m.files,n))||dirs.size!==expectedDirs.size||[...dirs].some(n=>!expectedDirs.has(n)))throw Error('COMPONENT_TREE_MISMATCH');
 for(const [name,item] of Object.entries(m.files)){const bytes=await snapshot(resolve(root,name));if(bytes.length!==item.size||sha(bytes)!==item.sha256)throw Error('COMPONENT_FILE_MISMATCH');}
 return {scope:'offline-exact-component-content-verification-only',files_verified:actual.size,manifest_sha256:manifestSha256,target:m.target,production_ready:false,loaded_code_attestation_established:false};
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 const [folder,manifestSha256]=process.argv.slice(2);if(!folder||!manifestSha256||process.argv.length!==4)throw Error('FOLDER_AND_MANIFEST_PIN_REQUIRED');console.log(JSON.stringify(await verifyModelReceiver({folder,manifestSha256})));
}
