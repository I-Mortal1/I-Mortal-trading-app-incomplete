// Operator-only offline component builder. Never expose to app/model harnesses.
import {parse,version as acornVersion} from 'acorn';
import {readFile,lstat,realpath,open,mkdir,writeFile} from 'node:fs/promises';
import {constants} from 'node:fs';
import {resolve,dirname,relative,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {obfuscateJavaScript,obfuscatorVersion} from './obfuscate-javascript.mjs';
const BUILTINS=new Set(['node:crypto','node:util','node:fs','node:sqlite','node:path','node:module','node:url','node:perf_hooks']);
const ROOTS=['model-completion-receiver','model-completion-ledger','bankr-model-broker'];
export const RECEIVER_SOURCES=Object.freeze([
 ...['I_Mortal-bounded-response.mjs','I_Mortal-model-tool-definitions.mjs','model-tool-history.mjs','private-store-parent-preflight.mjs','private-store-ancestor-policy.mjs'].map(n=>'components/local-trading-agent/src/'+n),
 ...['bankr-access.mjs','bankr-model-broker.mjs','bip39-english-public.json','llm-auth-boundary.mjs','model-completion-ledger.mjs','model-completion-receiver.mjs','public-native-reply.mjs','recognized-secret-text.mjs','windows-private-store.mjs'].map(n=>'components/local-trading-agent/src/'+n),
 ...['bankr-chat-intents.mjs','trade-expiry.mjs','trading-reply-envelope.mjs','trading-result-policy.mjs','trading-public-errors.mjs','exchange-connection-routes.mjs','agent-trade-performance.mjs'].map(n=>'components/account-authentication-host/wwwroot/'+n)
]);
const nativeHelper='components/local-trading-agent/src/windows-private-store.mjs';
const nativeHelperPin='174b1528eaac37a5726e739b3d95e283cba860b202bc17cbb060811ce17bdf2a';
const sha=raw=>createHash('sha256').update(raw).digest('hex');
export const CHANNEL_SOURCE='components/local-trading-agent/src/model-receiver-channel.mjs';
function canonical(root,path,channel=false){const name=relative(root,path).split(sep).join('/');if(!RECEIVER_SOURCES.includes(name)&&!(channel&&name===CHANNEL_SOURCE))throw Error('RECEIVER_SOURCE_BOUNDARY_REQUIRED');return name;}
export async function snapshot(path,maximum=8*1024*1024){
 if(await realpath(path)!==path)throw Error('REGULAR_CANONICAL_SOURCE_REQUIRED');
 const before=await lstat(path);if(!before.isFile()||before.nlink!==1||before.size>maximum)throw Error('BOUNDED_REGULAR_SOURCE_REQUIRED');
 const matchesBefore=info=>info.isFile()&&info.dev===before.dev&&info.ino===before.ino&&info.mode===before.mode&&info.nlink===before.nlink&&info.size===before.size&&info.mtimeMs===before.mtimeMs&&info.ctimeMs===before.ctimeMs;
 const file=await open(path,constants.O_RDONLY|(process.platform==='win32'?0:constants.O_NOFOLLOW|constants.O_NONBLOCK));
 try{if(!matchesBefore(await file.stat()))throw Error('SOURCE_CHANGED');const chunks=[];let total=0;
  while(true){const chunk=Buffer.alloc(Math.min(65536,maximum-total+1)),{bytesRead}=await file.read(chunk);if(!bytesRead)break;total+=bytesRead;if(total>maximum)throw Error('SOURCE_LIMIT_EXCEEDED');chunks.push(chunk.subarray(0,bytesRead));}
  const raw=Buffer.concat(chunks),after=await file.stat(),named=await lstat(path);if(raw.length!==before.size||!matchesBefore(after)||!matchesBefore(named)||await realpath(path)!==path)throw Error('SOURCE_CHANGED');return raw;
 }finally{await file.close();}
}
export function auditReceiverModule(source,name){
 let ast;try{ast=parse(source,{ecmaVersion:'latest',sourceType:'module'});}catch{throw Error('INVALID_RECEIVER_SOURCE_SYNTAX');}
 const queue=[{node:ast,parent:null}];
 while(queue.length){const {node:n,parent}=queue.pop();if(!n||typeof n!=='object')continue;
  if(n.source?.value?.startsWith('node:')){
   const ledger=name==='components/local-trading-agent/src/model-completion-ledger.mjs';
   const parentPreflight=name==='components/local-trading-agent/src/private-store-parent-preflight.mjs';
   const channel=name===CHANNEL_SOURCE;
   const allowed={
    'node:crypto':['createHash','randomBytes',...(ledger?['createHmac']:[])],
    'node:util':['types'],
    'node:fs':name===nativeHelper?['lstatSync','readFileSync']:ledger?['mkdirSync','lstatSync','realpathSync','openSync','closeSync']:parentPreflight?['lstatSync']:[],
    'node:sqlite':ledger?['DatabaseSync']:[],
    'node:path':ledger?['dirname','isAbsolute','resolve']:parentPreflight?['dirname']:[],
    'node:module':name===nativeHelper?['createRequire']:[],
    'node:url':name===nativeHelper?['fileURLToPath']:[],
    'node:perf_hooks':['model-content-inspection.mjs','model-completion-receiver.mjs','model-receiver-channel.mjs','bankr-conversation.mjs'].some(file=>name==='components/local-trading-agent/src/'+file)?['performance']:[],
    'node:stream':channel?['Readable','Writable']:[],
    'node:events':channel?['once']:[]
   }[n.source.value]??[];
   if(n.type!=='ImportDeclaration'||!n.specifiers.length||n.specifiers.some(s=>s.type!=='ImportSpecifier'||!allowed.includes(s.imported.name)||n.source.value==='node:module'&&s.local.name!==s.imported.name))throw Error('RECEIVER_BUILTIN_CAPABILITY_FORBIDDEN');
  }
  if(n.type==='Identifier'&&['globalThis','global','Function','eval','require'].includes(n.name))throw Error('AMBIENT_RECEIVER_CODE_CAPABILITY_FORBIDDEN');
  if(n.type==='Identifier'&&n.name==='process'&&!(parent?.type==='MemberExpression'&&parent.object===n&&!parent.computed&&['platform','getuid','arch'].includes(parent.property.name)))throw Error('AMBIENT_RECEIVER_PROCESS_CAPABILITY_FORBIDDEN');
  if(n.type==='ImportExpression'||n.type==='WithStatement'||n.type==='CallExpression'&&n.callee.type==='Identifier'&&['eval','require'].includes(n.callee.name)||n.type==='NewExpression'&&n.callee.type==='Identifier'&&n.callee.name==='Function')throw Error('DYNAMIC_RECEIVER_CODE_FORBIDDEN');
  if(n.type==='MemberExpression'&&n.object.type==='Identifier'&&n.object.name==='process'&&(n.computed||!['platform','getuid','arch'].includes(n.property.name)))throw Error('AMBIENT_RECEIVER_PROCESS_CAPABILITY_FORBIDDEN');
  if(n.type==='CallExpression'&&n.callee.type==='Identifier'&&n.callee.name==='createRequire'&&name!==nativeHelper)throw Error('UNAPPROVED_NATIVE_LOADER');
  for(const value of Object.values(n)){if(Array.isArray(value))queue.push(...value.map(node=>({node,parent:n})));else if(value&&typeof value==='object')queue.push({node:value,parent:n});}
 }
 return ast.body.filter(n=>n.type==='ImportDeclaration'||['ExportNamedDeclaration','ExportAllDeclaration'].includes(n.type)&&n.source).map(n=>n.source.value);
}
export async function buildModelReceiver({root,output,target,channel=false}){
 throw Error('I_Mortal_PREBUILD_SECURITY_DENIED');
 root=resolve(root);output=resolve(output);
 if(typeof channel!=='boolean'||!['windows','linux'].includes(target)||acornVersion!=='8.15.0'||obfuscatorVersion!=='5.9.0')throw Error('PINNED_RECEIVER_BUILD_REQUIRED');
 if(await realpath(root)!==root||!output.startsWith(resolve(root,'artifacts')+sep)||await realpath(dirname(output))!==dirname(output))throw Error('FRESH_CANONICAL_ARTIFACT_REQUIRED');
 const inputs=new Map(),builtins=new Set(),roots=[...ROOTS,...(channel?['model-receiver-channel']:[])],allowedBuiltins=new Set([...BUILTINS,...(channel?['node:stream','node:events']:[])]);
 const entry=roots.map(name=>`export {${name==='model-receiver-channel'?'serveModelReceiverChannel':name==='model-completion-receiver'?'createModelCompletionReceiver':name==='model-completion-ledger'?'ModelCompletionLedger':'createBankrModelBroker'}} from './components/local-trading-agent/src/${name}.mjs';`).join('\n');
 const queue=roots.map(name=>resolve(root,'components/local-trading-agent/src/'+name+'.mjs'));
 while(queue.length){
  const path=queue.pop(),name=canonical(root,path,channel);if(inputs.has(name))continue;
  if(inputs.size>=256||!name.endsWith('.mjs')&&!name.endsWith('.json'))throw Error('RECEIVER_SOURCE_TYPE_OR_COUNT_FORBIDDEN');
  const raw=await snapshot(path);
  if(name===nativeHelper&&sha(raw)!==nativeHelperPin)throw Error('REVIEWED_NATIVE_LOADER_REQUIRED');
  inputs.set(name,{raw,sha256:sha(raw)});
  if(name.endsWith('.mjs'))for(const specifier of auditReceiverModule(raw.toString(),name)){
   if(specifier.startsWith('node:')){if(!allowedBuiltins.has(specifier))throw Error('RECEIVER_BUILTIN_FORBIDDEN');builtins.add(specifier);}
   else{if(!specifier.startsWith('.'))throw Error('RECEIVER_EXTERNAL_DEPENDENCY_FORBIDDEN');const child=resolve(dirname(path),specifier);canonical(root,child,channel);queue.push(child);}
  }
 }
 if(inputs.size!==RECEIVER_SOURCES.length+(channel?1:0))throw Error('COMPLETE_REVIEWED_RECEIVER_CLOSURE_REQUIRED');
 if(target==='windows')for(const name of ['windows-private-store.node','windows-private-store.node.json']){const path='components/local-trading-agent/native/bin/'+name,raw=await snapshot(resolve(root,path),1024*1024);inputs.set(path,{raw,sha256:sha(raw)});}
 await mkdir(output);const candidate=resolve(output,'component');await mkdir(candidate);
 const files={},sources={};
 async function emit(name,raw){await mkdir(dirname(resolve(candidate,name)),{recursive:true});await writeFile(resolve(candidate,name),raw);files[name]={sha256:sha(raw),size:Buffer.byteLength(raw)};}
 for(const [name,input] of [...inputs].sort(([a],[b])=>a.localeCompare(b))){
  sources[name]=input.sha256;let raw=input.raw;
  if(name.endsWith('.mjs')){raw=obfuscateJavaScript(raw.toString(),name);if(raw!==obfuscateJavaScript(input.raw.toString(),name))throw Error('NONDETERMINISTIC_RECEIVER_TRANSFORM');}
  await emit(name,raw);
 }
 await emit('service.mjs',obfuscateJavaScript(entry,'model-receiver/service.mjs'));
 await emit('package.json','{"type":"module","private":true}\n');
 // Snapshot sources again: an offline package cannot mix source generations.
 for(const [name,input] of inputs)if(sha(await snapshot(resolve(root,name)))!==input.sha256)throw Error('SOURCE_CHANGED');
 const manifest={protocol:channel?'imortal-model-receiver-component-v2':'imortal-model-receiver-component-v1',target,entry:'service.mjs',exports:['ModelCompletionLedger','createBankrModelBroker','createModelCompletionReceiver',...(channel?['serveModelReceiverChannel']:[])],files,sources,builtins:[...builtins].sort(),tools:{acorn:acornVersion,obfuscator:obfuscatorVersion},node_runtime_packaged:false,operating_system_packaged:false,release_approved:false,production_ready:false,live_signing_enabled:false,loaded_code_attestation_established:false,all_five_platforms_accepted:false};
 const raw=JSON.stringify(manifest,null,2)+'\n';await writeFile(resolve(output,'manifest.json'),raw);
 return {manifest_sha256:sha(raw),files:Object.keys(files).length,first_party_modules:Object.keys(files).filter(n=>n.endsWith('.mjs')).length,production_ready:false};
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 const [output,target,profile]=process.argv.slice(2);if(!output||!target||!(process.argv.length===4||process.argv.length===5&&profile==='channel'))throw Error('OUTPUT_AND_TARGET_REQUIRED');
 console.log(JSON.stringify(await buildModelReceiver({root:fileURLToPath(new URL('../..',import.meta.url)),output,target,channel:profile==='channel'})));
}
