// Operator-only deterministic offline closure builder/test runner.
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {resolve,dirname,relative,sep} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
throw Error('I_Mortal_PREBUILD_SECURITY_DENIED');
const {auditReceiverModule,snapshot,RECEIVER_SOURCES}=await import('./release-hardening/build-model-receiver.mjs');
const {obfuscateJavaScript,obfuscatorVersion}=await import('./release-hardening/obfuscate-javascript.mjs');
const root=fileURLToPath(new URL('..',import.meta.url)),entry='components/local-trading-agent/src/model-receiver-principal-binding.mjs',test='components/local-trading-agent/tests/model-receiver-principal-binding.test.mjs';
const sha=x=>createHash('sha256').update(x).digest('hex'),allowed=new Set([...RECEIVER_SOURCES,entry]),inputs=new Map(),queue=[entry],builtins=new Set();
while(queue.length){
 const name=queue.pop();if(inputs.has(name))continue;if(!allowed.has(name)||inputs.size>=64)throw Error('CLOSED_PRINCIPAL_DEPENDENCIES_REQUIRED');
 const raw=await snapshot(resolve(root,name));inputs.set(name,raw);
 if(name.endsWith('.mjs'))for(const specifier of auditReceiverModule(raw.toString(),name)){
  if(specifier.startsWith('node:')){if(!['node:crypto','node:util'].includes(specifier))throw Error('PRINCIPAL_AMBIENT_CAPABILITY_FORBIDDEN');builtins.add(specifier);}
  else{if(!specifier.startsWith('.'))throw Error('PRINCIPAL_EXTERNAL_DEPENDENCY_FORBIDDEN');queue.push(relative(root,resolve(dirname(resolve(root,name)),specifier)).split(sep).join('/'));}
 }
}
const testRaw=await snapshot(resolve(root,test)),out=resolve(root,'artifacts/receiver-principal-binding-20261102',process.platform),component=resolve(out,'component');await mkdir(component,{recursive:true});
const files={},sources={};let transformedModules=0;
for(const [name,raw] of [...inputs].sort(([a],[b])=>a.localeCompare(b))){
 let code=raw;
 if(name.endsWith('.mjs')){code=obfuscateJavaScript(raw.toString(),name);if(code!==obfuscateJavaScript(raw.toString(),name)||code===raw.toString())throw Error('PRINCIPAL_TRANSFORM_REPRODUCIBILITY_REQUIRED');auditReceiverModule(code,name);transformedModules++;}
 const path=resolve(component,name);await mkdir(dirname(path),{recursive:true});await writeFile(path,code);files[name]={sha256:sha(code),size:Buffer.byteLength(code)};sources[name]=sha(raw);
}
const runs=[];
for(const transformed of [false,true]){
 const env={PATH:process.env.PATH,...(process.platform==='win32'?{SystemRoot:process.env.SystemRoot}:{}),...(transformed?{IMORTAL_PRINCIPAL_BINDING_TEST_ENTRY:pathToFileURL(resolve(component,entry)).href}:{})};
 const result=spawnSync(process.execPath,['--test','--test-reporter=tap',resolve(root,test)],{cwd:root,env,encoding:'utf8',timeout:30000,maxBuffer:1024*1024});await writeFile(resolve(out,transformed?'transformed.tap':'source.tap'),result.stdout??'');
 if(result.status!==0||result.error||!/^# pass 24$/m.test(result.stdout)||!/^# fail 0$/m.test(result.stdout)||!/^# skipped 0$/m.test(result.stdout))throw Error('PRINCIPAL_RUNTIME_CHECKS_FAILED');runs.push({transformed,passed:24,skipped:0});
}
for(const [name,raw] of inputs){if(sha(await snapshot(resolve(root,name)))!==sha(raw)||sha(await readFile(resolve(component,name)))!==files[name].sha256)throw Error('PRINCIPAL_SOURCE_CHANGED');}
if(sha(await snapshot(resolve(root,test)))!==sha(testRaw))throw Error('PRINCIPAL_TEST_CHANGED');
const report={scope:'trusted-principal-bound-model-broker-js-closure-software-only',platform:process.platform,node:process.version,entry,entry_sha256:sources[entry],test_sha256:sha(testRaw),sources,files,transformed_modules:transformedModules,imports:[...builtins].sort(),obfuscator_version:obfuscatorVersion,transformation_reproducible:true,runs,complete_native_runtime_packaged:false,actual_identity_service_accepted:false,actual_credential_service_accepted:false,full_identifier_obfuscation:false,all_five_platforms_accepted:false,production_ready:false,live_signing_enabled:false,trading_model_modified:false};
await writeFile(resolve(out,'review.json'),JSON.stringify(report,null,2)+'\n');console.log(JSON.stringify({platform:process.platform,files:Object.keys(files).length,transformedModules,runs,production_ready:false}));
