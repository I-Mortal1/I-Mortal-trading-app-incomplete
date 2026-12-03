// Operator-only offline packaging/test runner. Never grant to an app/model.
// I_Mortal: deny before tool loading, writes, transforms or test processes.
throw Error('I_Mortal_PREBUILD_SECURITY_DENIED');
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {resolve,dirname,relative,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
const {obfuscateJavaScript,obfuscatorVersion}=await import('./release-hardening/obfuscate-javascript.mjs');
const root=resolve(fileURLToPath(new URL('..',import.meta.url))),output=resolve(process.argv[2]??'');
if(!output.startsWith(resolve(root,'artifacts')+sep)||process.argv.length!==3)throw Error('FRESH_ARTIFACT_OUTPUT_REQUIRED');
await mkdir(output);const candidate=resolve(output,'candidate');await mkdir(candidate);
const tests=['model-retirement','model-caller-identity','inspected-answer-snapshot','model-receiver-channel','inference-usage-path','inference-serving','surplus-seller','model-completion-ledger','model-completion-receiver','tee-model-completion','model-completion-boundary','bankr-conversation','bankr-chat','prompt-injection-boundary','llm-credential-boundary','wallet-key-encoding-boundary','model-content-inspection','model-tool-results','harness-authority'];
const transformed=new Set(['I_Mortal-bounded-response.mjs','model-content-inspection.mjs','model-receiver-channel.mjs','inference-usage-store.mjs','model-completion-ledger.mjs','model-completion-receiver.mjs','tee-model-completion.mjs','bankr-conversation.mjs','bankr-chat.mjs','bankr-model-broker.mjs','native-worker.mjs'].map(n=>'components/local-trading-agent/src/'+n));
const queue=tests.map(n=>'components/local-trading-agent/tests/'+n+'.test.mjs'),seen=new Set(),source_sha256={},transformed_sha256={};
const sha=b=>createHash('sha256').update(b).digest('hex');
while(queue.length){
 const name=queue.pop();if(seen.has(name))continue;seen.add(name);
 if(!name.startsWith('components/local-trading-agent/')&&!name.startsWith('components/account-authentication-host/wwwroot/')&&name!=='components/exchange-cli-tools/tool-pins.json')throw Error('UNEXPECTED_SOURCE_CLOSURE: '+name);
 const raw=await readFile(resolve(root,name));source_sha256[name]=sha(raw);
 let content=raw;
 if(transformed.has(name)){
  content=obfuscateJavaScript(raw.toString(),name);
  if(content!==obfuscateJavaScript(raw.toString(),name))throw Error('NONDETERMINISTIC_TRANSFORM');
  transformed_sha256[name]=sha(content);
 }
 await mkdir(dirname(resolve(candidate,name)),{recursive:true});await writeFile(resolve(candidate,name),content);
 if(name.endsWith('.mjs'))for(const match of raw.toString().matchAll(/(?:\bfrom\s*|\bimport\s*)['"]([^'"]+)['"]/g)){
  if(match[1].startsWith('.'))queue.push(relative(root,resolve(root,dirname(name),match[1])).split(sep).join('/'));
  else if(!match[1].startsWith('node:'))throw Error('UNPACKAGED_EXTERNAL_DEPENDENCY');
 }
}
if(Object.keys(transformed_sha256).length!==transformed.size)throw Error('INCOMPLETE_CHANGED_MODULE_COVERAGE');
// Fixed public test/native metadata dependencies; no source fallback or real secrets.
for(const name of ['components/local-trading-agent/tests/windows-store-fixture.ps1',...(process.platform==='win32'?['components/local-trading-agent/native/bin/windows-private-store.node','components/local-trading-agent/native/bin/windows-private-store.node.json']:[])]){
 const raw=await readFile(resolve(root,name));source_sha256[name]=sha(raw);
 await mkdir(dirname(resolve(candidate,name)),{recursive:true});await writeFile(resolve(candidate,name),raw);
}
await writeFile(resolve(candidate,'package.json'),'{"type":"module","private":true}\n');
const args=tests.map(n=>resolve(candidate,'components/local-trading-agent/tests/'+n+'.test.mjs'));
const result=spawnSync(process.execPath,['--test',...args],{encoding:'utf8',shell:false,timeout:180000,maxBuffer:4*1024*1024});
await writeFile(resolve(output,'tests.log'),(result.stdout??'')+(result.stderr??''));
const counts=Object.fromEntries([...result.stdout.matchAll(/(?:# |\u2139 )(tests|pass|fail|skipped) (\d+)\b/g)].map(m=>[m[1],Number(m[2])]));
if(result.error||result.status!==0||counts.tests!==197||counts.pass!==197||counts.fail!==0||counts.skipped!==0)throw Error('TRANSFORMED_MODEL_BOUNDARY_TESTS_FAILED');
await writeFile(resolve(output,'verification.json'),JSON.stringify({scope:'shared-model-completion-boundary-software-transformation-only',platform:process.platform,obfuscatorVersion,source_sha256,transformed_sha256,checks:counts,os_sandbox_accepted:false,final_package_accepted:false,all_five_platforms_accepted:false,production_ready:false,live_signing_enabled:false},null,2)+'\n');
console.log('TRANSFORMED_MODEL_COMPLETION_CHECKS_PASSED: 197; deployed isolation pending');
