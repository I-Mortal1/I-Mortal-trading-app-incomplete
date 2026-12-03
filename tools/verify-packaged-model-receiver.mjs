// Operator-only tests against EXACT packaged exports. Test workspace is separate
// from the component. Product imports cannot fall back to development source.
import {readFile,writeFile,mkdir,cp,realpath} from 'node:fs/promises';
import {resolve,dirname} from 'node:path';import {fileURLToPath,pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
throw Error('I_Mortal_PREBUILD_SECURITY_DENIED');
const {verifyModelReceiver}=await import('./release-hardening/verify-model-receiver.mjs');
const root=fileURLToPath(new URL('..',import.meta.url)),[folderArg,pin,outputArg]=process.argv.slice(2);
if(process.argv.length!==5)throw Error('COMPONENT_PIN_AND_FRESH_TEST_OUTPUT_REQUIRED');
const folder=resolve(folderArg),output=resolve(outputArg);
if(!output.startsWith(resolve(root,'artifacts')+'/')&&!output.startsWith(resolve(root,'artifacts')+'\\'))throw Error('ARTIFACT_TEST_OUTPUT_REQUIRED');
if(await realpath(dirname(output))!==dirname(output))throw Error('CANONICAL_TEST_OUTPUT_PARENT_REQUIRED');
const before=await verifyModelReceiver({folder,manifestSha256:pin});
if(before.target!==(process.platform==='win32'?'windows':'linux'))throw Error('MATCHING_COMPONENT_TARGET_REQUIRED');
const manifest=JSON.parse(await readFile(resolve(folder,'manifest.json'),'utf8')),channel=manifest.protocol==='imortal-model-receiver-component-v2',expected=channel?52:31;
await mkdir(output);
const source=resolve(root,(channel?'artifacts/model-receiver-channel-20261102/transformed-':'artifacts/inference-usage-permissions-20261101/transformed-')+(process.platform==='win32'?'windows':'linux')+'/candidate');
const workspace=resolve(output,'test-workspace');await cp(source,workspace,{recursive:true});
const entry=pathToFileURL(resolve(folder,'component/service.mjs')).href;
const testNames=['model-completion-ledger','model-completion-receiver',...(channel?['model-receiver-channel']:[])];
for(const name of testNames){
 const path=resolve(workspace,'components/local-trading-agent/tests/'+name+'.test.mjs');let text=await readFile(path,'utf8');
 for(const module of ['model-completion-ledger','model-completion-receiver','bankr-model-broker','model-receiver-channel'])text=text.replaceAll("'../src/"+module+".mjs'",JSON.stringify(entry));
 await writeFile(path,text);
}
const files=testNames.map(n=>resolve(workspace,'components/local-trading-agent/tests/'+n+'.test.mjs'));
const result=spawnSync(process.execPath,['--test',...files],{encoding:'utf8',shell:false,timeout:180000,maxBuffer:4*1024*1024});
await writeFile(resolve(output,'tests.log'),(result.stdout??'')+(result.stderr??''));
if(result.error||result.status!==0||!new RegExp('(?:# |\\u2139 )pass '+expected+'\\b').test(result.stdout)||!/(?:# |\u2139 )skipped 0\b/.test(result.stdout))throw Error('PACKAGED_RECEIVER_TESTS_FAILED');
const after=await verifyModelReceiver({folder,manifestSha256:pin});
await writeFile(resolve(output,'verification.json'),JSON.stringify({scope:'actual-packaged-receiver-software-only',platform:process.platform,component:folderArg,manifest_sha256:pin,files_verified:after.files_verified,checks_passed:expected,source_fallback:false,component_unchanged:true,node_runtime_packaged:false,operating_system_packaged:false,production_ready:false,live_signing_enabled:false},null,2)+'\n');
console.log('ACTUAL_PACKAGED_RECEIVER_CHECKS_PASSED: '+expected+'; no production admission');
