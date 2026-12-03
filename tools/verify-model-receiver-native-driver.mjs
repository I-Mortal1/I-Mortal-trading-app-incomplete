// Operator-only offline verification. Never expose to app/model harnesses.
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {resolve,dirname} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {auditReceiverModule,snapshot} from './release-hardening/build-model-receiver.mjs';
import {obfuscateJavaScript,obfuscatorVersion} from './release-hardening/obfuscate-javascript.mjs';
const root=fileURLToPath(new URL('..',import.meta.url));
const name='components/local-trading-agent/src/model-receiver-native-driver.mjs';
const testName='components/local-trading-agent/tests/model-receiver-native-driver.test.mjs';
const sha=x=>createHash('sha256').update(x).digest('hex');
const raw=await snapshot(resolve(root,name)),testRaw=await snapshot(resolve(root,testName));
const imports=auditReceiverModule(raw.toString(),name);
if(imports.sort().join(',')!=='node:stream,node:util')throw Error('CLOSED_BRIDGE_IMPORTS_REQUIRED');
const code=obfuscateJavaScript(raw.toString(),name);
if(code!==obfuscateJavaScript(raw.toString(),name)||code===raw.toString()||/\breleaseReplyBuffered\b|\badmissionStarted\b/.test(code))throw Error('DETERMINISTIC_IDENTIFIER_TRANSFORMATION_REQUIRED');
if(auditReceiverModule(code,name).sort().join(',')!=='node:stream,node:util')throw Error('TRANSFORM_CHANGED_CAPABILITIES');
const out=resolve(root,'artifacts/receiver-node-driver-20261102',process.platform);await mkdir(out,{recursive:true});
const target=resolve(out,'model-receiver-native-driver.mjs');await writeFile(target,code);
const runs=[];
for(const transformed of [false,true]){
 const env={PATH:process.env.PATH,...(process.platform==='win32'?{SystemRoot:process.env.SystemRoot}:{}),...(transformed?{IMORTAL_NATIVE_DRIVER_TEST_ENTRY:pathToFileURL(target).href}:{})};
 const result=spawnSync(process.execPath,['--test','--test-reporter=tap',resolve(root,testName)],{cwd:root,env,encoding:'utf8',timeout:30000,maxBuffer:1024*1024});
 await writeFile(resolve(out,transformed?'transformed.tap':'source.tap'),result.stdout??'');
 if(result.status!==0||result.error||!/^# pass 27$/m.test(result.stdout)||!/^# fail 0$/m.test(result.stdout)||!/^# skipped 0$/m.test(result.stdout))throw Error('BRIDGE_RUNTIME_CHECKS_FAILED');
 runs.push({transformed,passed:27,skipped:0});
}
if(sha(await snapshot(resolve(root,name)))!==sha(raw)||sha(await snapshot(resolve(root,testName)))!==sha(testRaw)||sha(await readFile(target))!==sha(code))throw Error('BRIDGE_INPUT_CHANGED');
const report={scope:'standalone-js-native-driver-software-not-native-host-or-client-acceptance',platform:process.platform,node:process.version,source:name,source_sha256:sha(raw),test:testName,test_sha256:sha(testRaw),transformed_sha256:sha(code),transformed_bytes:Buffer.byteLength(code),obfuscator_version:obfuscatorVersion,imports,transformation_reproducible:true,runs,native_transport_driver_accepted:false,actual_account_mapping_accepted:false,final_service_or_client_package_accepted:false,all_five_platforms_accepted:false,production_ready:false,live_signing_enabled:false,trading_model_modified:false};
await writeFile(resolve(out,'review.json'),JSON.stringify(report,null,2)+'\n');console.log(JSON.stringify(report));
