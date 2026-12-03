// Operator-only, synthetic file metadata tests. Not a released client package.
import {readFile,writeFile,mkdir,copyFile,realpath} from 'node:fs/promises';
import {resolve,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {obfuscateJavaScript,obfuscatorVersion} from './release-hardening/obfuscate-javascript.mjs';
const root=resolve(fileURLToPath(new URL('..',import.meta.url))),args=process.argv.slice(2);
if(args.length!==2||args[0]!=='--output')throw Error('FRESH_ARTIFACT_OUTPUT_REQUIRED');
const output=resolve(args[1]);if(!output.startsWith(resolve(root,'artifacts')+sep)||await realpath(resolve(output,'..'))!==resolve(output,'..'))throw Error('CANONICAL_ARTIFACT_OUTPUT_REQUIRED');
await mkdir(output);await mkdir(resolve(output,'src'));await mkdir(resolve(output,'tests'));
const sha=b=>createHash('sha256').update(b).digest('hex'),source_sha256={},transformed_sha256={};
for(const name of ['storage.mjs','windows-private-store.mjs']){
 const relative='components/local-trading-agent/src/'+name,raw=await readFile(resolve(root,relative)),value=obfuscateJavaScript(raw.toString(),relative);
 if(value!==obfuscateJavaScript(raw.toString(),relative))throw Error('NONDETERMINISTIC_TRANSFORM');
 source_sha256[relative]=sha(raw);transformed_sha256[name]=sha(value);await writeFile(resolve(output,'src',name),value);
}
for(const name of ['storage-path.test.mjs','private-temp.mjs','windows-store-fixture.ps1']){const path='components/local-trading-agent/tests/'+name,raw=await readFile(resolve(root,path));source_sha256[path]=sha(raw);await writeFile(resolve(output,'tests',name),raw);}
if(process.platform==='win32'){
 await mkdir(resolve(output,'native'));await mkdir(resolve(output,'native/bin'));
 for(const name of ['windows-private-store.node','windows-private-store.node.json'])await copyFile(resolve(root,'components/local-trading-agent/native/bin',name),resolve(output,'native/bin',name));
}
const result=spawnSync(process.execPath,[resolve(output,'tests/storage-path.test.mjs')],{encoding:'utf8',shell:false,timeout:60000,maxBuffer:1024*1024});
await writeFile(resolve(output,'tests.log'),(result.stdout??'')+(result.stderr??''));
if(result.error||result.status!==0||!/(?:# |\u2139 )pass 8\b/.test(result.stdout)||!/(?:# |\u2139 )skipped 0\b/.test(result.stdout))throw Error('TRANSFORMED_STORAGE_POLICY_TESTS_FAILED');
await writeFile(resolve(output,'verification.json'),JSON.stringify({scope:'storage-path-transformation-software-only',platform:process.platform,obfuscatorVersion,source_sha256,transformed_sha256,tests_passed:8,skipped:0,native_identifier_transformation_accepted:false,final_package_accepted:false,production_ready:false,live_signing_enabled:false},null,2)+'\n');
console.log('TRANSFORMED_STORAGE_PATH_TESTS_PASSED; final package acceptance pending');
