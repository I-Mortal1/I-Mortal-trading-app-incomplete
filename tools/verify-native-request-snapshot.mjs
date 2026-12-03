// Offline developer verifier; never an app/model tool or production sandbox.
import assert from 'node:assert/strict';
import {readFile,writeFile,mkdir,realpath} from 'node:fs/promises';
import {resolve,relative,sep} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {obfuscateJavaScript,obfuscatorVersion} from './release-hardening/obfuscate-javascript.mjs';
const root=resolve(fileURLToPath(new URL('..',import.meta.url))),name='components/local-trading-agent/src/native-request-snapshot.mjs';
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
function suite(snapshot){
 const request=()=>({sourceOrigin:'https://wallet.example',message:{channel:'imortal.trading.v1',id:'11111111-1111-4111-8111-111111111111',method:'transaction-history',payload:{page:1}}});
 const denied=value=>assert.throws(()=>snapshot(value),/^Error: INVALID_NATIVE_REQUEST$/);
 let passed=0;
 const input=request(),out=snapshot(input);input.message.payload.page=2;assert.equal(out.message.payload.page,1);assert(Object.isFrozen(out.message.payload));assert.throws(()=>{out.message.method='shell';},TypeError);passed++;
 let invoked=0;const active=request();Object.defineProperty(active.message.payload,'path',{enumerable:true,get(){invoked++;throw Error('active');}});denied(active);assert.equal(invoked,0);passed++;
 const proxy=new Proxy(request(),{get(){invoked++;throw Error('trap');},ownKeys(){invoked++;throw Error('trap');},getPrototypeOf(){invoked++;throw Error('trap');}});denied(proxy);assert.equal(invoked,0);passed++;
 for(const payload of [new Array(1),Object.assign([],{extra:true}),{toJSON(){throw Error('active');}},Buffer.from('public'),{value:Infinity}])denied({...request(),message:{...request().message,payload}});passed++;
 for(const value of ['x'.repeat(32769),'\u0001'.repeat(6000)])denied({...request(),message:{...request().message,payload:{value}}});passed++;
 const cycle={};cycle.self=cycle;denied({...request(),message:{...request().message,payload:cycle}});let deep={};for(let i=0;i<26;i++)deep={next:deep};denied({...request(),message:{...request().message,payload:deep}});passed++;
 const session=new Proxy({},{get(){throw Error('private');},ownKeys(){throw Error('private');}}),native={...request(),session};denied(native);assert.equal(snapshot(native,{allowSession:true}).session,session);passed++;
 const publicInput=request();publicInput.message.payload.items=['ETH',null,1,true];publicInput.message.payload.optional=undefined;assert.deepEqual(JSON.parse(JSON.stringify(snapshot(publicInput))),JSON.parse(JSON.stringify(publicInput)));passed++;
 return passed;
}
function agentSuite(snapshot){
 const request=()=>({message:{channel:'imortal.agent.v1',id:'11111111-1111-4111-8111-111111111111',method:'swap',payload:{amountIn:'100'}}});
 const deny=input=>assert.throws(()=>snapshot(input),/^Error: INVALID_NATIVE_REQUEST$/);let passed=0;
 const input=request(),out=snapshot(input);input.message.payload.amountIn='999';assert.equal(out.message.payload.amountIn,'100');assert(Object.isFrozen(out.message.payload));passed++;
 for(const key of ['session','sourceOrigin','shell','environment','apiKey','privateKey'])deny({...request(),[key]:'forbidden'});passed++;
 let invoked=0;const active=request();Object.defineProperty(active,'message',{enumerable:true,get(){invoked++;throw Error('active');}});deny(active);deny(new Proxy(request(),{get(){invoked++;throw Error('trap');},ownKeys(){invoked++;throw Error('trap');},getPrototypeOf(){invoked++;throw Error('trap');}}));assert.equal(invoked,0);passed++;
 const cycle={};cycle.self=cycle;for(const payload of [cycle,new Array(1),{value:'x'.repeat(32769)},{value:'\u0001'.repeat(6000)}])deny({message:{...request().message,payload}});passed++;
 return passed;
}
const args=process.argv.slice(2);
if(args.length!==2||args[0]!=='--output')throw Error('Expected --output FRESH_ARTIFACT_DIRECTORY');
const output=resolve(args[1]),artifactRoot=resolve(root,'artifacts');
if(!output.startsWith(artifactRoot+sep)||await realpath(resolve(output,'..'))!==resolve(output,'..'))throw Error('CANONICAL_ARTIFACT_OUTPUT_REQUIRED');
await mkdir(output);
const source=await readFile(resolve(root,name),'utf8'),transformed=obfuscateJavaScript(source,name);
assert.equal(transformed,obfuscateJavaScript(source,name));
assert(!/\beval\s*\(|\bnew\s+Function\b|sourceMappingURL/.test(transformed));
await writeFile(resolve(output,'native-request-snapshot.mjs'),transformed);
const original=await import(pathToFileURL(resolve(root,name)).href),candidate=await import(pathToFileURL(resolve(output,'native-request-snapshot.mjs')).href);
const baseline=suite(original.snapshotNativeEnvelope),accepted=suite(candidate.snapshotNativeEnvelope);assert.equal(baseline,accepted);
const agentBaseline=agentSuite(original.snapshotAgentEnvelope),agentAccepted=agentSuite(candidate.snapshotAgentEnvelope);assert.equal(agentBaseline,agentAccepted);
const report={scope:'single-shared-helper-transformation-software-only',tool:'javascript-obfuscator',version:obfuscatorVersion,source_sha256:{[name]:sha(source)},verifier_sha256:sha(await readFile(fileURLToPath(import.meta.url))),transformed_sha256:sha(transformed),cases_passed_each:accepted+agentAccepted,native_cases_passed_each:accepted,agent_cases_passed_each:agentAccepted,two_transformations_identical:true,public_api_preserved:true,dynamic_code_or_source_map_found:false,complete_agent_transformed:false,final_platform_package_inspected:false,device_accepted:false,production_ready:false,live_signing_enabled:false};
await writeFile(resolve(output,'verification.json'),JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify({scope:report.scope,cases_passed_each:report.cases_passed_each,output:relative(root,output),production_ready:false}));
