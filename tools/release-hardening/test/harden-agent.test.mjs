import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,mkdir,writeFile,readFile,rm,symlink} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {pathToFileURL} from 'node:url';
import {hardenAgent} from '../harden-agent.mjs';
async function fixture(t){
 const root=await mkdtemp(join(tmpdir(),'imortal-agent-hardening-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const source=join(root,'source');await mkdir(source);
 for(const dir of ['src','scripts','config'])await mkdir(join(source,dir));
 for(const name of ['package.json','package-lock.json','inclusive-trade-fee-plan.json'])await writeFile(join(source,name),name==='package.json'?' {"type":"module"}':'{}');
 await writeFile(join(source,'src','dispatch.mjs'),'export function dispatch(request){const protectedSession=request.session_ref;if(!protectedSession)throw new Error("SESSION_REQUIRED");return {session_ref:protectedSession};}');
 return {source,output:join(root,'output'),root,runtimeRole:'protected-broker'};
}
test('protected broker candidate executes transformed exports and contains no debug/source maps',async t=>{
 const f=await fixture(t),report=await hardenAgent(f);
 const source=await readFile(join(f.output,'src','dispatch.mjs'),'utf8');
 assert(!source.includes('protectedSession'));assert.equal(report.transformed.length,1);
 const module=await import(pathToFileURL(join(f.output,'src','dispatch.mjs')));
 assert.throws(()=>module.dispatch({}),/SESSION_REQUIRED/);
 assert.deepEqual(module.dispatch({session_ref:'synthetic'}),{session_ref:'synthetic'});
 assert.equal(report.releaseApproved,false);
 assert.equal(report.runtimeRole,'protected-broker');assert.equal(report.agentOrModelMountAllowed,false);
 assert.equal(report.independentRuntimeAdmissionAccepted,false);
 await assert.rejects(hardenAgent(f));
});

test('missing or agent role denies before creating a package',async t=>{
 const f=await fixture(t);
 for(const runtimeRole of [undefined,null,'agent','model','worker'])await assert.rejects(hardenAgent({...f,runtimeRole}),/^Error: PROTECTED_BROKER_BUILD_ROLE_REQUIRED$/);
 await assert.rejects(readFile(join(f.output,'obfuscation-inventory.json')));
});

test('broker package omits known operator scripts and npm command hooks',async t=>{
 const f=await fixture(t);
 await writeFile(join(f.source,'scripts','kraken-paper-check.mjs'),'throw Error("PUBLIC_OPERATOR_FIXTURE");');
 await writeFile(join(f.source,'scripts','exchange-readiness.mjs'),'throw Error("PUBLIC_OPERATOR_FIXTURE");');
 await writeFile(join(f.source,'package.json'),JSON.stringify({type:'module',scripts:{postinstall:'PUBLIC_DUMMY_COMMAND'},bin:'scripts/kraken-paper-check.mjs'}));
 const report=await hardenAgent(f),metadata=JSON.parse(await readFile(join(f.output,'package.json'),'utf8'));
 assert.deepEqual(metadata.scripts,{});assert.equal(Object.hasOwn(metadata,'bin'),false);
 assert.equal(report.operatorDiagnosticScriptsIncluded,false);assert.equal(report.packageCommandHooksIncluded,false);
 for(const name of ['kraken-paper-check.mjs','exchange-readiness.mjs'])await assert.rejects(readFile(join(f.output,'scripts',name)));
});

test('unknown JavaScript runtime script cannot silently join a broker package',async t=>{
 const f=await fixture(t);await writeFile(join(f.source,'scripts','other-worker.mjs'),'export const publicFixture=true;');
 await assert.rejects(hardenAgent(f),/UNREVIEWED_RUNTIME_SCRIPT_INPUT/);
});
test('unreviewed config and linked code fail without a partial candidate',async t=>{
 const f=await fixture(t);await writeFile(join(f.source,'config','credentials.json'),'{}');
 await assert.rejects(hardenAgent(f),/UNREVIEWED_RUNTIME_CONFIGURATION/);
 await assert.rejects(readFile(join(f.output,'src','dispatch.mjs')));
 const g=await fixture(t);await symlink(join(g.source,'src','dispatch.mjs'),join(g.source,'src','linked.mjs'));
 await assert.rejects(hardenAgent(g),/REGULAR_UNLINKED_INPUT_REQUIRED/);
});

test('unreviewed script types cannot silently bypass release coverage',async t=>{
 for(const name of ['worker.js','worker.py','worker.ts','worker.sh']){
  const f=await fixture(t);await writeFile(join(f.source,'scripts',name),'unreviewed worker');
  await assert.rejects(hardenAgent(f),/UNREVIEWED_SCRIPT_INPUT/);
  await assert.rejects(readFile(join(f.output,'obfuscation-inventory.json')));
 }
});

test('private DER in a normally allowed JSON input prevents an agent candidate',async t=>{
 const f=await fixture(t);const{generateKeyPairSync}=await import('node:crypto');
 const key=generateKeyPairSync('ed25519').privateKey.export({format:'der',type:'pkcs8'});
 await writeFile(join(f.source,'inclusive-trade-fee-plan.json'),JSON.stringify({ordinary:key.toString('base64')}));
 await assert.rejects(hardenAgent(f),/EMBEDDED_PRIVATE_MATERIAL_REJECTED/);
 await assert.rejects(readFile(join(f.output,'obfuscation-inventory.json')));
});
test('encoded private JWK cannot enter an agent candidate through an ordinary field',async t=>{
 const f=await fixture(t),encoded=Buffer.from(JSON.stringify({kty:'OKP',d:'synthetic-only'})).toString('hex');
 await writeFile(join(f.source,'inclusive-trade-fee-plan.json'),JSON.stringify({ordinary:encoded}));
 await assert.rejects(hardenAgent(f),/EMBEDDED_PRIVATE_MATERIAL_REJECTED/);
 await assert.rejects(readFile(join(f.output,'obfuscation-inventory.json')));
});
