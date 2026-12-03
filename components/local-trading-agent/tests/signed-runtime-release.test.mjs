// Signature math and file checks are real; native authorities are TEST fixtures.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,rm,symlink,link,mkdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {generateKeyPairSync,sign} from 'node:crypto';
import {SignedRuntimeReleaseVerifier} from '../src/signed-runtime-release.mjs';
import {canonical} from '../src/storage.mjs';
import {runtimeReleaseFixture} from './runtime-release-fixture.mjs';
async function setup(){
 const root=await mkdtemp(join(tmpdir(),'imortal-signed-tree-')),entry=join(root,'entry.mjs');
 await writeFile(entry,'export const fixture=1;');await mkdir(join(root,'lib'));
 await writeFile(join(root,'lib','dependency.mjs'),'export const fixture=2;');
 const f=await runtimeReleaseFixture(root,{});
 return {...f,root,entry,manifest:f.config.runtimeReleaseManifest,verifier:f.capabilities.runtimeReleaseVerifier,
  cleanup:()=>rm(root,{recursive:true,force:true})};
}
const check=f=>f.verifier.verify({root:f.root,entry:f.entry,manifest:f.manifest});
function resign(f){f.manifest.signature=sign(null,Buffer.from(canonical(f.manifest.payload)),f.key.privateKey).toString('base64url');}

test('unlisted empty directories are rejected by the closed release inventory',async()=>{
 const f=await setup();try{await mkdir(join(f.root,'unlisted'));await assert.rejects(check(f),/SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED/);}finally{await f.cleanup();}
});
test('manifest directory depth and path length are bounded before traversal',async()=>{
 for(const name of [Array(33).fill('level').join('/'), 'x'.repeat(1025)]){
  const f=await setup();try{f.manifest.payload.files[name]='a'.repeat(64);resign(f);await assert.rejects(check(f),/SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED/);}finally{await f.cleanup();}
 }
});
test('manifest directory inventory cannot exceed its independent directory budget',async()=>{
 const f=await setup();try{
  for(let i=0;i<334;i++)f.manifest.payload.files[Array.from({length:31},(_,j)=>'d'+i+'_'+j).join('/')+'/file.mjs']='a'.repeat(64);
  resign(f);await assert.rejects(check(f),/SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED/);
 }finally{await f.cleanup();}
});

test('complete signed tree verifies against pinned public key and native authorities',async()=>{
 const f=await setup();try{const r=await check(f);assert.equal(r.release,'a'.repeat(64));assert.equal(r.version,1);assert.equal(r.entrySha256,f.manifest.payload.files['entry.mjs']);}finally{await f.cleanup();}
});
test('a changed imported dependency is refused even when entry bytes match',async()=>{
 const f=await setup();try{await writeFile(join(f.root,'lib','dependency.mjs'),'export const fixture=3;');await assert.rejects(check(f),/SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED/);}finally{await f.cleanup();}
});
test('missing and additional executable files are denied',async()=>{
 for(const remove of [false,true]){const f=await setup();try{
  if(remove)await rm(join(f.root,'lib','dependency.mjs'));else await writeFile(join(f.root,'extra.mjs'),'export const extra=1;');
  await assert.rejects(check(f),/SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED/);
 }finally{await f.cleanup();}}
});
test('self-signed attacker key, private-key trust anchor and signature tampering deny',async()=>{
 const f=await setup();try{
  const attacker=generateKeyPairSync('ed25519');f.manifest.signature=sign(null,Buffer.from(canonical(f.manifest.payload)),attacker.privateKey).toString('base64url');
  await assert.rejects(check(f),/SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED/);
  assert.throws(()=>new SignedRuntimeReleaseVerifier({publicKey:f.key.privateKey,currentRelease:()=>true,immutableInstallation:()=>true,clock:()=>1001}));
  f.manifest.signature='A'.repeat(86);await assert.rejects(check(f));
 }finally{await f.cleanup();}
});
test('unknown schema, unsigned fields, invalid paths and wrong release protocol deny',async()=>{
 for(const mutate of [p=>{p.approved=true;},p=>{p.protocol='arbitrary';},p=>{p.files['../outside.mjs']='a'.repeat(64);},
  p=>{p.files['lib\\outside.mjs']='a'.repeat(64);},p=>{p.files['lib/../outside.mjs']='a'.repeat(64);},
  p=>{p.files['unicode-ä.mjs']='a'.repeat(64);}]){
  const f=await setup();try{mutate(f.manifest.payload);resign(f);await assert.rejects(check(f));}finally{await f.cleanup();}
 }
});
test('symlink or hard-link files cannot stand in for signed release bytes',async()=>{
 for(const hard of [false,true]){const f=await setup();try{
  const target=join(f.root,'lib','dependency.mjs');await rm(target);
  if(hard)await link(f.entry,target);else await symlink(f.entry,target);
  await assert.rejects(check(f));
 }finally{await f.cleanup();}}
});
test('entry outside the approved tree and symlinked root paths are denied',async()=>{
 const f=await setup(),parent=await mkdtemp(join(tmpdir(),'imortal-release-alias-'));
 try{const alias=join(parent,'alias');await symlink(f.root,alias,'dir');
  await assert.rejects(f.verifier.verify({root:alias,entry:join(alias,'entry.mjs'),manifest:f.manifest}));
  await assert.rejects(f.verifier.verify({root:f.root,entry:join(parent,'not-approved.mjs'),manifest:f.manifest}));
 }finally{await f.cleanup();await rm(parent,{recursive:true,force:true});}
});
test('independent current-release denial prevents a valid old signed release',async()=>{
 const f=await setup();try{
  const v=new SignedRuntimeReleaseVerifier({publicKey:f.key.publicKey,clock:()=>1001,immutableInstallation:()=>true,currentRelease:()=>false});
  await assert.rejects(v.verify({root:f.root,entry:f.entry,manifest:f.manifest}));
 }finally{await f.cleanup();}
});
test('native immutable-installation proof is mandatory and checked again after scanning',async()=>{
 const f=await setup();try{
  assert.throws(()=>new SignedRuntimeReleaseVerifier({publicKey:f.key.publicKey,clock:()=>1001,currentRelease:()=>true}));
  let count=0;const v=new SignedRuntimeReleaseVerifier({publicKey:f.key.publicKey,clock:()=>1001,currentRelease:()=>true,immutableInstallation:()=>++count===1});
  await assert.rejects(v.verify({root:f.root,entry:f.entry,manifest:f.manifest}));assert.equal(count,2);
 }finally{await f.cleanup();}
});
test('expiry during a slow authority check and backwards clocks deny',async()=>{
 for(const end of [999,1120,NaN,Infinity]){const f=await setup();try{
  let now=1001;
  const v=new SignedRuntimeReleaseVerifier({publicKey:f.key.publicKey,clock:()=>now,immutableInstallation:()=>true,currentRelease:()=>{now=end;return true;}});
  await assert.rejects(v.verify({root:f.root,entry:f.entry,manifest:f.manifest}));
 }finally{await f.cleanup();}}
});
test('provider exceptions never expose native installation or registry details',async()=>{
 const f=await setup();try{
  const v=new SignedRuntimeReleaseVerifier({publicKey:f.key.publicKey,clock:()=>1001,currentRelease:()=>{throw Error('SYNTHETIC PRIVATE DETAIL');},immutableInstallation:()=>true});
  await assert.rejects(v.verify({root:f.root,entry:f.entry,manifest:f.manifest}),/^Error: SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED$/);
 }finally{await f.cleanup();}
});
test('serialized or foreign verifier receipts cannot become runtime authority',async()=>{
 const f=await setup();try{
  const receipt=await check(f);assert.equal(await f.verifier.assertCurrent(receipt),true);
  await assert.rejects(f.verifier.assertCurrent(structuredClone(receipt)));
  const other=new SignedRuntimeReleaseVerifier({publicKey:f.key.publicKey,clock:()=>1001,currentRelease:()=>true,immutableInstallation:()=>true});
  await assert.rejects(other.assertCurrent(receipt));
 }finally{await f.cleanup();}
});
test('an already loaded release loses authority when revoked or its installation changes',async()=>{
 for(const kind of ['release','installation']){const f=await setup();try{
  let allowed=true;const v=new SignedRuntimeReleaseVerifier({publicKey:f.key.publicKey,clock:()=>1001,
   currentRelease:()=>kind==='release'?allowed:true,immutableInstallation:()=>kind==='installation'?allowed:true});
  const receipt=await v.verify({root:f.root,entry:f.entry,manifest:f.manifest});allowed=false;
  await assert.rejects(v.assertCurrent(receipt));
 }finally{await f.cleanup();}}
});
test('runtime revalidation checks expiry after slow current-release lookups',async()=>{
 const f=await setup();try{
  let now=1001,slow=false;const v=new SignedRuntimeReleaseVerifier({publicKey:f.key.publicKey,clock:()=>now,
   currentRelease:()=>{if(slow)now=1120;return true;},immutableInstallation:()=>true});
  const receipt=await v.verify({root:f.root,entry:f.entry,manifest:f.manifest});slow=true;
  await assert.rejects(v.assertCurrent(receipt));
 }finally{await f.cleanup();}
});
