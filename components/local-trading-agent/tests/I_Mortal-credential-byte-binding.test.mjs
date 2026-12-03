// I_Mortal public-data AES compatibility fixtures, not wallet signing or secrets.
// The fixed public test vector below has no security value and is never deployed.
import test from 'node:test';
import assert from 'node:assert/strict';
import {EncryptedCredentialStore,digest} from '../src/storage.mjs';
function fixture(){
 const rows=new Map();let calls=0;
 const host={credentialEncryptionKey:async()=>{calls++;return Buffer.alloc(32,0x42);}};
 const store={putBinding:row=>rows.set(row.ref,{...row,device:row.ownerDeviceId}),binding:(account,ref,venue)=>{const row=rows.get(ref);return row?.accountId===account&&row.exchangeId===venue?row:null;}};
 const vault=new EncryptedCredentialStore({store,keyProvider:host,ownerDeviceId:'public-device'});
 return {host,store,rows,vault,get calls(){return calls;}};
}
const input=()=>({accountId:'public-account',exchangeId:'public-venue',network:'public-network',credentials:{publicFixture:'before'},configuration:{publicLabel:'before'}});
const resolve=(f,result)=>f.vault.resolve('public-account',result.credentialRef,'public-venue');
test('I_Mortal ordinary public payload preserves encrypted roundtrip and binding hash',async()=>{
 const f=fixture(),result=await f.vault.register(input()),decoded=await resolve(f,result);
 const {bindingHash,...payload}=decoded;assert.equal(bindingHash,result.bindingHash);assert.equal(digest(payload),bindingHash);assert.equal(decoded.credentials.publicFixture,'before');assert.equal(f.calls,2);
 const wire=JSON.parse(f.rows.get(result.credentialRef).encrypted);assert.deepEqual(Object.keys(wire).sort(),['data','iv','network','tag']);assert.equal(Buffer.from(wire.iv,'base64').length,12);assert.equal(Buffer.from(wire.tag,'base64').length,16);
});
test('I_Mortal caller mutation during key lookup cannot change ciphertext identity',async()=>{
 const f=fixture(),source=input();let entered,release;const ready=new Promise(r=>entered=r),pending=new Promise(r=>release=r);
 f.host.credentialEncryptionKey=async()=>{entered();await pending;return Buffer.alloc(32,0x42);};
 const operation=f.vault.register(source);await ready;source.credentials.publicFixture='after';source.configuration.publicLabel='after';release();const result=await operation,decoded=await resolve(f,result);
 assert.equal(decoded.credentials.publicFixture,'before');assert.equal(decoded.configuration.publicLabel,'before');assert.equal(decoded.bindingHash,result.bindingHash);
});
test('I_Mortal registration does not traverse newly installed accessors after awaiting',async()=>{
 const f=fixture(),source=input();let touched=0;
 f.host.credentialEncryptionKey=async()=>{Object.defineProperty(source.configuration,'publicLabel',{enumerable:true,get(){touched++;throw Error('UNEXPECTED_POST_AWAIT_ACCESS');}});return Buffer.alloc(32,0x42);};
 const result=await f.vault.register(source);assert.equal(result.bindingHash,f.rows.get(result.credentialRef).hash);assert.equal(touched,0);
});
test('I_Mortal storage callback cannot change returned hash through caller mutation',async()=>{
 const f=fixture(),source=input(),put=f.store.putBinding;f.store.putBinding=row=>{put(row);source.configuration.publicLabel='changed-during-store';};
 const result=await f.vault.register(source),row=f.rows.get(result.credentialRef);assert.equal(result.bindingHash,row.hash);assert.equal((await resolve(f,result)).configuration.publicLabel,'before');
});
test('I_Mortal rejected key lookup does not persist a binding',async()=>{
 const f=fixture();f.host.credentialEncryptionKey=async()=>{throw Error('PUBLIC_FIXTURE_DENIED');};await assert.rejects(f.vault.register(input()),/^Error: PUBLIC_FIXTURE_DENIED$/);assert.equal(f.rows.size,0);
});
test('I_Mortal oversized public input denies before key lookup or storage',async()=>{
 const f=fixture(),source=input();source.configuration.publicLabel='x'.repeat(32768);await assert.rejects(f.vault.register(source),/^Error: BINDING_TOO_LARGE$/);assert.equal(f.calls,0);assert.equal(f.rows.size,0);
});
test('I_Mortal altered binding hash still denies decryption acceptance',async()=>{
 const f=fixture(),result=await f.vault.register(input());f.rows.get(result.credentialRef).hash='0'.repeat(64);await assert.rejects(resolve(f,result),/^Error: CREDENTIAL_DECRYPTION_FAILED$/);
});
