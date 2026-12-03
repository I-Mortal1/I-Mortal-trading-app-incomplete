// I_Mortal public in-memory AES fixtures; no real credential/key or wallet signing.
import test from 'node:test';
import assert from 'node:assert/strict';
import {EncryptedCredentialStore} from '../src/storage.mjs';
const denied=/^Error: CREDENTIAL_DECRYPTION_FAILED$/;
async function fixture(){
 let row,keys=0,reads=0;const hooks={beforeKey:()=>{},read:null};
 const store={putBinding:value=>{row={...value,device:value.ownerDeviceId};},binding:()=>{reads++;return hooks.read?hooks.read():row;}};
 const vault=new EncryptedCredentialStore({store,ownerDeviceId:'public-device',keyProvider:{credentialEncryptionKey:async()=>{keys++;await hooks.beforeKey();return Buffer.alloc(32,0x42);}}});
 const result=await vault.register({accountId:'public-account',exchangeId:'public-venue',network:'public-network',credentials:{publicLabel:'fixture'}});
 return {vault,result,hooks,resolve:()=>vault.resolve('public-account',result.credentialRef,'public-venue'),inspect:()=>vault.inspect('public-account',result.credentialRef,'public-venue'),get row(){return row;},set row(value){row=value;},get keys(){return keys;},get reads(){return reads;}};
}
test('I_Mortal ordinary resolution performs current binding checks and preserves public data',async()=>{
 const f=await fixture(),value=await f.resolve();assert.equal(value.credentials.publicLabel,'fixture');assert.equal(value.bindingHash,f.result.bindingHash);assert.equal(f.reads,3);
});
test('I_Mortal revocation during key lookup withholds resolved payload',async()=>{
 const f=await fixture();f.hooks.beforeKey=()=>{f.row=null;};await assert.rejects(f.resolve(),denied);
});
test('I_Mortal replacing encrypted binding during lookup denies the old payload',async()=>{
 const f=await fixture();f.hooks.beforeKey=()=>{const value=JSON.parse(f.row.encrypted);value.network='other-public-network';f.row={...f.row,encrypted:JSON.stringify(value)};};await assert.rejects(f.resolve(),denied);
});
test('I_Mortal owner-device change during key lookup denies resolution',async()=>{
 const f=await fixture();f.hooks.beforeKey=()=>{f.row.device='other-public-device';};await assert.rejects(f.resolve(),denied);
});
test('I_Mortal selected row getters reject before key lookup without invocation',async()=>{
 const f=await fixture();let touched=0;Object.defineProperty(f.row,'encrypted',{enumerable:true,get(){touched++;throw Error('UNEXPECTED_ACCESSOR');}});const before=f.keys;
 await assert.rejects(f.resolve(),/^Error: UNKNOWN_DEVICE_CREDENTIAL_BINDING$/);assert.equal(f.keys,before);assert.equal(touched,0);
});
test('I_Mortal synchronous row proxies reject without traps or key lookup',async()=>{
 const f=await fixture();let touched=0;f.row=new Proxy(f.row,{getPrototypeOf(){touched++;throw Error();},get(){touched++;throw Error();}});const before=f.keys;
 await assert.rejects(f.resolve(),/^Error: UNKNOWN_DEVICE_CREDENTIAL_BINDING$/);assert.equal(f.keys,before);assert.equal(touched,0);
});
test('I_Mortal revocation at the final binding check withholds a decrypted fixture',async()=>{
 const f=await fixture();let reads=0;f.hooks.read=()=>++reads===3?null:f.row;await assert.rejects(f.resolve(),denied);assert.equal(reads,3);
});
test('I_Mortal malformed or noncanonical encrypted envelopes deny before key lookup',async()=>{
 const f=await fixture(),original=f.row.encrypted;
 for(const mutate of [v=>v.iv='not base64',v=>v.tag='',v=>v.data='',v=>v.extra=true,v=>v.network='',v=>v.data+='\n']){
  const value=JSON.parse(original);mutate(value);f.row.encrypted=JSON.stringify(value);const before=f.keys;await assert.rejects(f.resolve(),denied);assert.equal(f.keys,before);
 }
});
test('I_Mortal oversized encrypted records deny before key lookup',async()=>{
 const f=await fixture();f.row.encrypted='x'.repeat(65537);const before=f.keys;await assert.rejects(f.resolve(),/^Error: UNKNOWN_DEVICE_CREDENTIAL_BINDING$/);assert.equal(f.keys,before);
});
test('I_Mortal metadata inspection is bounded and never calls the key provider',async()=>{
 const f=await fixture(),before=f.keys;assert.equal(f.inspect().network,'public-network');assert.equal(f.keys,before);f.row=null;assert.throws(()=>f.inspect(),/^Error: UNKNOWN_DEVICE_CREDENTIAL_BINDING$/);assert.equal(f.keys,before);
});
