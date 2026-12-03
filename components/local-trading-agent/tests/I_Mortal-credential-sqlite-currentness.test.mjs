// I_Mortal disposable real SQLite, public payloads and fixed public AES vector.
// No operational database, real credential/provider key or wallet signing.
import test from 'node:test';
import assert from 'node:assert/strict';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {rmSync} from 'node:fs';
import {mkdtempSync} from './private-temp.mjs';
import {TradingStore,EncryptedCredentialStore} from '../src/storage.mjs';
const account='public-account',venue='public-venue';
async function fixture(t){
 const directory=mkdtempSync(join(tmpdir(),'imortal-public-credential-sqlite-')),path=join(directory,'public-fixture.db'),stores=[];
 let keys=0;const hooks={beforeKey:async()=>{}};
 const provider={credentialEncryptionKey:async()=>{keys++;await hooks.beforeKey();return Buffer.alloc(32,0x42);}};
 const open=()=>{const store=new TradingStore(path);stores.push(store);return store;};
 const vaultFor=store=>new EncryptedCredentialStore({store,keyProvider:provider,ownerDeviceId:'public-device'});
 const reader=open(),vault=vaultFor(reader);
 t.after(()=>{for(const store of stores.reverse())store.close();assert.ok(directory.startsWith(join(tmpdir(),'imortal-public-credential-sqlite-')));rmSync(directory,{recursive:true,force:true});});
 const register=(value='fixture')=>vault.register({accountId:account,exchangeId:venue,network:'public-network',credentials:{publicLabel:value}});
 const resolve=result=>vault.resolve(account,result.credentialRef,venue);
 return {reader,vault,open,vaultFor,register,resolve,hooks,get keys(){return keys;}};
}
test('I_Mortal real SQLite scoped rows preserve public binding resolution',async t=>{
 const f=await fixture(t),binding=await f.register();assert.equal((await f.resolve(binding)).credentials.publicLabel,'fixture');assert.equal(f.vault.inspect(account,binding.credentialRef,venue).bindingHash,binding.bindingHash);
 const before=f.keys;for(const [a,v] of [['other-public-account',venue],[account,'other-public-venue']])await assert.rejects(f.vault.resolve(a,binding.credentialRef,v),/^Error: UNKNOWN_DEVICE_CREDENTIAL_BINDING$/);assert.equal(f.keys,before);
});
test('I_Mortal second SQLite connection revocation during key lookup withholds payload',async t=>{
 const f=await fixture(t),binding=await f.register(),writer=f.open();let entered,release;const ready=new Promise(r=>entered=r),pending=new Promise(r=>release=r);
 f.hooks.beforeKey=async()=>{entered();await pending;};const operation=f.resolve(binding);await ready;try{writer.revokeBinding(account,binding.credentialRef);assert.equal(writer.binding(account,binding.credentialRef,venue),undefined);}finally{release();}
 await assert.rejects(operation,/^Error: CREDENTIAL_DECRYPTION_FAILED$/);const before=f.keys;await assert.rejects(f.resolve(binding),/^Error: UNKNOWN_DEVICE_CREDENTIAL_BINDING$/);assert.equal(f.keys,before);
});
test('I_Mortal a fresh SQLite connection observes committed binding revocation',async t=>{
 const f=await fixture(t),binding=await f.register();f.open().revokeBinding(account,binding.credentialRef);const fresh=f.vaultFor(f.open()),before=f.keys;
 await assert.rejects(fresh.resolve(account,binding.credentialRef,venue),/^Error: UNKNOWN_DEVICE_CREDENTIAL_BINDING$/);assert.equal(f.keys,before);
});
test('I_Mortal scoped SQLite revocation preserves unrelated public bindings',async t=>{
 const f=await fixture(t),first=await f.register('first'),second=await f.register('second'),writer=f.open();writer.revokeBinding('other-public-account',first.credentialRef);assert.equal((await f.resolve(first)).credentials.publicLabel,'first');
 writer.revokeBinding(account,first.credentialRef);await assert.rejects(f.resolve(first),/^Error: UNKNOWN_DEVICE_CREDENTIAL_BINDING$/);assert.equal((await f.resolve(second)).credentials.publicLabel,'second');
});
