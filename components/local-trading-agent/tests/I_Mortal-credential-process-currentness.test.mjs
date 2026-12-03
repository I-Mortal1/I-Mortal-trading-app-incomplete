// I_Mortal trusted fixed worker fixture; no shell, arbitrary command or secrets.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {rmSync} from 'node:fs';
import {mkdtempSync} from './private-temp.mjs';
import {TradingStore,EncryptedCredentialStore} from '../src/storage.mjs';
const worker=fileURLToPath(new URL('./fixtures/I_Mortal-credential-revocation-worker.mjs',import.meta.url));
function revokeInWorker(directory,ref){
 return new Promise((resolve,reject)=>{
  let output='',bytes=0,failed=false;
  const child=spawn(process.execPath,[worker],{env:{},shell:false,windowsHide:true,stdio:['pipe','pipe','pipe']});
  const timer=setTimeout(()=>{failed=true;child.kill();},15000);
  child.once('error',()=>{failed=true;});child.stdin.on('error',()=>{failed=true;});
  child.stdout.on('data',value=>{bytes+=value.length;if(bytes>4096){failed=true;child.kill();}else output+=value.toString('utf8');});
  child.stderr.on('data',value=>{bytes+=value.length;if(bytes>4096){failed=true;child.kill();}});
  // Do not report completion or remove database files before child retirement.
  child.once('close',code=>{clearTimeout(timer);if(!failed&&code===0&&output==='I_Mortal_PUBLIC_REVOCATION_COMMITTED\n')resolve();else reject(Error('PUBLIC_REVOCATION_WORKER_FAILED'));});
  child.stdin.end(JSON.stringify({directory,ref}));
 });
}
test('I_Mortal separate process revocation blocks a pending public credential resolution',async t=>{
 const directory=mkdtempSync(join(tmpdir(),'imortal-public-credential-worker-')),store=new TradingStore(join(directory,'public-fixture.db'));
 t.after(()=>{store.close();assert.ok(directory.startsWith(join(tmpdir(),'imortal-public-credential-worker-')));rmSync(directory,{recursive:true,force:true});});
 let beforeKey=async()=>{};
 const vault=new EncryptedCredentialStore({store,ownerDeviceId:'public-device',keyProvider:{credentialEncryptionKey:async()=>{await beforeKey();return Buffer.alloc(32,0x42);}}});
 const binding=await vault.register({accountId:'public-account',exchangeId:'public-venue',network:'public-network',credentials:{publicLabel:'fixture'}});
 let entered,release;const ready=new Promise(r=>entered=r),pending=new Promise(r=>release=r);beforeKey=async()=>{entered();await pending;};
 const operation=vault.resolve('public-account',binding.credentialRef,'public-venue'),settled=operation.then(()=>({returned:true}),error=>({error}));await ready;
 try{await revokeInWorker(directory,binding.credentialRef);}finally{release();await settled;}
 const outcome=await settled;assert.equal(outcome.error?.message,'CREDENTIAL_DECRYPTION_FAILED');assert.equal(store.binding('public-account',binding.credentialRef,'public-venue'),undefined);
});
test('I_Mortal fixed revocation worker rejects a directory outside its synthetic prefix',async()=>{
 await assert.rejects(revokeInWorker(tmpdir(),'11111111-1111-1111-1111-111111111111'),/^Error: PUBLIC_REVOCATION_WORKER_FAILED$/);
});
