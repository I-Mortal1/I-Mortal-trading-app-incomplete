// I_Mortal POSIX filesystem integration fixture; public temporary SQLite only.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,chmodSync,existsSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {TradingStore} from '../../src/storage.mjs';
import {InferenceUsageStore} from '../../src/inference-usage-store.mjs';
import {ModelCompletionLedger} from '../../src/model-completion-ledger.mjs';
assert.notEqual(process.platform,'win32','POSIX backend integration is not Windows native acceptance');
const stores=[['trading',file=>new TradingStore(file)],
 ['metering',file=>new InferenceUsageStore({path:file,storageKey:Buffer.alloc(32,0x50)})],
 ['completion-ledger',file=>new ModelCompletionLedger({path:file,storageKey:Buffer.alloc(32,0x50)})]];
for(const [name,open] of stores){
for(const mode of [0o777,0o770])test(`${name} unsafe ancestor denies before creating missing directories`,()=>{
 const base=mkdtempSync(join(tmpdir(),'I_Mortal-public-preflight-'));
 try{
  chmodSync(base,0o700);const ancestor=join(base,'ancestor');mkdirSync(ancestor);chmodSync(ancestor,mode);
  const missing=join(ancestor,'missing');
  assert.throws(()=>open(join(missing,'nested','public.db')),/(?:PRIVATE_(?:STORE_ANCESTOR|INFERENCE_STORE)_REQUIRED|MODEL_COMPLETION_RESERVATION_REQUIRED)/);
  assert.equal(existsSync(missing),false);
 }finally{rmSync(base,{recursive:true,force:true});}
});
for(const mode of [0o777,0o770])test(`${name} writable ancestor ${mode.toString(8)} denies before SQLite creation`,()=>{
 const base=mkdtempSync(join(tmpdir(),'I_Mortal-public-ancestor-'));let store;
 try{
  chmodSync(base,0o700);const ancestor=join(base,'ancestor');mkdirSync(ancestor);chmodSync(ancestor,mode);
  const leaf=join(ancestor,'private');mkdirSync(leaf,{mode:0o700});const file=join(leaf,'public.db');
  assert.throws(()=>{store=open(file);},/(?:PRIVATE_(?:STORE_ANCESTOR|INFERENCE_STORE)_REQUIRED|MODEL_COMPLETION_RESERVATION_REQUIRED)/);
  assert.equal(existsSync(file),false);
 }finally{store?.close();rmSync(base,{recursive:true,force:true});}
});
test(`${name} private ancestor chain preserves create and reopen`,()=>{
 const base=mkdtempSync(join(tmpdir(),'I_Mortal-public-private-chain-'));
 try{
  chmodSync(base,0o700);const leaf=join(base,'private');mkdirSync(leaf,{mode:0o700});const file=join(leaf,'public.db');
  const first=open(file);first.close();const second=open(file);second.close();
 }finally{rmSync(base,{recursive:true,force:true});}
});
}
