import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {verifyZksyncV3CodeEvidence} from '../src/I_Mortal-zksync-v3-code-evidence.mjs';

const artifacts=new URL('../../../artifacts/',import.meta.url);
const read=name=>JSON.parse(readFileSync(new URL(name,artifacts),'utf8'));
const plan=read('I_Mortal-zksync-v3-protected-rpc-plan-20261201.pending.json');
const retained=read('I_Mortal-zksync-pinned-route-code-inputs-20261123.json');
const pool=plan.deployment_reads.find(read=>read.id==='pool-code').expect;
const poolCode=retained.contracts.pool.bytecode;
const denied={message:'ZKSYNC_V3_CODE_EVIDENCE_REQUIRED'};

test('matches six retained code identities to their exact planned responses',()=>{
 const records=plan.deployment_reads.filter(read=>read.method==='eth_getCode');
 assert.equal(records.length,6);
 for(const {id,expect,params} of records){
  const role=id.slice(0,-5);
  const {address,bytecode,eraVmHash}=retained.contracts[role];
  const storage=plan.deployment_reads.find(read=>read.id===role+'-code-storage').expect;
  assert.equal(address.toLowerCase(),params[0]);
  assert.equal(storage,eraVmHash);
  assert.equal(verifyZksyncV3CodeEvidence(expect,bytecode,storage),expect.era_vm_hash);
 }
 assert.equal(poolCode.length,326722);
});

test('rejects bytecode substitutions, malformed hex and oversized or truncated replies',()=>{
 const substituted=poolCode.slice(0,-1)+(poolCode.endsWith('0')?'1':'0');
 for(const code of [substituted,poolCode+'00',poolCode.slice(0,-2),poolCode+'\n',poolCode.slice(0,-1)+'\n',{},'0x']){
  assert.throws(()=>verifyZksyncV3CodeEvidence(pool,code,pool.era_vm_hash),denied);
 }
});

test('requires the full SHA-256 pin, the EraVM header and the independent storage hash',()=>{
 const wrongDigest=(pool.sha256[0]==='0'?'1':'0')+pool.sha256.slice(1);
 for(const [expected,storage] of [[{...pool,sha256:wrongDigest},pool.era_vm_hash],
  [{...pool,bytes:131072},pool.era_vm_hash],[{...pool,bytes:163424},pool.era_vm_hash],
  [{...pool,era_vm_hash:'0x0200'+pool.era_vm_hash.slice(6)},pool.era_vm_hash],
  [pool,'0x'+'0'.repeat(64)],[pool,pool.era_vm_hash+'\n']]){
  assert.throws(()=>verifyZksyncV3CodeEvidence(expected,poolCode,storage),denied);
 }
});

test('rejects active expected records without reading getters or proxy traps',()=>{
 let hooks=0;
 const active={...pool,get bytes(){hooks++;return pool.bytes;}};
 const proxy=new Proxy(pool,{ownKeys(){hooks++;return Reflect.ownKeys(pool);}});
 for(const expected of [active,proxy]){
  assert.throws(()=>verifyZksyncV3CodeEvidence(expected,poolCode,pool.era_vm_hash),denied);
 }
 assert.equal(hooks,0);
});
