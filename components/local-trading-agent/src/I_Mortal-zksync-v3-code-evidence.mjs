// Pending protected-host selection. The caller must independently approve the
// expected identity and bind both results to the same contract and block.
import {createHash} from 'node:crypto';
import {exactWireHex,snapshotWireRecord} from './I_Mortal-evm-history-wire.mjs';

const maxReviewedCodeBytes=163360;

export function verifyZksyncV3CodeEvidence(expected,bytecode,accountCodeStorage){
 try{
  const {bytes,sha256,era_vm_hash}=snapshotWireRecord(expected,['bytes','sha256','era_vm_hash']);
  if(!Number.isSafeInteger(bytes)||bytes<32||bytes>maxReviewedCodeBytes||bytes%64!==32||
     typeof sha256!=='string'||/^[0-9a-f]{64}$/.exec(sha256)?.[0]!==sha256||
     typeof bytecode!=='string'||bytecode.length!==2+2*bytes||!/^0x[0-9a-f]+$/i.test(bytecode))throw Error();
  const wordCount=(bytes/32).toString(16).padStart(4,'0');
  const runtimeHash='0x0100'+wordCount+sha256.slice(8);
  if(era_vm_hash!==runtimeHash||exactWireHex(accountCodeStorage,/^0x[0-9a-f]{64}$/i)!==runtimeHash||
     createHash('sha256').update(Buffer.from(bytecode.slice(2),'hex')).digest('hex')!==sha256)throw Error();
  return runtimeHash;
 }catch{
  throw Error('ZKSYNC_V3_CODE_EVIDENCE_REQUIRED');
 }
}
