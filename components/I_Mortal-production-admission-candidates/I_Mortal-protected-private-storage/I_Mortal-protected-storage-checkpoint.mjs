// Unselected public checkpoint binding. No witness signatures or authority.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {storageEffectBinding,storageEffectTransition} from './I_Mortal-protected-storage-effect-binding.mjs';
import {storageReserveParameters,storageAdvanceParameters} from './I_Mortal-protected-storage-journal-binding.mjs';
const deny=()=>{throw Error('PROTECTED_STORAGE_CHECKPOINT_REJECTED');};
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.exec(v)?.[0]===v&&v!=='0'.repeat(64);
const hash=(domain,fields)=>createHash('sha256').update(domain+'\n'+JSON.stringify(fields)).digest('hex');
function record(value,keys){
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const d=Object.getOwnPropertyDescriptors(value),names=Reflect.ownKeys(d),out=Object.create(null);
 if(names.length!==keys.length||names.some(k=>!keys.includes(k)||!d[k].enumerable||!Object.hasOwn(d[k],'value')))deny();
 for(const k of keys)out[k]=d[k].value;return out;
}
function sequence(v){if(typeof v!=='string'||/^(0|[1-9][0-9]{0,18})$/.exec(v)?.[0]!==v||BigInt(v)>=9223372036854775807n)deny();return v;}
export function storageCheckpointGenesis(request,metadata,now){
 const m=storageReserveParameters(request,metadata,now),b=storageEffectBinding(request,now);
 return hash('I_MORTAL:PRIVATE_STORAGE:CHECKPOINT_GENESIS:V1',[m.params[0],b.partitionDigest]);
}
export function storageCheckpointTransition(request,metadata,now,before,after,expectedCheckpoint,resultDigest=null){
 try{storageEffectTransition(before,after);}catch{deny();}
 const query=before===null?storageReserveParameters(request,metadata,now):storageAdvanceParameters(request,metadata,now,before,after,resultDigest);
 if(before===null&&resultDigest!==null)deny();
 const b=storageEffectBinding(request,now),c=record(expectedCheckpoint,['sequence','head']);sequence(c.sequence);if(!hex(c.head))deny();
 if(c.sequence==='0'&&c.head!==storageCheckpointGenesis(request,metadata,now))deny();
 const namespace=query.params[0],writer=query.params[2],next=(BigInt(c.sequence)+1n).toString();
 const eventDigest=hash('I_MORTAL:PRIVATE_STORAGE:CHECKPOINT_EVENT:V1',[namespace,b.partitionDigest,b.replayDigest,b.commandDigest,b.scopeDigest,b.effectDigest,writer,before,after,resultDigest]);
 const nextHead=hash('I_MORTAL:PRIVATE_STORAGE:CHECKPOINT_HEAD:V1',[namespace,b.partitionDigest,c.head,next,eventDigest]);
 return Object.freeze({namespace,partitionDigest:b.partitionDigest,writerGeneration:writer,replayDigest:b.replayDigest,effectDigest:b.effectDigest,beforeSequence:c.sequence,beforeHead:c.head,afterSequence:next,afterHead:nextHead,eventDigest});
}
export function validateStorageCheckpointReceipt(value,expected){
 const keys=['namespace','partitionDigest','writerGeneration','replayDigest','effectDigest','beforeSequence','beforeHead','afterSequence','afterHead','eventDigest'];
 const r=record(value,keys),e=record(expected,keys);
 for(const k of keys)if(typeof r[k]!=='string'||r[k]!==e[k])deny();
 for(const k of ['namespace','partitionDigest','replayDigest','effectDigest','beforeHead','afterHead','eventDigest'])if(!hex(e[k]))deny();
 sequence(e.beforeSequence);if(e.afterSequence!==(BigInt(e.beforeSequence)+1n).toString()||/^[1-9][0-9]{0,18}$/.exec(e.writerGeneration)?.[0]!==e.writerGeneration||BigInt(e.writerGeneration)>9223372036854775807n)deny();
 return Object.freeze(r);
}
// Receipt field agreement alone is NOT witness authenticity. Real native code
// must verify enrolled independent witness identity/signature/currentness and
// durable CAS acknowledgement before releasing effects or public success.
