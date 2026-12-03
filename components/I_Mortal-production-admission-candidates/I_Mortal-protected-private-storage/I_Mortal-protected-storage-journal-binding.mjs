// Unselected public SQL mapper/readback validator. Never database or authority.
import {types} from 'node:util';
import {storageRequest} from './I_Mortal-protected-storage-wire.mjs';
import {storageEffectBinding,storageEffectTransition} from './I_Mortal-protected-storage-effect-binding.mjs';
const deny=()=>{throw Error('PROTECTED_STORAGE_JOURNAL_REJECTED');};
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.exec(v)?.[0]===v&&v!=='0'.repeat(64);
const states=['reserved','submitted','committed','denied','uncertain','retired'];
function metadata(value){
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const d=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(d);
 if(keys.length!==2||keys.some(k=>!['namespace','writerGeneration'].includes(k)||!d[k].enumerable||!Object.hasOwn(d[k],'value')))deny();
 const n=d.namespace.value,w=d.writerGeneration.value;
 if(!hex(n)||typeof w!=='string'||/^[1-9][0-9]{0,18}$/.exec(w)?.[0]!==w||BigInt(w)>9223372036854775807n)deny();return {namespace:n,writer:w};
}
function inputs(request,authorityMetadata,now){const r=storageRequest(request,now),m=metadata(authorityMetadata),b=storageEffectBinding(r,now);return {r,m,b};}
const result=(sql,params)=>Object.freeze({sql,params:Object.freeze(params)});
export function storageReserveParameters(request,authorityMetadata,now){
 const {r,m,b}=inputs(request,authorityMetadata,now);
 return result("SELECT i_mortal_private_storage_journal_v1.reserve(decode($1,'hex'),decode($2,'hex'),CAST($3 AS bigint),CAST($4 AS uuid),decode($5,'hex'),decode($6,'hex'),decode($7,'hex'),decode($8,'hex'))",
 [m.namespace,b.partitionDigest,m.writer,r.requestId,b.replayDigest,b.commandDigest,b.scopeDigest,b.effectDigest]);
}
export function storageAdvanceParameters(request,authorityMetadata,now,before,after,resultDigest=null){
 const {m,b}=inputs(request,authorityMetadata,now);try{storageEffectTransition(before,after);}catch{deny();}
 if(before===null||(after==='committed'?!hex(resultDigest):resultDigest!==null))deny();
 return result("SELECT i_mortal_private_storage_journal_v1.advance(decode($1,'hex'),decode($2,'hex'),CAST($3 AS bigint),decode($4,'hex'),decode($5,'hex'),decode($6,'hex'),decode($7,'hex'),$8,$9,decode($10,'hex'))",
 [m.namespace,b.partitionDigest,m.writer,b.replayDigest,b.commandDigest,b.scopeDigest,b.effectDigest,before,after,resultDigest]);
}
export function storageReadbackParameters(request,authorityMetadata,now){
 const {m,b}=inputs(request,authorityMetadata,now);
 return result("SELECT request_id::text,encode(command_digest,'hex') AS command_digest,encode(scope_digest,'hex') AS scope_digest,encode(effect_digest,'hex') AS effect_digest,state,encode(result_digest,'hex') AS result_digest FROM i_mortal_private_storage_journal_v1.read_exact(decode($1,'hex'),decode($2,'hex'),CAST($3 AS bigint),decode($4,'hex'),decode($5,'hex'),decode($6,'hex'),decode($7,'hex'))",
 [m.namespace,b.partitionDigest,m.writer,b.replayDigest,b.commandDigest,b.scopeDigest,b.effectDigest]);
}
export function validateStorageJournalReadback(value,request,authorityMetadata,now,expectedState,expectedResultDigest=null){
 const {r,b}=inputs(request,authorityMetadata,now);
 if(!states.includes(expectedState)||(expectedState==='committed'?!hex(expectedResultDigest):expectedResultDigest!==null))deny();
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const keys=['request_id','command_digest','scope_digest','effect_digest','state','result_digest'],d=Object.getOwnPropertyDescriptors(value),names=Reflect.ownKeys(d),out=Object.create(null);
 if(names.length!==keys.length||names.some(k=>!keys.includes(k)||!d[k].enumerable||!Object.hasOwn(d[k],'value')))deny();for(const key of keys)out[key]=d[key].value;
 if(out.request_id!==r.requestId||out.command_digest!==b.commandDigest||out.scope_digest!==b.scopeDigest||out.effect_digest!==b.effectDigest||out.state!==expectedState||out.result_digest!==expectedResultDigest)deny();
 return Object.freeze(out);
}
