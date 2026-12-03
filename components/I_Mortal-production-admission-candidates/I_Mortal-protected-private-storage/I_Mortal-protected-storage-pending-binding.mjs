// Unselected public pending SQL mapping/readback. Not witness or peer proof.
import {types} from 'node:util';
import {storageRequest} from './I_Mortal-protected-storage-wire.mjs';
import {storageEffectBinding} from './I_Mortal-protected-storage-effect-binding.mjs';
import {storageCheckpointTransition} from './I_Mortal-protected-storage-checkpoint.mjs';
const deny=()=>{throw Error('PROTECTED_STORAGE_PENDING_REJECTED');};
const mapped=(sql,params)=>Object.freeze({sql,params:Object.freeze(params)});
function expected(request,metadata,now,before,after,checkpoint,resultDigest){
 const r=storageRequest(request,now),b=storageEffectBinding(r,now),e=storageCheckpointTransition(r,metadata,now,before,after,checkpoint,resultDigest);
 return {r,b,e};
}
export function storagePendingParameters(request,metadata,now,before,after,checkpoint,resultDigest=null){
 const {r,b,e}=expected(request,metadata,now,before,after,checkpoint,resultDigest);
 return mapped("SELECT i_mortal_private_storage_journal_v1.apply_pending_checkpoint(decode($1,'hex'),decode($2,'hex'),CAST($3 AS bigint),CAST($4 AS uuid),decode($5,'hex'),decode($6,'hex'),decode($7,'hex'),decode($8,'hex'),$9,$10,decode($11,'hex'),CAST($12 AS bigint),decode($13,'hex'),CAST($14 AS bigint),decode($15,'hex'),decode($16,'hex'))",
 [e.namespace,e.partitionDigest,e.writerGeneration,r.requestId,e.replayDigest,b.commandDigest,b.scopeDigest,e.effectDigest,before,after,resultDigest,e.beforeSequence,e.beforeHead,e.afterSequence,e.afterHead,e.eventDigest]);
}
export function storagePendingReadbackParameters(request,metadata,now,before,after,checkpoint,resultDigest=null){
 const {b,e}=expected(request,metadata,now,before,after,checkpoint,resultDigest);
 return mapped("SELECT request_id::text,encode(namespace,'hex') AS namespace,encode(partition_digest,'hex') AS partition_digest,writer_generation::text,encode(replay_digest,'hex') AS replay_digest,encode(command_digest,'hex') AS command_digest,encode(scope_digest,'hex') AS scope_digest,encode(effect_digest,'hex') AS effect_digest,before_sequence::text,encode(before_head,'hex') AS before_head,after_sequence::text,encode(after_head,'hex') AS after_head,encode(event_digest,'hex') AS event_digest,before_state,after_state,encode(result_digest,'hex') AS result_digest,pending FROM i_mortal_private_storage_journal_v1.read_pending_checkpoint(decode($1,'hex'),decode($2,'hex'),CAST($3 AS bigint),decode($4,'hex'),decode($5,'hex'),decode($6,'hex'),decode($7,'hex'),decode($8,'hex'),CAST($9 AS bigint),decode($10,'hex'))",
 [e.namespace,e.partitionDigest,e.writerGeneration,e.replayDigest,b.commandDigest,b.scopeDigest,e.effectDigest,e.eventDigest,e.afterSequence,e.afterHead]);
}
export function validateStoragePendingReadback(value,request,metadata,now,before,after,checkpoint,resultDigest=null){
 const {r,b,e}=expected(request,metadata,now,before,after,checkpoint,resultDigest),wanted={request_id:r.requestId,namespace:e.namespace,partition_digest:e.partitionDigest,writer_generation:e.writerGeneration,replay_digest:e.replayDigest,command_digest:b.commandDigest,scope_digest:b.scopeDigest,effect_digest:e.effectDigest,before_sequence:e.beforeSequence,before_head:e.beforeHead,after_sequence:e.afterSequence,after_head:e.afterHead,event_digest:e.eventDigest,before_state:before,after_state:after,result_digest:resultDigest,pending:true};
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const fields=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(fields),names=Object.keys(wanted),out=Object.create(null);
 if(keys.length!==names.length||keys.some(k=>!names.includes(k)||!fields[k].enumerable||!Object.hasOwn(fields[k],'value')))deny();
 for(const k of names){if(fields[k].value!==wanted[k])deny();out[k]=fields[k].value;}
 return Object.freeze(out);
}
