// Unselected public binding/state validation. Not a replay ledger or authority.
import {createHash} from 'node:crypto';
import {storageRequest,storageCommandDigest} from './I_Mortal-protected-storage-wire.mjs';
const deny=()=>{throw Error('PROTECTED_STORAGE_EFFECT_REJECTED');};
const hash=(domain,fields)=>createHash('sha256').update(domain+'\n'+JSON.stringify(fields)).digest('hex');
export function storageEffectBinding(request,now){
 const r=storageRequest(request,now),s=r.scope,commandDigest=storageCommandDigest(r,now);
 // Stable account/request replay partition. Session/epoch changes cannot create
 // a second replay slot for the same account/requestId. Exact scope remains
 // independently bound in the command and must match native admission.
 const partitionDigest=hash('I_MORTAL:PRIVATE_STORAGE:PARTITION:V1',[s.accountId]);
 const replayDigest=hash('I_MORTAL:PRIVATE_STORAGE:REPLAY:V1',[partitionDigest,r.requestId]);
 const scopeDigest=hash('I_MORTAL:PRIVATE_STORAGE:SCOPE:V1',[s.accountId,s.agentId,s.ownerDeviceId,s.sessionId,s.workloadDigest,s.channelEpoch]);
 const effectDigest=hash('I_MORTAL:PRIVATE_STORAGE:EFFECT:V1',[replayDigest,commandDigest,scopeDigest,r.action]);
 return Object.freeze({partitionDigest,replayDigest,commandDigest,scopeDigest,effectDigest});
}
const transitions=Object.freeze({
 reserved:Object.freeze(['submitted','denied','retired']),
 submitted:Object.freeze(['committed','uncertain','retired']),
 uncertain:Object.freeze(['retired']),
 committed:Object.freeze([]),denied:Object.freeze([]),retired:Object.freeze([])
});
export function storageEffectTransition(before,after){
 if(before===null){if(after!=='reserved')deny();return after;}
 if(typeof before!=='string'||typeof after!=='string'||!Object.hasOwn(transitions,before)||!transitions[before].includes(after))deny();
 return after;
}
// Native implementation must atomically reserve before effect, bind the exact
// protected peer/policy/revocation/revision, and require authenticated durable
// readback plus independent rollback witness. This module cannot supply any of
// those proofs. "uncertain" never permits automatic resubmission or success.
