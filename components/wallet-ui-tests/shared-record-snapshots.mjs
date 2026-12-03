import assert from 'node:assert/strict';import {pathToFileURL} from 'node:url';import {resolve} from 'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url);
const {createSharedCustodyLinking}=await import(new URL('shared-custody-linking.mjs',root));
const h=n=>String(n).repeat(64),now=1700000000000,q={protocol:'imortal-shared-custody-proposal-v1',request_ref:h(1),proposer_account_ref:h(2),proposer_device_ref:h(3),wallet_ref:h(4),network:'base',profile:'shared-custody-wallet-v1',withdrawal_threshold:2,recovery_scope:'account-and-wallet',nonce:h(5),created_at:now,expires_at:now+60000};
function fixture(mode){
 const peer={request_ref:h(1),account_ref:h(6),device_ref:h(7)};
 const local={request_ref:h(1),account_ref:h(2),device_ref:h(3),administrative_key_fingerprint:h(8),recovery_key_fingerprint:h(9),both_accounts_approved:true,local_hardware_keys_verified:true,private_keys_remain_local:true,created_after_bilateral_approval:true};
 const result={request_ref:h(1),original_wallet_ref:h(4),shared_wallet_ref:h(4),account_refs:[h(2),h(6)],withdrawal_threshold:2,recovery_scope:'account-and-wallet',profile:'shared-custody-wallet-v1',network:'base',participants:[{account_ref:h(2),device_ref:h(3),administrative_key_fingerprint:h(8),recovery_key_fingerprint:h(9)},{account_ref:h(6),device_ref:h(7),administrative_key_fingerprint:h(1),recovery_key_fingerprint:h(5)}],both_accounts_approved:true,both_device_keys_verified:true,contract_finality_verified:mode!=='late-finality',account_recovery_relationship_committed:true,independent_recovery_policy_verified:true,two_approval_withdrawals_enforced:true};
 let sessions=0,forwards=0;
 const authority={async authenticate(){sessions++;if(mode==='local-mutation'&&sessions===3)local.administrative_key_fingerprint=h(1);if(mode==='late-finality'&&sessions===4)result.contract_finality_verified=true;return{account_ref:h(2),device_ref:h(3),key_fingerprint:h(4),authorization_epoch:1};},async awaitSharedCustodyPeer(){return peer;},async waitSharedCustodyCompletion(request,record){forwards++;assert.equal(record.administrative_key_fingerprint,h(8));assert(Object.isFrozen(record));return result;}};
 const native={async approve(){if(mode==='peer-mutation')peer.account_ref=h(9);return{opaque:true};},async completeSharedCustodyDevice(request,ticket){assert.equal(ticket.peer.account_ref,h(6));assert(Object.isFrozen(ticket.peer)&&Object.isFrozen(ticket));return local;}};
 return{peer,local,result,authority,native,api:()=>createSharedCustodyLinking({native,authority,clock:()=>now}),forwards:()=>forwards};
}
let cases=0;
for(const mode of ['valid','peer-mutation','local-mutation']){const f=fixture(mode);assert.equal((await f.api().completeSharedCustodyHost(q)).shared_custody_confirmed,true);cases++;}
{
 const f=fixture('valid');let reads=0;
 const proxy=value=>new Proxy(value,{get(_target,key){if(key==='then')return undefined;reads++;throw Error('PROVIDER_GET_MUST_NOT_RUN');}});
 const result={...f.result,account_refs:proxy([...f.result.account_refs]),participants:proxy(f.result.participants.map(v=>proxy({...v})))};
 for(const [port,names]of[[f.authority,['authenticate','awaitSharedCustodyPeer']],[f.native,['completeSharedCustodyDevice']]]){
  for(const name of names){const original=port[name];port[name]=async(...args)=>proxy(await original.apply(port,args));}
 }
 f.authority.waitSharedCustodyCompletion=async()=>proxy(result);
 f.authority.listSharedDevices=async()=>proxy({account_ref:h(2),devices:proxy([proxy({device_ref:h(7),relationship_ref:h(5),label:'Shared',platform:'iOS',can_unshare:true})])});
 assert.equal((await f.api().completeSharedCustodyHost(q)).shared_custody_confirmed,true);
 assert.equal((await f.api().listSharedDevices())[0].device_ref,h(7));
 assert.equal(reads,0);cases++;
}
{const f=fixture('late-finality');await assert.rejects(f.api().completeSharedCustodyHost(q),/VERIFIED_SHARED_CUSTODY_EVIDENCE_REQUIRED/);cases++;}
for(const mode of ['participant-hidden','participant-symbol','participant-accessor','completion-extra','array-hidden','array-accessor']){
 const f=fixture(mode);
 if(mode==='participant-hidden')Object.defineProperty(f.result.participants[0],'encrypted_private_key',{value:'SYNTHETIC'});
 if(mode==='participant-symbol')f.result.participants[0][Symbol('secret')]='SYNTHETIC';
 if(mode==='participant-accessor')Object.defineProperty(f.result.participants[0],'account_ref',{get(){throw Error('ACCESSOR_MUST_NOT_RUN');}});
 if(mode==='completion-extra')f.result.encrypted_private_key='SYNTHETIC';
 if(mode==='array-hidden')Object.defineProperty(f.result.account_refs,'token',{value:'SYNTHETIC'});
 if(mode==='array-accessor')Object.defineProperty(f.result.account_refs,'0',{get(){throw Error('ACCESSOR_MUST_NOT_RUN');}});
 await assert.rejects(f.api().completeSharedCustodyHost(q),/PUBLIC_SHARED_(?:COMPLETION|PARTICIPANT)_FIELDS_REQUIRED/);cases++;
}
for(const field of ['account_refs','participants']){
 const f=fixture('array-prototype');
 const prototype=Object.create(Array.prototype);prototype.map=()=>{throw Error('PROVIDER_ARRAY_METHOD_MUST_NOT_RUN');};
 Object.setPrototypeOf(f.result[field],prototype);
 assert.equal((await f.api().completeSharedCustodyHost(q)).shared_custody_confirmed,true);cases++;
}
console.log(`Passed ${cases} shared-custody immutable-record, delayed-finality and closed nested-metadata cases. Synthetic providers only.`);
