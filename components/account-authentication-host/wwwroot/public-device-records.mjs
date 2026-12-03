// Closed public projections only. These shapes do not establish attestation,
// possession, membership or permission; the protected providers must do that.
import {publicDataSnapshot,publicDataRows} from './device-operation-guard.mjs';
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
function snapshot(value,fields,code){try{return publicDataSnapshot(value,fields);}catch{throw Error(code);}}
function publicRows(value){try{return publicDataRows(value);}catch{throw Error('PUBLIC_LINKED_DEVICE_LIST_REQUIRED');}}
export function publicDeviceSession(value){
 const fields=['account_ref','device_ref','key_fingerprint','authorization_epoch'];
 value=snapshot(value,fields,'PUBLIC_DEVICE_SESSION_REQUIRED');
 if(!fields.slice(0,3).every(k=>hex(value[k]))||
    !Number.isSafeInteger(value.authorization_epoch)||value.authorization_epoch<0)throw Error('PUBLIC_DEVICE_SESSION_REQUIRED');
 return Object.freeze(Object.fromEntries(fields.map(k=>[k,value[k]])));
}
export function publicLinkedDevices(value){
 const seen=new Set(),rows=[];
 for(const raw of publicRows(value)){
  const row=snapshot(raw,['device_ref','label','platform','can_unlink'],'PUBLIC_LINKED_DEVICE_FIELDS_REQUIRED');
  if(!hex(row.device_ref)||seen.has(row.device_ref)||
     typeof row.label!=='string'||!row.label.length||row.label.length>80||
     !['Windows','Linux','Android','iOS','macOS'].includes(row.platform)||typeof row.can_unlink!=='boolean')throw Error('PUBLIC_LINKED_DEVICE_FIELDS_REQUIRED');
  seen.add(row.device_ref);rows.push(Object.freeze({device_ref:row.device_ref,label:row.label,platform:row.platform,can_unlink:row.can_unlink}));
 }
 return Object.freeze(rows);
}

export function publicSharedDevices(value){
 const seen=new Set(),rows=[];
 for(const raw of publicRows(value)){
  const fields=['device_ref','relationship_ref','label','platform'];
  try{if(raw&&Object.getOwnPropertyDescriptor(raw,'can_unshare'))fields.push('can_unshare');}
  catch{throw Error('PUBLIC_SHARED_DEVICE_FIELDS_REQUIRED');}
  const row=snapshot(raw,fields,'PUBLIC_SHARED_DEVICE_FIELDS_REQUIRED');
  if(!hex(row.device_ref)||!hex(row.relationship_ref)||
     typeof row.label!=='string'||!row.label.length||row.label.length>80||
     !['Windows','Linux','Android','iOS','macOS'].includes(row.platform)||
     (fields.includes('can_unshare')&&typeof row.can_unshare!=='boolean')||
     seen.has(row.relationship_ref+':'+row.device_ref))throw Error('PUBLIC_SHARED_DEVICE_FIELDS_REQUIRED');
  seen.add(row.relationship_ref+':'+row.device_ref);
  rows.push(Object.freeze({device_ref:row.device_ref,relationship_ref:row.relationship_ref,label:row.label,platform:row.platform,can_unshare:fields.includes('can_unshare')&&row.can_unshare===true}));
 }
 return Object.freeze(rows);
}
