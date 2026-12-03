// Unselected public-wire codec. No peer authentication, storage effects or authority.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {transactionRecord} from '../../local-trading-agent/src/I_Mortal-transaction-record.mjs';
const protocol='imortal-protected-private-storage-v1';
const deny=()=>{throw Error('PROTECTED_STORAGE_WIRE_REJECTED');};
const id=v=>typeof v==='string'&&/^[A-Za-z0-9_.:-]{1,160}$/.exec(v)?.[0]===v;
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.exec(v)?.[0]===v;
const uuid=v=>typeof v==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.exec(v)?.[0]===v;
const safe=v=>Number.isSafeInteger(v)&&v>=0&&v<=Number.MAX_SAFE_INTEGER-60000;
function record(value,keys){
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const descriptors=Object.getOwnPropertyDescriptors(value),names=Reflect.ownKeys(descriptors);
 if(names.length!==keys.length||names.some(k=>typeof k!=='string'||!keys.includes(k)||!descriptors[k].enumerable||!Object.hasOwn(descriptors[k],'value')))deny();
 const out=Object.create(null);for(const k of keys)out[k]=descriptors[k].value;return out;
}
function canonical(v){if(v===null||typeof v!=='object')return JSON.stringify(v);if(Array.isArray(v))return '['+v.map(canonical).join(',')+']';return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k])).join(',')+'}';}
function freeze(v){if(v&&typeof v==='object'){for(const x of Object.values(v))freeze(x);Object.freeze(v);}return v;}
function scope(v){const s=record(v,['accountId','agentId','ownerDeviceId','sessionId','workloadDigest','channelEpoch']);if(!['accountId','agentId','ownerDeviceId','sessionId'].every(k=>id(s[k]))||!hex(s.workloadDigest)||!hex(s.channelEpoch))deny();return s;}
function revision(v){if(typeof v!=='string'||/^(0|[1-9][0-9]{0,19})$/.exec(v)?.[0]!==v||BigInt(v)>18446744073709551615n)deny();return v;}
function historyRecord(v){try{return transactionRecord(v);}catch{deny();}}
function args(action,value){
 let a;
 switch(action){
 case 'history.read':a=record(value,['page']);if(!Number.isSafeInteger(a.page)||a.page<1||a.page>1000)deny();break;
 case 'history.append':a=record(value,['record','expectedRevision']);a.record=historyRecord(a.record);a.expectedRevision=revision(a.expectedRevision);break;
 case 'credential.inspect':a=record(value,['credentialRef','venue']);if(!id(a.credentialRef)||!id(a.venue))deny();break;
 case 'credential.retire':a=record(value,['credentialRef','venue','expectedRevision']);if(!id(a.credentialRef)||!id(a.venue))deny();a.expectedRevision=revision(a.expectedRevision);break;
 default:deny();
 }return a;
}
export function storageRequest(value,now){
 if(!safe(now))deny();const r=record(value,['protocol','requestId','action','scope','issuedAt','expiresAt','args']);
 if(r.protocol!==protocol||!uuid(r.requestId)||!safe(r.issuedAt)||!safe(r.expiresAt)||r.issuedAt>now||r.expiresAt<=now||r.expiresAt<=r.issuedAt||r.expiresAt-r.issuedAt>60000)deny();
 r.scope=scope(r.scope);r.args=args(r.action,r.args);const wire=canonical(r);if(Buffer.byteLength(wire)>16384)deny();return freeze(r);
}
export function storageRequestWire(value,now){return canonical(storageRequest(value,now));}
export function decodeStorageRequest(wire,now){
 if(typeof wire!=='string'||Buffer.byteLength(wire)>16384)deny();let value;try{value=JSON.parse(wire);}catch{deny();}
 const r=storageRequest(value,now);if(canonical(r)!==wire)deny();return r;
}
export function storageCommandDigest(value,now){return createHash('sha256').update(storageRequestWire(value,now)).digest('hex');}
// A well-shaped "committed" result is an untrusted claim until the separate
// native authenticated-channel and durable readback/witness checks accept it.
export function storageReply(value,request,now){
 const expected=storageRequest(request,now),r=record(value,['protocol','requestId','action','scope','commandDigest','outcome','data']);
 if(r.protocol!==protocol||r.requestId!==expected.requestId||r.action!==expected.action||r.commandDigest!==storageCommandDigest(expected,now)||canonical(scope(r.scope))!==canonical(expected.scope))deny();
 r.scope=scope(r.scope);
 if(['denied','uncertain'].includes(r.outcome)){r.data=record(r.data,['code']);if(r.data.code!==(r.outcome==='denied'?'PROTECTED_STORAGE_DENIED':'PROTECTED_STORAGE_UNCERTAIN'))deny();return freeze(r);}
 let d;
 switch(expected.action){
 case 'history.read':
  if(r.outcome!=='public')deny();d=record(r.data,['records','page','hasMore']);
  if(types.isProxy(d.records)||!Array.isArray(d.records)||Object.getPrototypeOf(d.records)!==Array.prototype)deny();
  {const fields=Object.getOwnPropertyDescriptors(d.records),n=fields.length.value;if(n>50||Reflect.ownKeys(fields).length!==n+1)deny();const rows=[];for(let k=0;k<n;k++){const f=fields[k];if(!f||!f.enumerable||!Object.hasOwn(f,'value'))deny();rows.push(historyRecord(f.value));}d.records=rows;}
  if(d.page!==expected.args.page||typeof d.hasMore!=='boolean')deny();break;
 case 'history.append':
  if(r.outcome!=='committed')deny();d=record(r.data,['recordId','revision','recordDigest']);
  if(d.recordId!==expected.args.record.id||revision(d.revision)!==(BigInt(expected.args.expectedRevision)+1n).toString()||d.recordDigest!==createHash('sha256').update(canonical(expected.args.record)).digest('hex'))deny();break;
 case 'credential.inspect':
  if(r.outcome!=='public')deny();d=record(r.data,['credentialRef','venue','connected','permissionStatus','revoked','revision']);
  if(d.credentialRef!==expected.args.credentialRef||d.venue!==expected.args.venue||typeof d.connected!=='boolean'||typeof d.revoked!=='boolean'||d.connected&&d.revoked||!['verified','unverified','revoked'].includes(d.permissionStatus)||d.revoked!==(d.permissionStatus==='revoked'))deny();revision(d.revision);break;
 case 'credential.retire':
  if(r.outcome!=='committed')deny();d=record(r.data,['credentialRef','retired','revision']);
  if(d.credentialRef!==expected.args.credentialRef||d.retired!==true||revision(d.revision)!==(BigInt(expected.args.expectedRevision)+1n).toString())deny();break;
 default:deny();
 }
 r.data=d;if(Buffer.byteLength(canonical(r))>262144)deny();return freeze(r);
}

export function storageReplyWire(value,request,now){return canonical(storageReply(value,request,now));}
export function decodeStorageReply(wire,request,now){
 if(typeof wire!=='string'||Buffer.byteLength(wire)>262144)deny();let value;
 try{value=JSON.parse(wire);}catch{deny();}
 const reply=storageReply(value,request,now);if(canonical(reply)!==wire)deny();return reply;
}
