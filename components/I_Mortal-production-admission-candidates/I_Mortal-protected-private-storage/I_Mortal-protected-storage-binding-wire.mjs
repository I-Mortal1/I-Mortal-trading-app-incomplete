// UNSELECTED public codec only. No authentication, grant admission or storage effect.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {I_MortalCredentialMetadata} from '../../local-trading-agent/src/I_Mortal-credential-metadata.mjs';
const protocol='imortal-protected-credential-binding-v1';
const deny=()=>{throw Error('PROTECTED_CREDENTIAL_BINDING_WIRE_REJECTED');};
const id=v=>typeof v==='string'&&/^[A-Za-z0-9_.:-]{1,160}$/.exec(v)?.[0]===v;
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.exec(v)?.[0]===v&&!/^0+$/.test(v);
const uuid=v=>typeof v==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.exec(v)?.[0]===v;
const safe=v=>Number.isSafeInteger(v)&&v>=0&&v<=Number.MAX_SAFE_INTEGER-60000;
function record(value,fields){
 if(!value||typeof value!=='object'||types.isProxy(value))deny();
 const prototype=Object.getPrototypeOf(value);if(prototype!==Object.prototype&&prototype!==null)deny();
 const keys=Reflect.ownKeys(value);if(keys.length!==fields.length)deny();
 const out=Object.create(null);
 for(const key of keys){
  if(typeof key!=='string'||!fields.includes(key))deny();
  const d=Object.getOwnPropertyDescriptor(value,key);if(!d.enumerable||!Object.hasOwn(d,'value'))deny();out[key]=d.value;
 }
 return out;
}
function canonical(v){if(v===null||typeof v!=='object')return JSON.stringify(v);return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k])).join(',')+'}';}
function freeze(v){if(v&&typeof v==='object'){for(const x of Object.values(v))freeze(x);Object.freeze(v);}return v;}
function scope(v){const s=record(v,['accountId','agentId','ownerDeviceId','sessionId','workloadDigest','channelEpoch']);if(!['accountId','agentId','ownerDeviceId','sessionId'].every(k=>id(s[k]))||!hex(s.workloadDigest)||!hex(s.channelEpoch))deny();return s;}
function metadata(v,expected){try{return I_MortalCredentialMetadata(v,expected);}catch{deny();}}
function expectedMetadata(r){return {accountId:r.scope.accountId,credentialRef:r.grant.credentialRef,exchangeId:r.grant.exchangeId,network:r.grant.network,ownerDeviceId:r.scope.ownerDeviceId,bindingHash:r.grant.bindingHash};}
export function bindingRequest(value,now){
 if(!safe(now))deny();const r=record(value,['protocol','requestId','scope','grant','issuedAt','expiresAt']);
 if(r.protocol!==protocol||!uuid(r.requestId)||!safe(r.issuedAt)||!safe(r.expiresAt)||r.issuedAt>now||now>=r.expiresAt||r.expiresAt<=r.issuedAt||r.expiresAt-r.issuedAt>60000)deny();
 r.scope=scope(r.scope);r.grant=record(r.grant,['grantId','grantDigest','credentialRef','exchangeId','network','bindingHash']);
 if(!id(r.grant.grantId)||!hex(r.grant.grantDigest)||!id(r.grant.credentialRef)||!id(r.grant.exchangeId)||!hex(r.grant.bindingHash))deny();
 const expected=expectedMetadata(r);metadata(expected,expected);
 if(Buffer.byteLength(canonical(r))>16384)deny();return freeze(r);
}
export function bindingRequestWire(value,now){return canonical(bindingRequest(value,now));}
export function bindingRequestDigest(value,now){return createHash('sha256').update(bindingRequestWire(value,now)).digest('hex');}
function decode(wire){if(typeof wire!=='string'||Buffer.byteLength(wire)>16384)deny();try{return JSON.parse(wire);}catch{deny();}}
export function decodeBindingRequest(wire,now){const r=bindingRequest(decode(wire),now);if(canonical(r)!==wire)deny();return r;}
export function bindingReply(value,request,now){
 const expected=bindingRequest(request,now),r=record(value,['protocol','requestId','scope','grantDigest','commandDigest','outcome','data']);
 if(r.protocol!==protocol||r.requestId!==expected.requestId||r.grantDigest!==expected.grant.grantDigest||r.commandDigest!==bindingRequestDigest(expected,now))deny();
 r.scope=scope(r.scope);if(canonical(r.scope)!==canonical(expected.scope))deny();
 if(r.outcome==='public')r.data=metadata(r.data,expectedMetadata(expected));
 else if(r.outcome==='denied'||r.outcome==='uncertain'){
  r.data=record(r.data,['code']);if(r.data.code!==(r.outcome==='denied'?'CREDENTIAL_BINDING_DENIED':'CREDENTIAL_BINDING_UNCERTAIN'))deny();
 }else deny();
 if(Buffer.byteLength(canonical(r))>16384)deny();return freeze(r);
}
export function bindingReplyWire(value,request,now){return canonical(bindingReply(value,request,now));}
export function decodeBindingReply(wire,request,now){const r=bindingReply(decode(wire),request,now);if(canonical(r)!==wire)deny();return r;}
