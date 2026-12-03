import {isUtf8} from 'node:buffer';
import {types} from 'node:util';
const domain='I-MORTAL:TRADING-DEVICE-ENROLLMENT:V1\n';
const fields=['version','accountId','agentId','ownerDeviceId','sessionHash','keyFingerprint','nonce','issuedAt','expiresAt'].sort();
const identity=v=>typeof v==='string'&&/^[A-Za-z0-9_.:@+-]{1,256}$/.test(v);
const hash=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v)&&!/^0+$/.test(v);
// Public codec/purpose restriction only. This does NOT authorize caller,
// device, registry key, wall-clock freshness, consent or a signing operation.
export function snapshotTradingProofMessage(device,message){
 const deny=()=>{throw Error('DEVICE_PROOF_OF_POSSESSION_FAILED');};
 if(!identity(device)||types.isProxy(message)||!Buffer.isBuffer(message)||message.length<1||message.length>16384||!isUtf8(message))deny();
 const text=Buffer.prototype.toString.call(message,'utf8');if(!text.startsWith(domain))deny();
 let value;try{value=JSON.parse(text.slice(domain.length));}catch{deny();}
 if(!value||Array.isArray(value)||Object.keys(value).sort().join(',')!==fields.join(','))deny();
 if(value.version!==1||!identity(value.accountId)||!identity(value.agentId)||value.ownerDeviceId!==device||!hash(value.sessionHash)||!hash(value.keyFingerprint))deny();
 if(typeof value.nonce!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(value.nonce))deny();
 const nonce=Buffer.from(value.nonce,'base64url');if(nonce.length!==32||nonce.toString('base64url')!==value.nonce)deny();
 if(!Number.isSafeInteger(value.issuedAt)||value.issuedAt<0||!Number.isSafeInteger(value.expiresAt)||value.expiresAt-value.issuedAt!==60000)deny();
 const encoded=domain+JSON.stringify(Object.fromEntries(fields.map(key=>[key,value[key]])));
 if(text!==encoded)deny();
 return Buffer.from(encoded);
}
