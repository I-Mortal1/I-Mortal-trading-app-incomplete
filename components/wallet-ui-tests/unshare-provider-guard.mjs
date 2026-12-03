import assert from 'node:assert/strict';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const root=pathToFileURL(resolve(process.argv[2]??'components/account-authentication-host/wwwroot')+'/');
const {createSharedDeviceRevocation}=await import(new URL('shared-device-revocation.mjs',root));
const h=n=>String(n).repeat(64);
let cases=0;
for(const inherited of [false,true]){
 let reads=0;const base={};Object.defineProperty(base,'approve',{get(){reads++;return async()=>({});}});
 assert.throws(()=>createSharedDeviceRevocation({native:inherited?Object.create(base):base,authority:{},wallets:{}}),/DATA_METHOD/);
 assert.equal(reads,0);cases++;
}
{
 let reads=0,calls=0;const native={approve:async()=>({})},authority={authenticate:async()=>{calls++;}},wallets={};
 const api=createSharedDeviceRevocation({native,authority,wallets});
 Object.defineProperty(authority,'authenticate',{get(){reads++;return async()=>{};}});
 await assert.rejects(api.unshareDevice(h(1),h(2)),/DATA_METHOD/);assert.equal(reads,0);assert.equal(calls,0);cases++;
}
{
 let release,calls=0;const wait=new Promise(r=>release=r);
 const api=createSharedDeviceRevocation({native:{},authority:{async authenticate(){calls++;await wait;throw Error('SYNTHETIC_STOP');}},wallets:{}});
 // Required-method validation still fails before any call if a port is incomplete.
 await assert.rejects(api.unshareDevice(h(1),h(2)),/UNAVAILABLE/);assert.equal(calls,0);release();cases++;
}
{
 let release,calls=0;const wait=new Promise(r=>release=r);
 const authority={async authenticate(){calls++;await wait;throw Error('SYNTHETIC_STOP');},async verifySharedRevocation(){},async revokeSharedDevice(){}};
 const api=createSharedDeviceRevocation({native:{async approve(){}},authority,wallets:{async revokeSharedDeviceAuthority(){}}});
 const first=api.unshareDevice(h(1),h(2));
 await assert.rejects(api.unshareDevice(h(1),h(2)),/OPERATION_IN_PROGRESS/);assert.equal(calls,1);
 release();await assert.rejects(first,/SYNTHETIC_STOP/);cases++;
}
{
 const authority={async authenticate(){authority.verifySharedRevocation=async()=>{};return {};},async verifySharedRevocation(){},async revokeSharedDevice(){}};
 const api=createSharedDeviceRevocation({native:{async approve(){}},authority,wallets:{async revokeSharedDeviceAuthority(){}}});
 await assert.rejects(api.unshareDevice(h(1),h(2)),/PROVIDER_CHANGED/);cases++;
}
console.log(`Passed ${cases} shared-revocation provider and overlap cases; synthetic providers only.`);
