import assert from 'node:assert/strict';
import {resolve} from 'node:path';import{pathToFileURL}from'node:url';
const root=pathToFileURL(resolve(process.argv[2]??'components/account-authentication-host/wwwroot')+'/');
const {createHostDevicePairing}=await import(new URL('host-device-pairing.mjs',root));
const {createSharedCustodyLinking}=await import(new URL('shared-custody-linking.mjs',root));
const h=n=>String(n).repeat(64);let cases=0;
for(const [create,method,portName,providerMethod] of [[createHostDevicePairing,'createHostPairingRequest','native','prepareHostPairing'],[createSharedCustodyLinking,'createSharedCustodyRequest','authority','authenticate']]){
 for(const inherited of [false,true]){
  let reads=0;const base={};Object.defineProperty(base,providerMethod,{get(){reads++;return async()=>{};}});
  const ports={native:{},authority:{},wallets:{}};ports[portName]=inherited?Object.create(base):base;
  assert.throws(()=>create(ports),/DATA_METHOD/);assert.equal(reads,0);cases++;
 }
 {
  let reads=0,calls=0;const ports={native:{},authority:{},wallets:{}};
  ports[portName][providerMethod]=async()=>{calls++;};const api=create(ports);
  Object.defineProperty(ports[portName],providerMethod,{get(){reads++;return async()=>{};}});
  await assert.rejects(api[method](),/DATA_METHOD/);assert.equal(reads,0);assert.equal(calls,0);cases++;
 }
 {
  const ports={native:{},authority:{async createSharedCustodyProposal(){}},wallets:{}};
  ports[portName][providerMethod]=async()=>{ports[portName][providerMethod]=async()=>{};return {};};
  await assert.rejects(create(ports)[method](),/PROVIDER_CHANGED/);cases++;
 }
 {
  let release,calls=0;const wait=new Promise(r=>release=r);
  const ports={native:{async approve(){}},authority:{async createSharedCustodyProposal(){},async verifySharedRevocation(){},async revokeSharedDevice(){}},wallets:{async revokeSharedDeviceAuthority(){}}};
  ports[portName][providerMethod]=async()=>{calls++;await wait;throw Error('SYNTHETIC_STOP');};
  const api=create(ports);const pending=api[method]();
  await assert.rejects(create===createHostDevicePairing?api[method]():api.unshareDevice(h(1),h(2)),/OPERATION_IN_PROGRESS/);
  assert.equal(calls,1);release();await assert.rejects(pending,/SYNTHETIC_STOP/);cases++;
 }
}
console.log(`Passed ${cases} host/shared provider accessor, mutation and cross-operation lock cases. Synthetic providers only.`);
