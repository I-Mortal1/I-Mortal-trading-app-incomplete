import test from 'node:test';
import assert from 'node:assert/strict';
import {createProvisioningWorkload} from '../src/workload.mjs';
const denial={message:'LEGACY_SOFTWARE_WALLET_PROVISIONING_RETIRED'};
test('legacy software generator always denies absent or malformed options',()=>{
 for(const options of [undefined,null,{},true,'public',[]])assert.throws(()=>createProvisioningWorkload(options),denial);
});
test('accepting callback names cannot authorize software key generation',()=>{
 let calls=0;const accept=()=>{calls++;return true;};
 const options={root:{executeInVerifiedTee:accept,attestSealedResult:accept},hardwareSealer:{requireDeviceBoundCapability:accept,wrapDataKey:accept},clock:accept};
 assert.throws(()=>createProvisioningWorkload(options),denial);assert.equal(calls,0);
});
test('retirement precedes Proxy or getter option access',()=>{
 let hooks=0;const trap=()=>{hooks++;throw Error('hostile hook');};
 const proxy=new Proxy({},{get:trap,getPrototypeOf:trap,ownKeys:trap,getOwnPropertyDescriptor:trap});
 const getters={};for(const name of ['root','hardwareSealer','clock'])Object.defineProperty(getters,name,{get:trap});
 for(const options of [proxy,getters])assert.throws(()=>createProvisioningWorkload(options),denial);
 assert.equal(hooks,0);
});
test('retirement is stable across repeated attempts and option mutation',()=>{
 const options={};for(let attempt=0;attempt<3;attempt++){
  options.accepted=attempt;assert.throws(()=>createProvisioningWorkload(options),denial);
 }
});
