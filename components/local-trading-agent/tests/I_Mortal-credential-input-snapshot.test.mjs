// I_Mortal public wire fixtures only. Fixed AES vector is public and test-only.
import test from 'node:test';
import assert from 'node:assert/strict';
import {EncryptedCredentialStore} from '../src/storage.mjs';
function fixture(){
 let calls=0,row;const store={putBinding:value=>{row={...value,device:value.ownerDeviceId};},binding:()=>row};
 const vault=new EncryptedCredentialStore({store,ownerDeviceId:'public-device',keyProvider:{credentialEncryptionKey:async()=>{calls++;return Buffer.alloc(32,0x42);}}});
 return {vault,get calls(){return calls;},get row(){return row;}};
}
const input=()=>({accountId:'public-account',exchangeId:'public-venue',network:'public-network',credentials:{publicLabel:'fixture'},configuration:{publicLabel:'fixture'}});
const denied=/^Error: INVALID_BINDING$/;
async function rejectsBeforeKey(value,error=denied){const f=fixture();await assert.rejects(f.vault.register(value),error);assert.equal(f.calls,0);assert.equal(f.row,undefined);}
test('I_Mortal root binding getters deny before invocation or key lookup',async()=>{
 let touched=0;const value=input();Object.defineProperty(value,'network',{enumerable:true,get(){touched++;return 'public-network';}});await rejectsBeforeKey(value);assert.equal(touched,0);
});
test('I_Mortal nested binding getters deny before serialization can invoke them',async()=>{
 let touched=0;const value=input();Object.defineProperty(value.configuration,'publicLabel',{enumerable:true,get(){touched++;throw Error('UNEXPECTED_ACCESSOR');}});await rejectsBeforeKey(value);assert.equal(touched,0);
});
test('I_Mortal root binding proxies deny before any traps',async()=>{
 let touched=0;await rejectsBeforeKey(new Proxy(input(),{ownKeys(){touched++;throw Error();},getPrototypeOf(){touched++;throw Error();}}));assert.equal(touched,0);
});
test('I_Mortal nested binding proxies deny without traversing them',async()=>{
 let touched=0;const value=input();value.credentials=new Proxy({publicLabel:'fixture'},{ownKeys(){touched++;throw Error();},getPrototypeOf(){touched++;throw Error();}});await rejectsBeforeKey(value);assert.equal(touched,0);
});
test('I_Mortal binding hidden symbol inherited and sparse wire data denies',async()=>{
 const hidden=Object.defineProperty({publicLabel:'fixture'},'hidden',{value:'fixture'});
 for(const item of [hidden,{[Symbol('field')]:'fixture'},Object.create({publicLabel:'fixture'}),new Array(2),new Date(0),JSON.parse('{"__proto__":"fixture"}')])await rejectsBeforeKey({...input(),configuration:item});
});
test('I_Mortal binding cycle depth and node budgets deny before key lookup',async()=>{
 const cyclic={};cyclic.self=cyclic;await rejectsBeforeKey({...input(),configuration:cyclic});
 let deep={};for(let i=0;i<30;i++)deep={child:deep};await rejectsBeforeKey({...input(),configuration:deep},/^Error: BINDING_TOO_LARGE$/);
 await rejectsBeforeKey({...input(),configuration:Array(4097).fill('fixture')},/^Error: BINDING_TOO_LARGE$/);
});
test('I_Mortal binding functions unsafe integers and undefined nested values deny',async()=>{
 for(const value of [()=>{},1.5,Infinity,Number.MAX_SAFE_INTEGER+1,undefined])await rejectsBeforeKey({...input(),configuration:{publicLabel:value}});
});
test('I_Mortal ordinary public canonical data and omitted defaults still roundtrip',async()=>{
 const f=fixture(),value={...input(),configuration:{publicArray:[true,null,3,'fixture'],publicInteger:10}};
 const result=await f.vault.register(value),decoded=await f.vault.resolve(value.accountId,result.credentialRef,value.exchangeId);assert.deepEqual(decoded.configuration,value.configuration);
 const defaults=fixture(),minimal={accountId:'public-account',exchangeId:'public-venue',network:'public-network',credentials:undefined,configuration:undefined};
 const ref=await defaults.vault.register(minimal),plain=await defaults.vault.resolve(minimal.accountId,ref.credentialRef,minimal.exchangeId);assert.deepEqual(plain.credentials,{});assert.equal(plain.configuration,null);
});
test('I_Mortal binding UTF8 byte budget denies before key-provider access',async()=>{
 await rejectsBeforeKey({...input(),configuration:{publicLabel:'\u754c'.repeat(12000)}},/^Error: BINDING_TOO_LARGE$/);
});
test('I_Mortal binding rejects unknown root capability fields',async()=>{
 for(const field of ['shell','readFile','environment','resolveCredential'])await rejectsBeforeKey({...input(),[field]:'not-accepted'});
});
