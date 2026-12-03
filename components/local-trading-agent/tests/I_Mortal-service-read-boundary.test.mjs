// I_Mortal actual service/SQLite with public fixtures; no keys or signing port.
import test from 'node:test';
import assert from 'node:assert/strict';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {rmSync} from 'node:fs';
import {mkdtempSync} from './private-temp.mjs';
import {TradingConnectionService} from '../src/service.mjs';
const identity=Object.freeze({accountId:'public-account',agentId:'public-agent',ownerDeviceId:'public-device',sessionId:'public-session'});
async function fixture(t){
 const directory=mkdtempSync(join(tmpdir(),'imortal-public-service-read-'));
 let current=identity,secretCalls=0;
 const host={authenticateCaller:async()=>current,verifiedOwner:async()=>({hardwareVerified:true,walletOwner:true}),
  credentialEncryptionKey:async()=>{secretCalls++;throw Error('UNEXPECTED_PRIVATE_PORT');},
  confirmCredentialBinding:async()=>{throw Error('UNEXPECTED_ENROLLMENT');}};
 const service=new TradingConnectionService({path:join(directory,'public-fixture.db'),ownerDeviceId:identity.ownerDeviceId,nativeHost:host});
 t.after(async()=>{await service.close();assert.equal(secretCalls,0);assert.ok(directory.startsWith(join(tmpdir(),'imortal-public-service-read-')));rmSync(directory,{recursive:true,force:true});});
 return {service,host,setCaller:value=>{current=value;}};
}
test('I_Mortal actual account read omits unknown fields without invoking their getters',async t=>{
 const f=await fixture(t);let touched=0;f.host.chatAccountData=async()=>({available:true,total:'12.50',get credentials(){touched++;throw Error('UNEXPECTED_PRIVATE_FIELD');}});
 const result=await f.service.chatRead('public-session','account_data',{section:'pnl'});assert.equal(result.total,'12.50');assert.equal(result.credentials,undefined);assert.equal(touched,0);
});
test('I_Mortal actual account read rejects selected provider getters without invoking them',async t=>{
 const f=await fixture(t);let touched=0;f.host.chatAccountData=async()=>({available:true,get total(){touched++;return '12.50';}});
 await assert.rejects(f.service.chatRead('public-session','account_data',{section:'pnl'}),/^Error: CHAT_DATA_UNAVAILABLE$/);assert.equal(touched,0);
});
test('I_Mortal actual account read rejects resolved provider proxies without traversing fields',async t=>{
 // Native Promise resolution reads "then" before the service receives a value.
 // The trusted adapter seam is not an untrusted thenable-execution sandbox.
 const f=await fixture(t);let touched=0;f.host.chatAccountData=async()=>new Proxy({available:true,total:'12.50'},{get(_,key){if(key==='then')return undefined;touched++;throw Error('UNEXPECTED_TRAP');},getPrototypeOf(){touched++;throw Error('UNEXPECTED_TRAP');}});
 await assert.rejects(f.service.chatRead('public-session','account_data',{section:'pnl'}),/^Error: CHAT_DATA_UNAVAILABLE$/);assert.equal(touched,0);
});
test('I_Mortal direct read snapshots arguments before the next authentication await',async t=>{
 const f=await fixture(t),args={section:'pnl'};let authentications=0,section;
 f.host.authenticateCaller=async()=>{if(++authentications===2)args.section='transactions';return identity;};
 f.host.chatAccountData=async(_,value)=>{section=value;return {available:true,total:'12.50'};};
 const result=await f.service.chatRead('public-session','account_data',args);assert.equal(args.section,'transactions');assert.equal(section,'pnl');assert.equal(result.section,'pnl');
});
test('I_Mortal revoked session after provider read cannot return account data',async t=>{
 const f=await fixture(t);f.host.chatAccountData=async()=>{f.setCaller(null);return {available:true,total:'12.50'};};
 await assert.rejects(f.service.chatRead('public-session','account_data',{section:'pnl'}),/^Error: AUTHENTICATED_NATIVE_SESSION_REQUIRED$/);
});
test('I_Mortal changed agent after provider read cannot return account data',async t=>{
 const f=await fixture(t);f.host.chatAccountData=async()=>{f.setCaller({...identity,agentId:'different-public-agent'});return {available:true,total:'12.50'};};
 await assert.rejects(f.service.chatRead('public-session','account_data',{section:'pnl'}),/^Error: AUTHENTICATED_NATIVE_SESSION_REQUIRED$/);
});
test('I_Mortal direct market reads project only schema fields and use frozen arguments',async t=>{
 const f=await fixture(t);let touched=0;f.host.chatMarketRead=async(name,args)=>{assert.equal(name,'market_search');assert.equal(Object.isFrozen(args),true);return {available:true,listings:[],get credentials(){touched++;throw Error('UNEXPECTED_PRIVATE_FIELD');}};};
 const result=await f.service.chatRead('public-session','market_search',{query:'ETH'});assert.equal(result.available,true);assert.deepEqual(result.listings,[]);assert.equal(result.credentials,undefined);assert.equal(touched,0);
});
test('I_Mortal direct market reads reject selected provider getters before invocation',async t=>{
 const f=await fixture(t);let touched=0;f.host.chatMarketRead=async()=>({available:true,get listings(){touched++;return [];}});
 await assert.rejects(f.service.chatRead('public-session','market_search',{query:'ETH'}),/^Error: CHAT_DATA_UNAVAILABLE$/);assert.equal(touched,0);
});
