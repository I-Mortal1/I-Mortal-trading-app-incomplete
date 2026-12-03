// I_Mortal mocked signature recovery / public grant fixtures ONLY.
// No cryptographic proof, actual authorization, signing keys or production port.
import {mock,test} from 'node:test';
import assert from 'node:assert/strict';
const address='0x0000000000000000000000000000000000000002';
mock.module('ethers',{namedExports:{getAddress:value=>{if(value!==address)throw Error('fixture address only');return value;},verifyMessage:()=>address}});
const {AgentDelegationSessions,isTradingSession}=await import('../src/trading-delegation.mjs');
const {publicReply}=await import('../src/public-native-reply.mjs');
const id='11111111-1111-4111-8111-111111111111';
async function fixture(){
 let now=1700000000000,current=true;
 const grant={version:2,id,accountId:'public-account',agentId:id,ownerDeviceId:'device',authority:'trade-only',mode:'paper',exchangeId:'uniswap',network:'Base',issuedAt:now-1000,expiresAt:now+3600000,
  delegatedSigner:{provider:'1claw',agentId:id,keyAddress:address,keyRef:`agents/${id}/chains/ethereum/private_key`}};
 const options={lookupGrant:async()=>grant,verifyGrant:async()=>current,clock:()=>now};
 const issuer=new AgentDelegationSessions(options),challenge=await issuer.begin(id);
 const result=await issuer.complete(challenge.challengeId,'0x'+'00'.repeat(65)); // Synthetic unsigned data; recovery is mocked.
 return {issuer,options,handle:result.tradingSession,revoke(){current=false;},expire(){now+=300001;}};
}
test('mocked lifecycle issues a frozen opaque object, not a bearer string',async()=>{
 const f=await fixture();assert.equal(typeof f.handle,'object');assert(Object.isFrozen(f.handle));assert(Object.isFrozen(Object.getPrototypeOf(f.handle)));assert.equal(Reflect.ownKeys(f.handle).length,0);assert(isTradingSession(f.handle));
 assert.equal((await f.issuer.authenticate(f.handle)).caller.accountId,'public-account');
});
test('mocked private handle cannot be serialized or enter public reply data',async()=>{
 const f=await fixture();assert.throws(()=>JSON.stringify(f.handle),/TRADING_SESSION_EXPORT_FORBIDDEN/);
 assert.throws(()=>publicReply({reference:f.handle}),/NATIVE_PUBLIC_REPLY_REQUIRED/);
});
test('structured copies cannot retain private session authority',async()=>{
 const f=await fixture(),copy=structuredClone(f.handle);assert.equal(isTradingSession(copy),false);await assert.rejects(f.issuer.authenticate(copy),/TRADING_AUTHORIZATION_REQUIRED/);
 await assert.rejects(f.issuer.authenticate(Object.create(Object.getPrototypeOf(f.handle))),/TRADING_AUTHORIZATION_REQUIRED/);
});
test('private handles remain issuer-bound and clear invalidates them',async()=>{
 const f=await fixture(),other=new AgentDelegationSessions(f.options);await assert.rejects(other.authenticate(f.handle),/TRADING_AUTHORIZATION_REQUIRED/);
 const brandedButUnregistered=new f.handle.constructor();await assert.rejects(f.issuer.authenticate(brandedButUnregistered),/TRADING_AUTHORIZATION_REQUIRED/);
 f.issuer.clear();await assert.rejects(f.issuer.authenticate(f.handle),/TRADING_AUTHORIZATION_REQUIRED/);
});
test('private handles still require current unexpired grant verification',async()=>{
 for(const action of ['revoke','expire']){const f=await fixture();f[action]();await assert.rejects(f.issuer.authenticate(f.handle),/TRADING_AUTHORIZATION_REQUIRED/);}
});
