// I_Mortal SOFTWARE MOCKS ONLY: approval and signature recovery return fixtures.
// No real signature verification, key generation, private keys or custody proof.
import {mock,test} from 'node:test';
import assert from 'node:assert/strict';
const address='0x0000000000000000000000000000000000000002',id='11111111-1111-4111-8111-111111111111',now=1700000000000;
mock.module('ethers',{namedExports:{getAddress:()=>address,verifyMessage:()=>address}});
mock.module('../src/agent-session-approval.mjs',{namedExports:{verifyAgentSessionApproval:async()=>true}});
const {DeviceGrantAuthority}=await import('../src/authority.mjs');
const {AgentDelegationSessions}=await import('../src/trading-delegation.mjs');
const who=()=>({accountId:'public-account',agentId:id,ownerDeviceId:'public-device'});
function grant(){return {version:3,id,...who(),authority:'trade-only',mode:'paper',exchangeId:'uniswap',network:'Base',issuedAt:now-1000,expiresAt:now-1000+3600000,tradeExpiry:'1h',authorizationProvider:'1claw',authorizationRef:id,credentialRef:'public-reference',bindingHash:'public-binding',signature:'0x'+'00'.repeat(65),delegatedSigner:{provider:'1claw',agentId:id,keyAddress:address,keyRef:`agents/${id}/chains/ethereum/private_key`}};}
function authority(){
 const state={};const key={asymmetricKeyType:'ec',asymmetricKeyDetails:{namedCurve:'prime256v1'},equals:other=>other===key};
 const registry={verifiedOwner:async()=>{await state.pause?.();return {hardwareVerified:true,walletOwner:true,publicKey:key};},verifyOneClawTradingAuthorization:async value=>{state.authorization=value;return true;}};
 const value=new DeviceGrantAuthority({ownerRegistry:registry,clock:()=>now,store:{isRevoked:()=>false,bindGrant:value=>{state.bound=value;return true;}},credentials:{inspect:async()=>({bindingHash:'public-binding',ownerDeviceId:'public-device',network:'Base'})}});
 return {value,state};
}
test('authority denies grant getters without invoking them',async()=>{
 const f=authority(),value=grant();let reads=0;Object.defineProperty(value,'version',{enumerable:true,get(){reads++;return 3;}});
 assert.equal(await f.value.verifyGrant(value,who()),false);assert.equal(reads,0);
});
test('authority denies caller getters without invoking them',async()=>{
 const f=authority(),caller=who();let reads=0;Object.defineProperty(caller,'accountId',{enumerable:true,get(){reads++;return 'public-account';}});
 assert.equal(await f.value.verifyGrant(grant(),caller),false);assert.equal(reads,0);
});
test('authority passes one immutable grant through authorization and binding',async()=>{
 const f=authority();assert.equal(await f.value.verifyGrant(grant(),who()),true);
 assert.equal(f.state.authorization,f.state.bound);assert(Object.isFrozen(f.state.bound));assert(Object.isFrozen(f.state.bound.delegatedSigner));
});
test('authority snapshots caller and grant before registry awaits',async()=>{
 const f=authority(),value=grant(),caller=who();let entered,release;const began=new Promise(resolve=>{entered=resolve;}),gate=new Promise(resolve=>{release=resolve;});
 f.state.pause=async()=>{entered();await gate;};const pending=f.value.verifyGrant(value,caller);await began;caller.accountId='changed';value.network='changed';release();
 assert.equal(await pending,true);assert.equal(f.state.bound.accountId,'public-account');assert.equal(f.state.bound.network,'Base');
});
function delegation(check=true){const value=grant();return {value,issuer:new AgentDelegationSessions({lookupGrant:async()=>value,verifyGrant:async checked=>{if(check){assert(Object.isFrozen(checked));assert(Object.isFrozen(checked.delegatedSigner));}return true;},clock:()=>now})};}
test('delegated verifier receives immutable grant data',async()=>{
 const f=delegation();assert.equal((await f.issuer.begin(id)).scope,'trade-only');
});
test('authenticated delegated result and its public identity/grant are frozen',async()=>{
 const f=delegation(false),challenge=await f.issuer.begin(id),issued=await f.issuer.complete(challenge.challengeId,'0x'+'00'.repeat(65));
 const result=await f.issuer.authenticate(issued.tradingSession);
 assert(Object.isFrozen(result));assert(Object.isFrozen(result.caller));assert(Object.isFrozen(result.grant));assert.equal(result.caller.authentication,'trading-delegation');assert.equal(result.caller.grantId,id);
});
test('delegated lookup getters cannot execute or issue a challenge',async()=>{
 let reads=0;const value=grant();Object.defineProperty(value,'version',{enumerable:true,get(){reads++;return 3;}});
 const issuer=new AgentDelegationSessions({lookupGrant:async()=>value,verifyGrant:async()=>true,clock:()=>now});
 await assert.rejects(issuer.begin(id),/TRADING_AUTHORIZATION_REQUIRED/);assert.equal(reads,0);
});
