// I_Mortal lifecycle races only. Signature recovery and grant approval are mocked.
import {mock,test} from 'node:test';
import assert from 'node:assert/strict';
const address='0x0000000000000000000000000000000000000002',id='11111111-1111-4111-8111-111111111111';
mock.module('ethers',{namedExports:{getAddress:()=>address,verifyMessage:()=>address}});
const {AgentDelegationSessions}=await import('../src/trading-delegation.mjs');
const signature='0x'+'00'.repeat(65); // unsigned synthetic input
function fixture(){
 const now=1700000000000;let gate=null,onClock=null;
 const grant={version:2,id,accountId:'public-account',agentId:id,ownerDeviceId:'device',authority:'trade-only',mode:'paper',exchangeId:'uniswap',network:'Base',issuedAt:now-1000,expiresAt:now+3600000,delegatedSigner:{provider:'1claw',agentId:id,keyAddress:address,keyRef:`agents/${id}/chains/ethereum/private_key`}};
 async function pause(stage){if(gate?.stage===stage){const current=gate;gate=null;current.enter();await current.wait;}}
 const issuer=new AgentDelegationSessions({lookupGrant:async()=>{await pause('lookup');return grant;},verifyGrant:async()=>{await pause('verify');return true;},clock:()=>{const action=onClock;onClock=null;action?.();return now;}});
 return {issuer,clockClear(){onClock=()=>issuer.clear();},arm(stage){let enter,release;const entered=new Promise(resolve=>enter=resolve),wait=new Promise(resolve=>release=resolve);gate={stage,enter,wait};return {entered,release};}};
}
async function operation(f,method){
 if(method==='begin')return ()=>f.issuer.begin(id);
 const challenge=await f.issuer.begin(id);
 if(method==='complete')return ()=>f.issuer.complete(challenge.challengeId,signature);
 const issued=await f.issuer.complete(challenge.challengeId,signature);
 return ()=>f.issuer.authenticate(issued.tradingSession);
}
for(const method of ['begin','complete','authenticate'])for(const stage of ['lookup','verify'])test('clear during '+method+' '+stage+' prevents old work publication',async()=>{
 const f=fixture(),run=await operation(f,method),gate=f.arm(stage),pending=run();pending.catch(()=>{});
 await gate.entered;f.issuer.clear();gate.release();await assert.rejects(pending,/TRADING_AUTHORIZATION_REQUIRED/);
});
for(const method of ['begin','complete','authenticate'])test('clock callback clear cannot revive '+method,async()=>{
 const f=fixture(),run=await operation(f,method);f.clockClear();await assert.rejects(run(),/TRADING_AUTHORIZATION_REQUIRED/);
});
test('a new explicit operation after clear uses the new local epoch',async()=>{
 const f=fixture(),oldChallenge=await f.issuer.begin(id);f.issuer.clear();
 await assert.rejects(f.issuer.complete(oldChallenge.challengeId,signature),/TRADING_AUTHORIZATION_REQUIRED/);
 const next=await f.issuer.begin(id),issued=await f.issuer.complete(next.challengeId,signature);
 assert.equal((await f.issuer.authenticate(issued.tradingSession)).caller.accountId,'public-account');
});
test('terminal retirement cannot be undone by clear',async()=>{
 const f=fixture(),challenge=await f.issuer.begin(id),issued=await f.issuer.complete(challenge.challengeId,signature);
 f.issuer.retire();f.issuer.clear();await assert.rejects(f.issuer.begin(id),/TRADING_AUTHORIZATION_REQUIRED/);
 await assert.rejects(f.issuer.authenticate(issued.tradingSession),/TRADING_AUTHORIZATION_REQUIRED/);
});
