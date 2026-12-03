// Explicit software identity/signature fixtures; no real credentials or trades.
import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {Wallet,getBytes} from 'ethers';
import {DeviceGrantAuthority,grantMessage} from '../src/authority.mjs';
import {AgentDelegationSessions} from '../src/trading-delegation.mjs';
const start=1700000000000;
function authorityFixture(){
 const key=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 let time=start,revoked=false,ownerRevoked=false,ownerKey=key.publicKey,ownerCalls=0;
 const hooks={},bound=[];
 const caller={accountId:'account',ownerDeviceId:'device',agentId:'agent'};
 const grant={version:1,id:'grant',accountId:'account',ownerDeviceId:'device',agentId:'agent',
  issuedAt:start,expiresAt:start+60000,credentialRef:'credential',bindingHash:'a'.repeat(64),
  exchangeId:'kraken',network:'Exchange account',maxNotional:'1'};
 grant.signature=sign('sha256',grantMessage(grant),{key:key.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url');
 const authority=new DeviceGrantAuthority({clock:()=>time,store:{isRevoked:()=>revoked,
  bindGrant:g=>{bound.push(structuredClone(g));return true;},revokeGrant:()=>revoked=true},
  ownerRegistry:{verifiedOwner:async()=>{ownerCalls++;await hooks.owner?.();return {publicKey:ownerKey,hardwareVerified:true,walletOwner:true,revoked:ownerRevoked};}},
  credentials:{inspect:async()=>{await hooks.credentials?.();return {bindingHash:'a'.repeat(64),ownerDeviceId:'device',network:'Exchange account'};}}});
 return {authority,grant,caller,hooks,bound,setTime:v=>time=v,revoke:()=>revoked=true,
  revokeOwner:()=>ownerRevoked=true,replaceOwner:()=>ownerKey=generateKeyPairSync('ec',{namedCurve:'prime256v1'}).publicKey,ownerCalls:()=>ownerCalls};
}
function sessionFixture(){
 const signer=Wallet.createRandom();let time=start,verified=true;
 const hooks={};
 const grant={version:2,id:'grant',accountId:'account',ownerDeviceId:'device',agentId:'agent',
  issuedAt:start,expiresAt:start+3600000,authority:'trade-only',mode:'paper',exchangeId:'kraken',network:'Exchange account',
  delegatedSigner:{provider:'1claw',agentId:'11111111-1111-4111-8111-111111111111',keyAddress:signer.address,
   keyRef:'agents/11111111-1111-4111-8111-111111111111/chains/ethereum/private_key'}};
 const sessions=new AgentDelegationSessions({clock:()=>time,lookupGrant:async()=>{await hooks.lookup?.();return grant;},
  verifyGrant:async()=>{await hooks.verify?.();return verified;}});
 return {sessions,grant,hooks,setTime:v=>time=v,setVerified:v=>verified=v,
  sign:challenge=>signer.signMessage(getBytes(challenge.messageHex)),
  async login(){const c=await sessions.begin('grant');return sessions.complete(c.challengeId,await signer.signMessage(getBytes(c.messageHex)));}};
}
test('grant verification requires the exact caller device before metadata or credential use',async()=>{
 for(const change of [{ownerDeviceId:'other'},{ownerDeviceId:undefined}]){
  const f=authorityFixture();assert.equal(await f.authority.verifyGrant(f.grant,{...f.caller,...change}),false);
  assert.equal(f.ownerCalls(),0);assert.equal(f.bound.length,0);
 }
});
test('grant revocation during credential lookup prevents authoritative binding',async()=>{
 const f=authorityFixture();f.hooks.credentials=f.revoke;
 assert.equal(await f.authority.verifyGrant(f.grant,f.caller),false);assert.equal(f.bound.length,0);
});
test('grant expiry during credential lookup prevents authoritative binding',async()=>{
 const f=authorityFixture();f.hooks.credentials=()=>f.setTime(start+60000);
 assert.equal(await f.authority.verifyGrant(f.grant,f.caller),false);assert.equal(f.bound.length,0);
});
test('revoked or replaced identity keys during credential lookup are denied',async()=>{
 for(const change of ['revokeOwner','replaceOwner']){
  const f=authorityFixture();f.hooks.credentials=f[change];
  assert.equal(await f.authority.verifyGrant(f.grant,f.caller),false);assert.equal(f.bound.length,0);
 }
});
test('mutable caller/grant objects cannot replace the verified scope during asynchronous work',async()=>{
 const f=authorityFixture();f.hooks.credentials=()=>{f.grant.maxNotional='1000';f.caller.ownerDeviceId='other';};
 assert.equal(await f.authority.verifyGrant(f.grant,f.caller),true);
 assert.equal(f.bound[0].maxNotional,'1');assert.equal(f.bound[0].ownerDeviceId,'device');
});
test('invalid or backwards clock readings never bind a grant',async()=>{
 for(const time of [NaN,Infinity,-1,start-1]){
  const f=authorityFixture();f.hooks.credentials=()=>f.setTime(time);
  assert.equal(await f.authority.verifyGrant(f.grant,f.caller),false);assert.equal(f.bound.length,0);
 }
});
test('expiry during final identity lookup denies even a valid signature',async()=>{
 const f=authorityFixture();f.hooks.owner=()=>{if(f.ownerCalls()===2)f.setTime(start+60000);};
 assert.equal(await f.authority.verifyGrant(f.grant,f.caller),false);assert.equal(f.bound.length,0);
});
test('agent sessions require literal verified success rather than a truthy provider response',async()=>{
 const f=sessionFixture();f.setVerified('yes');await assert.rejects(f.sessions.begin('grant'),/TRADING_AUTHORIZATION_REQUIRED/);
});
test('agent grant lookup and verification latency cannot outlive the grant',async()=>{
 for(const phase of ['lookup','verify']){const f=sessionFixture();f.hooks[phase]=()=>f.setTime(f.grant.expiresAt);
  await assert.rejects(f.sessions.begin('grant'),/TRADING_AUTHORIZATION_REQUIRED/);
 }
});
test('invalid or backwards agent clocks deny challenge completion and burn its nonce',async()=>{
 for(const time of [NaN,Infinity,start-1]){
  const f=sessionFixture(),c=await f.sessions.begin('grant'),signature=await f.sign(c);f.setTime(time);
  await assert.rejects(f.sessions.complete(c.challengeId,signature),/TRADING_AUTHORIZATION_REQUIRED/);
  f.setTime(start);await assert.rejects(f.sessions.complete(c.challengeId,signature),/TRADING_AUTHORIZATION_REQUIRED/);
 }
});
test('changed paper/live scope cannot reuse an existing trading session',async()=>{
 const f=sessionFixture(),login=await f.login();f.grant.mode='live';f.grant.executionRef='22222222-2222-4222-8222-222222222222';
 await assert.rejects(f.sessions.authenticate(login.tradingSession),/TRADING_AUTHORIZATION_REQUIRED/);
});
test('trading session challenges are single use and never grant app login',async()=>{
 const f=sessionFixture(),c=await f.sessions.begin('grant'),signature=await f.sign(c);
 const login=await f.sessions.complete(c.challengeId,signature);assert.equal(login.appLoginAllowed,false);assert.equal(login.scope,'trade-only');
 await assert.rejects(f.sessions.complete(c.challengeId,signature),/TRADING_AUTHORIZATION_REQUIRED/);
 assert.equal((await f.sessions.authenticate(login.tradingSession)).caller.ownerDeviceId,'device');
});
test('grant verification latency during session authentication cannot release a stale caller',async()=>{
 const f=sessionFixture(),login=await f.login();f.hooks.verify=()=>f.setTime(f.grant.expiresAt);
 await assert.rejects(f.sessions.authenticate(login.tradingSession),/TRADING_AUTHORIZATION_REQUIRED/);
});
