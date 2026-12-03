import test from 'node:test';import assert from 'node:assert/strict';
import {PlatformTradeFeeGate} from '../src/platform-trade-fee-gate.mjs';
import {cexBrokerPrograms} from '../src/cex-broker-authorization.mjs';
import {softwareFeeBackend} from './fee-backend-fixture.mjs';import {softwareBrokerBackend} from './broker-backend-fixture.mjs';
const caller={accountId:'a',agentId:'agent',ownerDeviceId:'d'},grant={...caller,id:'g',credentialRef:'credential',exchangeId:'kraken',network:'Exchange account',mode:'live',expiresAt:10000};
const gate=(backend=softwareBrokerBackend(()=>1000),fixed={})=>new PlatformTradeFeeGate({brokerBackend:backend,backend:fixed,clock:()=>1000});
test('revocation during attribution reports uncertainty and prevents rebinding', async () => {
 const backend = softwareBrokerBackend(() => 1000);
 const authorize = backend.authorize;
 let revoked = false;
 let binds = 0;
 backend.authorize = scope => revoked ? null : authorize(scope);
 backend.bindOrder = async () => { binds++; revoked = true; return true; };
 const feeGate = gate(backend);
 const lease = await feeGate.reserve(grant, caller, {id: 'intent'});
 await feeGate.assertReserved(lease, grant, caller);
 await assert.rejects(feeGate.submitted(lease, grant, caller, 'order-1'), /UNCERTAIN/);
 revoked = false;
 await assert.rejects(feeGate.submitted(lease, grant, caller, 'order-1'), /UNCERTAIN/);
 assert.equal(binds, 1);
});
test('final reservation assertion denies approval revoked during the backend check', async () => {
 const backend = softwareBrokerBackend(() => 1000);
 const authorize = backend.authorize;
 let revoked = false;
 backend.authorize = scope => revoked ? null : authorize(scope);
 backend.assertOrder = async () => { revoked = true; return true; };
 const feeGate = gate(backend);
 const lease = await feeGate.reserve(grant, caller, {id: 'intent'});
 await assert.rejects(feeGate.assertReserved(lease, grant, caller),
                      /CEX_BROKER_CURRENT_AUTHORIZATION_REQUIRED/);
});
test('revocation during preparation withholds the broker lease', async () => {
 const backend = softwareBrokerBackend(() => 1000);
 const authorize = backend.authorize;
 const prepare = backend.prepareOrder;
 let revoked = false;
 backend.authorize = scope => revoked ? null : authorize(scope);
 backend.prepareOrder = async scope => {
  const result = await prepare(scope);
  revoked = true;
  return result;
 };
 await assert.rejects(gate(backend).reserve(grant, caller, {id: 'intent'}),
                      /CEX_BROKER_CURRENT_AUTHORIZATION_REQUIRED/);
});
test('broker invokes the exact method it checked with the original receiver', async () => {
 const backend = softwareBrokerBackend(() => 1000);
 const authorize = backend.authorize;
 let lookups = 0;
 Object.defineProperty(backend, 'authorize', {
  get() {
   lookups++;
   if (lookups > 1) throw Error('second lookup');
   return function (scope) {
    assert.equal(this, backend);
    return authorize(scope);
   };
  }
 });
 await gate(backend).check(grant, caller);
 assert.equal(lookups, 1);
});
test('order observation requires broker approval before and after the backend call', async () => {
 const backend = softwareBrokerBackend(() => 1000);
 const authorize = backend.authorize;
 let revoked = true;
 let observations = 0;
 backend.authorize = scope => revoked ? null : authorize(scope);
 backend.observeOrder = async () => { observations++; revoked = true; return true; };
 const feeGate = gate(backend);
 const order = {id: 'order-1', status: 'closed'};
 await assert.rejects(feeGate.observe(grant, caller, order), /RECONCILIATION_UNAVAILABLE/);
 assert.equal(observations, 0);
 revoked = false;
 await assert.rejects(feeGate.observe(grant, caller, order), /RECONCILIATION_UNAVAILABLE/);
 assert.equal(observations, 1);
});
test('revocation after submission withholds attribution and retires the lease', async () => {
 const backend = softwareBrokerBackend(() => 1000);
 const authorize = backend.authorize;
 let revoked = false;
 let binds = 0;
 backend.authorize = scope => revoked ? null : authorize(scope);
 backend.bindOrder = async () => { binds++; return true; };
 const feeGate = gate(backend);
 const lease = await feeGate.reserve(grant, caller, {id: 'intent'});
 await feeGate.assertReserved(lease, grant, caller);
 revoked = true;
 await assert.rejects(feeGate.submitted(lease, grant, caller, 'order-1'), /UNCERTAIN/);
 revoked = false;
 await assert.rejects(feeGate.submitted(lease, grant, caller, 'order-1'), /UNCERTAIN/);
 assert.equal(binds, 0);
});
test('Hyperliquid never enters the fixed collector',async()=>{await assert.rejects(gate().check({...grant,exchangeId:'hyperliquid'},caller),/HYPERLIQUID_BUILDER/);});
test('all nine CEXs have no fixed collector calls even when broker approval is absent',async()=>{let calls=0;const fixed=new Proxy({},{get(){calls++;throw Error('fixed fee touched');}});for(const exchangeId of Object.keys(cexBrokerPrograms)){await assert.rejects(gate(null,fixed).check({...grant,exchangeId},caller),/CEX_BROKER/);}assert.equal(calls,0);});
test('ordinary DEX retains the bounded Base USDC policy',async()=>{let seen;const backend=softwareFeeBackend(()=>1000);backend.authorize=async scope=>{seen=scope;return {...scope,expiresAt:2000};};await new PlatformTradeFeeGate({backend,clock:()=>1000}).check({...grant,exchangeId:'uniswap',network:'Base'},caller);assert.equal(seen.grossUnits,'50000');assert.equal(seen.feeSource,'wallet-base-usdc');});
test('seven documented broker routes complete authorization and observation without fixed debits',async()=>{for(const [exchangeId,programs] of Object.entries(cexBrokerPrograms)){if(!programs.length)continue;const backend=softwareBrokerBackend(()=>1000),original=backend.authorize;let observed;backend.authorize=async scope=>{assert.equal(scope.fixedPlatformFeeUnits,'0');assert.equal(scope.revenueModel,'exchange-paid-broker-rebate');assert.equal(scope.additionalUserMarkupAllowed,false);assert.equal(scope.grossUnits,undefined);return original(scope);};backend.observeOrder=async x=>{observed=x;return true;};const g={...grant,exchangeId},f=gate(backend,new Proxy({},{get(){throw Error('fixed fee touched');}}));await f.check(g,caller);const lease=await f.reserve(g,caller,{id:'intent'});await f.assertReserved(lease,g,caller);await f.submitted(lease,g,caller,'order-1');await f.observe(g,caller,{id:'order-1',status:'closed'});assert.equal(observed.collectionRequested,false);assert.equal(observed.observationIsProof,false);await assert.rejects(f.submitted(lease,g,caller,'order-2'),/UNCERTAIN/);}});
test('retail access, unknown program, fee scope tampering and missing proof deny',async()=>{for(const change of [{manualOrderEntryBlocked:false},{ownerRevocationPreserved:false},{accountControl:'retail'},{program:'unapproved'},{fixedPlatformFeeUnits:'50000'},{revenueModel:'user-fixed-fee'},{additionalUserMarkupAllowed:true},{providerAuthorizationRef:'0'.repeat(64)},{providerAccountRef:null},{feeScheduleDigest:'bad'},{attributionRef:null},{expiresAt:10001}]){const b=softwareBrokerBackend(()=>1000),a=b.authorize;b.authorize=async s=>({...await a(s),...change});await assert.rejects(gate(b).check(grant,caller),/CURRENT_AUTHORIZATION/);}});
test('forged, cross-account and changed attribution orders deny',async()=>{const b=softwareBrokerBackend(()=>1000),f=gate(b),lease=await f.reserve(grant,caller,{});await assert.rejects(f.assertReserved({},grant,caller));await assert.rejects(f.assertReserved(lease,{...grant,credentialRef:'other'},caller));const a=b.authorize;b.authorize=async s=>({...await a(s),attributionRef:'f'.repeat(64)});await assert.rejects(f.assertReserved(lease,grant,caller));});
test('LBank and Robinhood cannot invent undocumented broker programs',async()=>{for(const exchangeId of ['lbank','robinhood'])await assert.rejects(gate().check({...grant,exchangeId},caller),/PROGRAM_NOT_VERIFIED/);});
test('paper CEX orders need neither fixed-fee nor broker backend',async()=>{const f=new PlatformTradeFeeGate();await f.check({...grant,mode:'paper'},caller);assert.equal(await f.reserve({...grant,mode:'paper'},caller,{}),null);});
