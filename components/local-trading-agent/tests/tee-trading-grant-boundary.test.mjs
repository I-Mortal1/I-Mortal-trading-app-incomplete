import test from 'node:test';import assert from 'node:assert/strict';
import {WalletGasAuthorization} from '../src/wallet-gas-authorization.mjs';
const {TeeTradingAdapter}=await import(new URL('tee-trading-adapter.mjs',process.env.IMORTAL_AGENT_SOURCE??new URL('../src/',import.meta.url).href));
const grant=()=>({accountId:'a',ownerDeviceId:'d',exchangeId:'kraken',network:'Exchange account',credentialRef:'binding',bindingHash:'f'.repeat(64),expiresAt:2000});
const gateway={verifyCurrentChannel:async()=>true,executeTradingOperation:async()=>{assert.fail('No protected operation expected');}};
for(const target of ['grant','binding','authorization','plan'])for(const kind of ['getter','proxy','hidden'])test(`${target} rejects ${kind} without execution`,()=>{
 let reads=0;const g=grant(),b=grant();let value=target==='authorization'?{grant:g,intent:{}}:target==='plan'?{planRef:'a'.repeat(64)}:grant();
 const key=Object.keys(value)[0];
 if(kind==='getter'){const v=value[key];Object.defineProperty(value,key,{enumerable:true,get(){reads++;return v;}});}
 if(kind==='proxy')value=new Proxy(value,{ownKeys(t){reads++;return Reflect.ownKeys(t);}});
 if(kind==='hidden')Object.defineProperty(value,'extra',{value:'SYNTHETIC_SECRET'});
 if(['grant','binding'].includes(target))assert.throws(()=>new TeeTradingAdapter({gateway,grant:target==='grant'?value:g,binding:target==='binding'?value:b,clock:()=>1000}),/^Error: TEE_PROTECTED_EXECUTION_REQUIRED$/);
 else{const a=new TeeTradingAdapter({gateway,grant:g,binding:b,clock:()=>1000});assert.throws(()=>a.submit(target==='plan'?value:{planRef:'a'.repeat(64)},target==='authorization'?value:{grant:g,intent:{}}),/^Error: TEE_PROTECTED_EXECUTION_REQUIRED$/);}
 assert.equal(reads,0);
});
for(const expiry of [undefined,null,NaN,Infinity,0,-1,1.5,Number.MAX_SAFE_INTEGER+1,'2000'])test(`reject invalid expiry ${String(expiry)}`,()=>{assert.throws(()=>new TeeTradingAdapter({gateway,grant:{...grant(),expiresAt:expiry},binding:grant(),clock:()=>1000}),/^Error: TEE_PROTECTED_EXECUTION_REQUIRED$/);});
test('valid public grant and swap retain the original device binding',async()=>{
 const {digest}=await import('../src/storage.mjs');const g={...grant(),exchangeId:'uniswap',network:'Base',wallet:'0x'+'1'.repeat(40)},approved=structuredClone(g);let calls=0;
 const port={verifyCurrentChannel:async original=>{assert.equal(original.accountId,'a');return true;},executeTradingOperation:async(original,command)=>{calls++;assert.equal(original.accountId,'a');assert.equal(command.action,'wallet.swap');return{protocol:'imortal-tee-trading-result-v1',commandDigest:digest(command),result:{hash:'transaction-1'}};}};
 const gasDriver={gasAuthorization:new WalletGasAuthorization({clock:()=>1000,backend:{reserve:async({scopeDigest})=>({protocol:'imortal-wallet-gas-reserved-v1',scopeDigest,reservationRef:'a'.repeat(64),payerRef:'b'.repeat(64),expiresAt:2000,feeMarkupUnits:'0',maximumNetworkFeeUnits:'100000',networkFeeAsset:'native'}),assertReserved:async()=>true,bindSubmission:async()=>true}}),verifyWalletGasPlan:async()=>true};
 const a=new TeeTradingAdapter({gateway:port,grant:g,binding:g,clock:()=>1000,gasDriver});g.accountId='changed';
 assert.deepEqual(await a.submit({planRef:'a'.repeat(64)},{grant:approved,intent:{amountIn:'1'}}),{hash:'transaction-1'});assert.equal(calls,1);
});
