import test from 'node:test';import assert from 'node:assert/strict';import {digest} from '../src/storage.mjs';
const {TeeTradingAdapter}=await import(new URL('tee-trading-adapter.mjs',process.env.IMORTAL_AGENT_SOURCE??new URL('../src/',import.meta.url).href));
const grant={accountId:'a',ownerDeviceId:'d',exchangeId:'kraken',network:'Exchange account',credentialRef:'binding',bindingHash:'f'.repeat(64),expiresAt:2000,scope:{market:'BTC/USD'}};
for(const phase of ['verify','execute'])for(const target of ['grant','parameters','nested'])test(`${phase} cannot mutate ${target}`,async()=>{
 let attempts=0,calls=0;
 function mutate(g,c){const object=target==='grant'?g.scope:target==='parameters'?c.parameters:c.parameters.routes[0];const field=target==='grant'?'market':target==='parameters'?'amount':'network';assert(Object.isFrozen(object));assert.equal(Reflect.set(object,field,'changed'),false);attempts++;}
 const gateway={verifyCurrentChannel:async(g,c)=>{if(phase==='verify')mutate(g,c);return true;},executeTradingOperation:async(g,c,options)=>{calls++;assert(Object.isFrozen(options));if(phase==='execute')mutate(g,c);assert.equal(g.scope.market,'BTC/USD');assert.equal(c.parameters.amount,'1');assert.equal(c.parameters.routes[0].network,'base');return{protocol:'imortal-tee-trading-result-v1',commandDigest:digest(c),result:{id:'order'}};}};
 const a=new TeeTradingAdapter({gateway,grant,binding:grant,clock:()=>1000});assert.deepEqual(await a.placeLimit({amount:'1',routes:[{network:'base'}]}),{id:'order'});assert.equal(calls,1);assert.equal(attempts,phase==='verify'?2:1);
});
