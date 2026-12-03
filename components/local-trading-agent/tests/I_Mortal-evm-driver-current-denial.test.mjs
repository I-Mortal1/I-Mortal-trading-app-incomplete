import test from 'node:test';
import assert from 'node:assert/strict';
import {ScopedEvmDriver} from '../src/evm-driver.mjs';
for(const name of ['prepareSwapBundle','submitSwapBundle'])for(const kind of ['plain','getter','proxy','null','undefined','primitive'])test('I_Mortal actual EVM '+name+' denies '+kind,async()=>{
 let callbacks=0,hooks=0;const forbidden=()=>{callbacks++;throw Error('CALLBACK_FORBIDDEN');};
 const driver=new ScopedEvmDriver({configuration:{},provider:new Proxy({},{get:forbidden}),nativeWallet:{verifyDelegation:forbidden},clock:forbidden});
 const trap=()=>{hooks++;throw Error('PUBLIC_INPUT_HOOK');};const v=kind==='plain'?{}:kind==='getter'?Object.defineProperty({},'plan',{get:trap}):kind==='proxy'?new Proxy({},{get:trap,getPrototypeOf:trap,ownKeys:trap}):kind==='null'?null:kind==='primitive'?42:undefined;
 await assert.rejects(driver[name](v,v,v,v),error=>error.message==='TEE_PROTECTED_EXECUTION_REQUIRED');assert.equal(hooks,0);assert.equal(callbacks,0);
});
