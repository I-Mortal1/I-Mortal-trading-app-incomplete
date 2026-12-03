import test from 'node:test';
import assert from 'node:assert/strict';
import {CexAdapter,RobinhoodAdapter} from '../src/cex.mjs';
import {EvmDexAdapter,SolanaDexAdapter,HyperliquidAdapter} from '../src/dex.mjs';
import {createLocalAdapter} from '../src/adapters.mjs';
const routes=[['CEX constructor',v=>Reflect.construct(CexAdapter,[v,v,v])],['Robinhood constructor',v=>Reflect.construct(RobinhoodAdapter,[v,v])],['local factory',v=>createLocalAdapter(v,v)],['EVM submit',v=>Reflect.apply(EvmDexAdapter.prototype.submit,v,[v,v])],['EVM prepare',v=>Reflect.apply(EvmDexAdapter.prototype.prepareSubmission,v,[v,v])],['Solana submit',v=>Reflect.apply(SolanaDexAdapter.prototype.submit,v,[v,v])],['Hyperliquid order',v=>Reflect.apply(HyperliquidAdapter.prototype.placeLimit,v,[v])]];
for(const [name,invoke]of routes)for(const kind of ['plain','getter','proxy','null','undefined','primitive'])test('I_Mortal legacy '+name+' denies '+kind+' before hooks',async()=>{
 let hooks=0;const trap=()=>{hooks++;throw Error('PUBLIC_INPUT_HOOK');};
 const value=kind==='plain'?{}:kind==='getter'?Object.defineProperty({},'credentials',{get:trap}):kind==='proxy'?new Proxy({},{get:trap,getPrototypeOf:trap,ownKeys:trap}):kind==='null'?null:kind==='primitive'?42:undefined;
 let error;try{await invoke(value);}catch(e){error=e;}assert.equal(error?.message,'TEE_PROTECTED_EXECUTION_REQUIRED');assert.equal(hooks,0);
});
