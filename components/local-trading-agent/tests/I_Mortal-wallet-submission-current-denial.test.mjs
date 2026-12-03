import test from 'node:test';
import assert from 'node:assert/strict';
import {WalletGasAuthorization,walletPaidDexSubmission} from '../src/wallet-gas-authorization.mjs';
for(const [name,method]of [['gas execute',WalletGasAuthorization.prototype.execute],['wallet submit',walletPaidDexSubmission]])for(const kind of ['plain','getter','proxy','null','undefined','primitive'])test('I_Mortal '+name+' denies '+kind+' before hooks',async()=>{
 let hooks=0;const trap=()=>{hooks++;throw Error('PUBLIC_INPUT_HOOK');};
 const value=kind==='plain'?{}:kind==='getter'?Object.defineProperty({},'submit',{get:trap}):kind==='proxy'?new Proxy({},{get:trap,getPrototypeOf:trap,ownKeys:trap}):kind==='null'?null:kind==='primitive'?42:undefined;
 await assert.rejects(Reflect.apply(method,value,[value]),error=>error.message==='TEE_PROTECTED_EXECUTION_REQUIRED');assert.equal(hooks,0);
});
