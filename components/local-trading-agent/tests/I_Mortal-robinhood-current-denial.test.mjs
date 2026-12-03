import test from 'node:test';
import assert from 'node:assert/strict';
import {createRobinhoodTeeSigner} from '../src/robinhood-tee-signer.mjs';
for(const kind of ['plain','getter','proxy','null','undefined','primitive'])test('I_Mortal CEX factory denies '+kind+' before input access',()=>{
 let hooks=0;const trap=()=>{hooks++;throw Error('PUBLIC_INPUT_HOOK');};
 const value=kind==='plain'?{}:kind==='getter'?Object.defineProperty({},'credentials',{get:trap}):kind==='proxy'?new Proxy({},{get:trap,ownKeys:trap,getPrototypeOf:trap}):kind==='null'?null:kind==='primitive'?42:undefined;
 assert.throws(()=>createRobinhoodTeeSigner(value),error=>error.message==='TEE_PROTECTED_EXECUTION_REQUIRED');assert.equal(hooks,0);
});
