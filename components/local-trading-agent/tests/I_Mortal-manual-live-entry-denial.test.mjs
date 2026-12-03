// I_Mortal key-free current migration-gate regression. No constructor or key API.
import test from 'node:test';
import assert from 'node:assert/strict';
import {ChatTransactionCoordinator} from '../src/chat-transactions.mjs';
import {TeeManualEvmSignOnly} from '../src/manual-tee-signer.mjs';
import {EvmWalletBroadcaster} from '../src/evm-wallet-broadcast.mjs';
const methods=[
 ['chat prepare',ChatTransactionCoordinator.prototype.prepare],
 ['chat execute',ChatTransactionCoordinator.prototype.execute],
 ['manual sign',TeeManualEvmSignOnly.prototype.sign],
 ['broadcast submit',EvmWalletBroadcaster.prototype.submit]
];
for(const [name,method] of methods)for(const kind of ['plain','getter','proxy','null','undefined','primitive']){
 test('I_Mortal '+name+' permanently denies '+kind+' before input/receiver access',async()=>{
  let hooks=0;const trap=()=>{hooks++;throw Error('PUBLIC_INPUT_HOOK');};
  const receiver=new Proxy({},{get:trap,getPrototypeOf:trap,ownKeys:trap});
  const value=kind==='plain'?{}:kind==='getter'?Object.defineProperty({},'caller',{get:trap}):kind==='proxy'?new Proxy({},{get:trap,getPrototypeOf:trap,ownKeys:trap}):kind==='null'?null:kind==='primitive'?42:undefined;
  await assert.rejects(Reflect.apply(method,receiver,[value,value,value]),error=>error.message==='TEE_PROTECTED_EXECUTION_REQUIRED');
  assert.equal(hooks,0);
 });
}
