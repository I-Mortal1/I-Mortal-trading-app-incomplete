import test from 'node:test';
import assert from 'node:assert/strict';
import {createBankrModelBroker} from '../src/bankr-model-broker.mjs';
// I_Mortal trusted-wrapper configuration checks; no credentials/network/model.
test('missing explicit transport denies before authority or credential callbacks',()=>{
 let calls=0;
 assert.throws(()=>createBankrModelBroker({model:'fixture',authorizeSession(){calls++;},resolveCredential(){calls++;}}),/^Error: BANKR_CONFIGURATION_REQUIRED$/);
 assert.equal(calls,0);
});
test('invalid explicit transport never selects ambient fetch',()=>{
 let calls=0;
 for(const fetchImpl of [undefined,null,false,{},'fetch'])
  assert.throws(()=>createBankrModelBroker({model:'fixture',fetchImpl,authorizeSession(){calls++;},resolveCredential(){calls++;}}),/^Error: BANKR_CONFIGURATION_REQUIRED$/);
 assert.equal(calls,0);
});
test('explicit inert transport configuration remains usable without provider access',()=>{
 let calls=0;
 const broker=createBankrModelBroker({model:'fixture',fetchImpl(){calls++;},authorizeSession(){calls++;},resolveCredential(){calls++;}});
 assert.equal(typeof broker,'function');assert.equal(calls,0);
});
