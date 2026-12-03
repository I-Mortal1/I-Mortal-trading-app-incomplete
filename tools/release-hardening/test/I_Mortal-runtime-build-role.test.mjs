import test from 'node:test';import assert from 'node:assert/strict';
import {requireProtectedBrokerBuildRole,protectedBrokerBuildClassification as classification} from '../I_Mortal-runtime-build-role.mjs';
test('I_Mortal role rejects missing and model-facing classifications',()=>{
 for(const role of [undefined,null,'','agent','model','worker','Protected-Broker','protected-broker ',true,{},[]])assert.throws(()=>requireProtectedBrokerBuildRole(role),/^Error: PROTECTED_BROKER_BUILD_ROLE_REQUIRED$/);
});
test('I_Mortal exact protected broker classification is permitted without admission',()=>{
 assert.equal(requireProtectedBrokerBuildRole('protected-broker'),undefined);
 assert.deepEqual(classification,{runtimeRole:'protected-broker',agentOrModelMountAllowed:false,operativePolicyExclusionVerified:false,independentRuntimeAdmissionAccepted:false});
});
test('I_Mortal role rejects active objects without coercion',()=>{
 let touched=0;const role={toString(){touched++;throw Error();},[Symbol.toPrimitive](){touched++;throw Error();}};
 assert.throws(()=>requireProtectedBrokerBuildRole(role),/^Error: PROTECTED_BROKER_BUILD_ROLE_REQUIRED$/);assert.equal(touched,0);
});
test('I_Mortal classification cannot be mutated into model permission',()=>{
 assert(Object.isFrozen(classification));assert.throws(()=>{classification.agentOrModelMountAllowed=true;},TypeError);
 assert.throws(()=>{delete classification.runtimeRole;},TypeError);assert.equal(classification.agentOrModelMountAllowed,false);
});
