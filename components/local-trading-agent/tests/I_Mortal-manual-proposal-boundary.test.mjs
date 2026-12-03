// I_Mortal public descriptors and unsigned denied proposals only. Never execute.
import test from 'node:test';
import assert from 'node:assert/strict';
import {validManualExecutionSigner} from '../src/manual-tee-signer.mjs';
import {ChatTransactionCoordinator} from '../src/chat-transactions.mjs';
const signer=()=>({provider:'imortal-tee-hsm',purpose:'manual-wallet',keyAddress:'0x1111111111111111111111111111111111111111',keyFingerprint:'a'.repeat(64),keyRef:'projects/public-fixture/locations/us-central1/keyRings/public-ring/cryptoKeys/public-key/cryptoKeyVersions/1'});
const caller=()=>({accountId:'public-account',agentId:'public-agent',ownerDeviceId:'public-device',sessionId:'public-session'});
const request=()=>({action:'send',network:'Ethereum',asset:'native',amount:'1',recipient:'0x1111111111111111111111111111111111111111'});
test('I_Mortal manual descriptor accepts only the expected public role shape',()=>{
 assert.equal(validManualExecutionSigner(signer()),true);assert.equal(validManualExecutionSigner(Object.assign(Object.create(null),signer())),true);
});
test('I_Mortal manual descriptor getters do not execute',()=>{
 let touched=0;for(const key of Object.keys(signer())){const value=signer();Object.defineProperty(value,key,{enumerable:true,get(){touched++;throw Error();}});assert.equal(validManualExecutionSigner(value),false);}assert.equal(touched,0);
});
test('I_Mortal manual descriptor proxy traps do not execute',()=>{
 let touched=0;assert.equal(validManualExecutionSigner(new Proxy(signer(),{get(){touched++;throw Error();},getPrototypeOf(){touched++;throw Error();},ownKeys(){touched++;throw Error();}})),false);assert.equal(touched,0);
});
test('I_Mortal manual descriptor cannot coerce active field objects',()=>{
 let touched=0;for(const key of Object.keys(signer()))assert.equal(validManualExecutionSigner({...signer(),[key]:{toString(){touched++;throw Error();}}}),false);assert.equal(touched,0);
});
test('I_Mortal manual descriptor hidden inherited missing and extra fields deny',()=>{
 const hidden=Object.defineProperty(signer(),'provider',{value:'imortal-tee-hsm',enumerable:false}),missing=signer();delete missing.purpose;
 for(const value of [hidden,missing,Object.create(signer()),{...signer(),extra:true},{...signer(),[Symbol('extra')]:true}])assert.equal(validManualExecutionSigner(value),false);
});
test('I_Mortal manual role cannot be replaced with an agent signer or invalid reference',()=>{
 for(const change of [{provider:'1claw'},{purpose:'agent-trading'},{keyFingerprint:'0'.repeat(64)},{keyAddress:'0x0000000000000000000000000000000000000000'},{keyRef:'not-a-provider-reference'}])assert.equal(validManualExecutionSigner({...signer(),...change}),false);
});
const coordinator=host=>new ChatTransactionCoordinator({nativeHost:host,clock:()=>100000,transactionHistory:{record:async()=>{throw Error('UNEXPECTED_HISTORY_WRITE');}}});
test('I_Mortal active manual proposal denies before authentication',async()=>{
 let touched=0,auth=0;const value=request();Object.defineProperty(value,'amount',{enumerable:true,get(){touched++;return '1';}});
 await assert.rejects(coordinator({authenticateCaller:async()=>{auth++;return caller();}}).prepare('public-session',value),/^Error: CHAT_PLAN_INVALID$/);assert.equal(touched,0);assert.equal(auth,0);
});
test('I_Mortal manual caller getters deny without field invocation',async()=>{
 let touched=0;const identity=caller();Object.defineProperty(identity,'accountId',{enumerable:true,get(){touched++;return 'public-account';}});
 await assert.rejects(coordinator({authenticateCaller:async()=>identity}).prepare('public-session',request()),/^Error: AUTHENTICATED_NATIVE_SESSION_REQUIRED$/);assert.equal(touched,0);
});
test('I_Mortal resolved manual caller proxies deny before projection traps',async()=>{
 let touched=0;const identity=new Proxy(caller(),{getPrototypeOf(){touched++;throw Error();},ownKeys(){touched++;throw Error();}});
 await assert.rejects(coordinator({authenticateCaller:async()=>identity}).prepare('public-session',request()),/^Error: AUTHENTICATED_NATIVE_SESSION_REQUIRED$/);assert.equal(touched,0);
});
test('I_Mortal public caller and proposal cannot bypass live execution disablement',async()=>{
 await assert.rejects(coordinator({authenticateCaller:async()=>caller(),liveExecutionEnabled:false}).prepare('public-session',request()),/^Error: LIVE_EXECUTION_DISABLED$/);
});
test('I_Mortal proposal is immutable across authentication and failed simulation never approves',async()=>{
 const value=request();let prepares=0,forbidden=0;
 const deny=async()=>{forbidden++;throw Error('UNEXPECTED_AUTHORITY_PORT');};
 const executor=Object.fromEntries(['verifyPreparedExecution','verifyOneShotPolicy','reserve','signViaTeeGateway','verifySignedExecution','prepareBroadcast','submit','record','verifyReceipt'].map(name=>[name,deny]));
 executor.prepare=async(identity,intent)=>{prepares++;assert.equal(intent.amount,'1');assert.equal(Object.isFrozen(identity),true);assert.deepEqual(Object.keys(identity).sort(),Object.keys(caller()).sort());return {simulated:false};};
 const host={liveExecutionEnabled:true,authenticateCaller:async()=>{value.amount='2';return {...caller(),unknownPrivateField:'public-fixture-not-forwarded'};},resolveManualExecutionSigner:async()=>signer(),chatTransactions:executor,requestChatTransactionBiometric:deny};
 await assert.rejects(coordinator(host).prepare('public-session',value),/^Error: CHAT_TRANSACTION_NOT_CONFIGURED$/);assert.equal(prepares,1);assert.equal(forbidden,0);
});

test('I_Mortal descriptor rejects trailing-newline public key references and fingerprints',()=>{
 for(const key of ['keyRef','keyFingerprint'])assert.equal(validManualExecutionSigner({...signer(),[key]:signer()[key]+'\n'}),false);
});
