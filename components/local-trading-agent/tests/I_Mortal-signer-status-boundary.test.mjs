// I_Mortal public metadata/read fixtures. No keys generated, resolved or signed.
import test from 'node:test';
import assert from 'node:assert/strict';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {rmSync} from 'node:fs';
import {mkdtempSync} from './private-temp.mjs';
import {validDelegatedSigner} from '../src/trading-delegation.mjs';
import {TradingConnectionService} from '../src/service.mjs';
const agentId='11111111-1111-1111-1111-111111111111';
const signer=()=>({provider:'1claw',agentId,keyAddress:'0x1111111111111111111111111111111111111111',keyRef:`agents/${agentId}/chains/ethereum/private_key`});
test('I_Mortal exact public signer records retain compatible validation',()=>{
 assert.equal(validDelegatedSigner(signer()),true);assert.equal(validDelegatedSigner(Object.assign(Object.create(null),signer())),true);
});
test('I_Mortal signer metadata getters never execute',()=>{
 let touched=0;for(const name of Object.keys(signer())){const value=signer();Object.defineProperty(value,name,{enumerable:true,get(){touched++;throw Error('UNEXPECTED_ACCESSOR');}});assert.equal(validDelegatedSigner(value),false);}assert.equal(touched,0);
});
test('I_Mortal signer metadata proxy traps never execute in validation',()=>{
 let touched=0;const value=new Proxy(signer(),{get(){touched++;throw Error();},getPrototypeOf(){touched++;throw Error();},ownKeys(){touched++;throw Error();}});assert.equal(validDelegatedSigner(value),false);assert.equal(touched,0);
});
test('I_Mortal signer metadata rejects hidden inherited missing and extra fields',()=>{
 const hidden=signer();Object.defineProperty(hidden,'provider',{value:'1claw',enumerable:false});
 const missing=signer();delete missing.keyRef;
 for(const value of [hidden,missing,Object.create(signer()),{...signer(),extra:true},{...signer(),[Symbol('extra')]:true},[]])assert.equal(validDelegatedSigner(value),false);
});
test('I_Mortal signer validation does not coerce active field values',()=>{
 let touched=0;for(const name of Object.keys(signer())){const value=signer();value[name]={toString(){touched++;throw Error();}};assert.equal(validDelegatedSigner(value),false);}assert.equal(touched,0);
});
test('I_Mortal signer validation preserves zero-address wrong-provider and reference denial',()=>{
 for(const change of [{provider:'other'},{keyAddress:'0x0000000000000000000000000000000000000000'},{keyAddress:'not-an-address'},{agentId:'bad'},{keyRef:'other-public-reference'},{keyRef:'x'.repeat(161)}])assert.equal(validDelegatedSigner({...signer(),...change}),false);
});
const identity=Object.freeze({accountId:'public-account',agentId:'public-agent',ownerDeviceId:'public-device',sessionId:'public-session'});
async function fixture(t){
 const directory=mkdtempSync(join(tmpdir(),'imortal-public-signer-status-'));let current=identity,secretCalls=0;
 const host={authenticateCaller:async()=>current,verifiedOwner:async()=>({hardwareVerified:true,walletOwner:true}),credentialEncryptionKey:async()=>{secretCalls++;throw Error('UNEXPECTED_PRIVATE_PORT');},confirmCredentialBinding:async()=>{throw Error('UNEXPECTED_ENROLLMENT');}};
 const service=new TradingConnectionService({path:join(directory,'public-fixture.db'),ownerDeviceId:identity.ownerDeviceId,nativeHost:host});
 t.after(async()=>{await service.close();assert.equal(secretCalls,0);assert.ok(directory.startsWith(join(tmpdir(),'imortal-public-signer-status-')));rmSync(directory,{recursive:true,force:true});});
 return {service,host,setCaller:value=>{current=value;}};
}
test('I_Mortal actual status recognizes only public signer metadata',async t=>{
 const f=await fixture(t);f.host.resolveConnectedTradingSigner=async caller=>{assert.equal(Object.isFrozen(caller),true);return signer();};
 const result=await f.service.bankrStatus('public-session');assert.equal(result.oneclawConnected,true);assert.equal(result.ownerKeyUseAllowed,false);assert.deepEqual(result.connections,[]);assert.equal(result.keyRef,undefined);assert.equal(result.keyAddress,undefined);
});
test('I_Mortal actual status refuses active signer fields without executing them',async t=>{
 const f=await fixture(t);let touched=0;f.host.resolveConnectedTradingSigner=async()=>({get provider(){touched++;return '1claw';}});
 const result=await f.service.bankrStatus('public-session');assert.equal(result.oneclawConnected,false);assert.equal(touched,0);
});
test('I_Mortal revocation during signer lookup withholds status',async t=>{
 const f=await fixture(t);f.host.resolveConnectedTradingSigner=async()=>{f.setCaller(null);return signer();};
 await assert.rejects(f.service.bankrStatus('public-session'),/^Error: AUTHENTICATED_NATIVE_SESSION_REQUIRED$/);
});
test('I_Mortal agent change during signer lookup withholds status',async t=>{
 const f=await fixture(t);f.host.resolveConnectedTradingSigner=async()=>{f.setCaller({...identity,agentId:'other-public-agent'});return signer();};
 await assert.rejects(f.service.bankrStatus('public-session'),/^Error: AUTHENTICATED_NATIVE_SESSION_REQUIRED$/);
});
test('I_Mortal status collection must finish under the same current session',async t=>{
 const f=await fixture(t);f.host.resolveConnectedTradingSigner=async()=>signer();
 // Trusted test seam isolates the post-status checkpoint without creating grants.
 f.service.status=async()=>{f.setCaller(null);return [];};
 await assert.rejects(f.service.bankrStatus('public-session'),/^Error: AUTHENTICATED_NATIVE_SESSION_REQUIRED$/);
});
