// I_Mortal denial-only tests: no credential fetch, key generation or signing.
import test from 'node:test';
import assert from 'node:assert/strict';
import {TeeManualEvmSignOnly} from '../src/manual-tee-signer.mjs';
import {OneClawEvmSignOnly} from '../src/oneclaw-evm-signer.mjs';
import {requireAcceptedTreasuryJitSigning} from '../src/treasury-jit-signing.mjs';
const denied=/^Error: TEE_PROTECTED_EXECUTION_REQUIRED$/;
const address='0x1111111111111111111111111111111111111111',agentId='11111111-1111-1111-1111-111111111111';
function fixture(live=true){
 let calls=0,touched=0;const never=()=>{calls++;throw Error('UNEXPECTED_SIGNING_PORT');};
 const host={liveExecutionEnabled:live,treasuryJitAccepted:true,verifyOneClawSigningProtection:never};
 Object.defineProperty(host,'ownerPrivateKey',{get(){touched++;throw Error('UNEXPECTED_PRIVATE_PROPERTY');}});
 const journal={reserve:never,read:never,transition:never};
 const manual=new TeeManualEvmSignOnly({configuration:{provider:'imortal-tee-hsm',purpose:'manual-wallet',keyRef:'projects/public-fixture/locations/us-central1/keyRings/public-ring/cryptoKeys/public-key/cryptoKeyVersions/1',keyFingerprint:'a'.repeat(64),accountId:'public-account',ownerDeviceId:'public-device',chainId:1,signerAddress:address},nativeHost:host,nativeWallet:{verifyManualSignerBinding:never,signManualTransaction:never},journal,resolveAuthorization:never});
 const agent=new OneClawEvmSignOnly({configuration:{agentId,signerAddress:address,chainId:1,signingKeyPath:`agents/${agentId}/chains/ethereum/private_key`,accountId:'public-account',ownerDeviceId:'public-device'},nativeHost:host,journal,resolveAgentCredential:never,resolveAuthorization:never,fetchImpl:never});
 return {manual,agent,host,get calls(){return calls;},get touched(){return touched;}};
}
test('I_Mortal no caller flag or supplied lease can promote unaccepted treasury signing',()=>{
 assert.throws(()=>requireAcceptedTreasuryJitSigning({accepted:true,path:'treasury/public-account/manual/1/key',lease:'public-fixture'}),denied);
});
test('I_Mortal treasury acceptance guard does not inspect active caller data',()=>{
 let touched=0;assert.throws(()=>requireAcceptedTreasuryJitSigning(new Proxy({},{get(){touched++;throw Error();},ownKeys(){touched++;throw Error();}})),denied);assert.equal(touched,0);
});
test('I_Mortal every manual action denies before private properties or signer ports',async()=>{
 const f=fixture();for(const action of ['swap','sell','send','buy'])await assert.rejects(f.manual.sign({purpose:'manual-wallet',action}),denied);assert.equal(f.calls,0);assert.equal(f.touched,0);
});
test('I_Mortal legacy agent flow denies before credentials tokens or HTTP dispatch',async()=>{
 const f=fixture();await assert.rejects(f.agent.sign({purpose:'agent-trade'}),denied);assert.equal(f.calls,0);assert.equal(f.touched,0);
});
test('I_Mortal manual disabled host cannot bypass public JIT admission',async()=>{
 const f=fixture(false);await assert.rejects(f.manual.sign({purpose:'manual-wallet',action:'send'}),denied);assert.equal(f.calls,0);assert.equal(f.touched,0);
});
test('I_Mortal agent disabled host cannot bypass public JIT admission',async()=>{
 const f=fixture(false);await assert.rejects(f.agent.sign({purpose:'agent-trade'}),denied);assert.equal(f.calls,0);assert.equal(f.touched,0);
});
test('I_Mortal manual role cannot invoke agent signing',async()=>{
 const f=fixture();await assert.rejects(f.agent.sign({purpose:'manual-wallet'}),denied);assert.equal(f.calls,0);
});
test('I_Mortal agent role cannot invoke manual signing',async()=>{
 const f=fixture();await assert.rejects(f.manual.sign({purpose:'agent-trade',action:'send'}),denied);assert.equal(f.calls,0);
});

test('I_Mortal both public signers deny before argument proxy traps',async()=>{
 const f=fixture();let reads=0;const input=new Proxy({}, {get(){reads++;throw Error('PUBLIC_INPUT_TRAP');},ownKeys(){reads++;throw Error('PUBLIC_KEYS_TRAP');}});
 await assert.rejects(f.manual.sign(input),denied);await assert.rejects(f.agent.sign(input),denied);assert.equal(reads,0);assert.equal(f.calls,0);
});
test('I_Mortal both public signers deny before request accessors',async()=>{
 const f=fixture();let reads=0;const input={get purpose(){reads++;throw Error('PUBLIC_GETTER_TRAP');}};
 await assert.rejects(f.manual.sign(input),denied);await assert.rejects(f.agent.sign(input),denied);assert.equal(reads,0);
});
test('I_Mortal both public signers deny before live host getter or missing-input parsing',async()=>{
 const f=fixture();let reads=0;Object.defineProperty(f.host,'liveExecutionEnabled',{get(){reads++;throw Error('PUBLIC_HOST_TRAP');}});
 await assert.rejects(f.manual.sign(),denied);await assert.rejects(f.agent.sign(),denied);assert.equal(reads,0);assert.equal(f.calls,0);
});
