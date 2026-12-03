// I_Mortal public data only; no signing or private-key operations.
import test from 'node:test';
import assert from 'node:assert/strict';
import {Transaction} from 'ethers';
import {normalizeEvmEnvelope,verifyEvmSignedEnvelope,snapshotEvmSignOnlyReply} from '../src/I_Mortal-evm-signing-envelope.mjs';
const valid=()=>({type:2,chainId:'1',to:'0x1111111111111111111111111111111111111111',value:'0',data:'0x',nonce:0,gasLimit:'21000',maxFeePerGas:'2',maxPriorityFeePerGas:'1'});
const denied=value=>assert.throws(()=>normalizeEvmEnvelope(value),{message:'INVALID_SIGNING_ENVELOPE'});
test('valid public envelope is frozen and detached',()=>{const input=valid(),out=normalizeEvmEnvelope(input);input.value='9';assert.equal(out.value,'0');assert.ok(Object.isFrozen(out));});
test('getter rejected without invocation',()=>{let calls=0;const input=valid();Object.defineProperty(input,'to',{get(){calls++;throw Error();},enumerable:true});denied(input);assert.equal(calls,0);});
test('proxy rejected without traps',()=>{let calls=0;const input=new Proxy(valid(),{get(){calls++;throw Error();},ownKeys(){calls++;throw Error();},getPrototypeOf(){calls++;throw Error();}});denied(input);assert.equal(calls,0);});
test('unknown hidden and symbol fields rejected',()=>{for(const key of ['extra',Symbol('extra')]){const input=valid();Object.defineProperty(input,key,{value:undefined});denied(input);}});
test('hidden required field rejected',()=>{const input=valid();Object.defineProperty(input,'to',{value:input.to,enumerable:false});denied(input);});
test('custom prototype and coercion rejected without hooks',()=>{let calls=0;const input=valid();input.value={toString(){calls++;return '1';}};denied(input);denied(Object.assign(Object.create({}),valid()));assert.equal(calls,0);});
test('noncanonical decimal and hex suffixes rejected',()=>{for(const [key,value] of [['value','1\n'],['value','01'],['chainId','1 '],['data','0x00\n'],['to',valid().to+'\n']])denied({...valid(),[key]:value});});
test('uint256 overflow rejected and maximum accepted',()=>{const max=(1n<<256n)-1n;assert.equal(normalizeEvmEnvelope({...valid(),value:String(max)}).value,String(max));denied({...valid(),value:String(max+1n)});});
test('invalid nonce and fee relationship rejected',()=>{for(const nonce of [-0,-1,0.5,Number.MAX_SAFE_INTEGER+1])denied({...valid(),nonce});denied({...valid(),maxPriorityFeePerGas:'3'});});
test('missing fields and undefined values rejected',()=>{const input=valid();delete input.to;denied(input);denied({...valid(),value:undefined});});

test('signed provider objects rejected without hooks',()=>{let calls=0;const raw=new Proxy({}, {get(){calls++;throw Error();},ownKeys(){calls++;throw Error();},getPrototypeOf(){calls++;throw Error();}});assert.equal(verifyEvmSignedEnvelope(valid(),raw,valid().to),false);assert.equal(calls,0);});
test('signer identity objects rejected without coercion',()=>{let calls=0;const signer={toString(){calls++;return valid().to;}};assert.equal(verifyEvmSignedEnvelope(valid(),'0x02',signer),false);assert.equal(calls,0);});
test('oversized or malformed serialized results denied',()=>{for(const raw of ['0x','0x0','0x02\n','0xzz','0x'+'00'.repeat(131073)])assert.equal(verifyEvmSignedEnvelope(valid(),raw,valid().to),false);});
test('invalid serialized bytes return false without accepting a transaction',()=>{assert.equal(verifyEvmSignedEnvelope(valid(),'0x02',valid().to),false);});

// PUBLIC r/s recovery fixture only: no enrolled signer, keypair, private scalar,
// secret nonce or signing API. Does not establish custody/threshold acceptance.
function publicEnvelopeFixture(plan=valid()){
 const tx=Transaction.from({...plan,signature:{r:'0x'+'0'.repeat(63)+'1',s:'0x'+'0'.repeat(63)+'1',yParity:0}});
 return {raw:tx.serialized,sender:tx.from};
}
test('public serialized envelope verifies exact fields',()=>{const f=publicEnvelopeFixture();assert.equal(verifyEvmSignedEnvelope(valid(),f.raw,f.sender),true);});
test('each authorized transaction field substitution rejected',()=>{const f=publicEnvelopeFixture();for(const [key,value] of [['chainId','2'],['to','0x2222222222222222222222222222222222222222'],['value','1'],['data','0x00'],['nonce',1],['gasLimit','22000'],['maxFeePerGas','3'],['maxPriorityFeePerGas','2']])assert.equal(verifyEvmSignedEnvelope({...valid(),[key]:value},f.raw,f.sender),false);});
test('wrong public signer and unsigned envelope rejected',()=>{const f=publicEnvelopeFixture();assert.equal(verifyEvmSignedEnvelope(valid(),f.raw,'0x2222222222222222222222222222222222222222'),false);assert.equal(verifyEvmSignedEnvelope(valid(),Transaction.from(valid()).unsignedSerialized,valid().to),false);});
test('maximum allowed calldata remains verifiable',()=>{const plan={...valid(),data:'0x'+'00'.repeat(65536)};const f=publicEnvelopeFixture(plan);assert.equal(verifyEvmSignedEnvelope(plan,f.raw,f.sender),true);denied({...plan,data:plan.data+'00'});});

test('non-ASCII and control hex characters rejected',()=>{for(const data of ['0x００','0x0g','0x00\r','0x00\u0000'])denied({...valid(),data});});
test('bounded scanner preserves mixed-case hex digits',()=>{assert.equal(normalizeEvmEnvelope({...valid(),data:'0xAaFf09'}).data,'0xaaff09');});

const reply=()=>({status:'sign_only',keyRef:'public-key-reference',keyFingerprint:'1'.repeat(64),signed_tx:'0x02',tx_hash:'0x'+'1'.repeat(64)});
const denyReply=value=>assert.throws(()=>snapshotEvmSignOnlyReply(value),{message:'INVALID_SIGNING_REPLY'});
test('public reply snapshot is frozen and detached, not authorization',()=>{const input=reply(),copy=snapshotEvmSignOnlyReply(input);input.signed_tx='0x03';assert.equal(copy.signed_tx,'0x02');assert.ok(Object.isFrozen(copy));});
test('reply getters rejected with zero getter calls',()=>{let calls=0;const input=reply();Object.defineProperty(input,'signed_tx',{get(){calls++;throw Error();},enumerable:true});denyReply(input);assert.equal(calls,0);});
test('reply proxies rejected with zero traps',()=>{let calls=0;denyReply(new Proxy(reply(),{ownKeys(){calls++;throw Error();},getPrototypeOf(){calls++;throw Error();},get(){calls++;throw Error();}}));assert.equal(calls,0);});
test('reply unknown hidden and missing fields rejected',()=>{denyReply({...reply(),extra:'public'});const hidden=reply();Object.defineProperty(hidden,'extra',{value:'public'});denyReply(hidden);const missing=reply();delete missing.tx_hash;denyReply(missing);});
test('reply malformed status identities and hashes rejected',()=>{for(const [key,value] of [['status','broadcast'],['keyRef','bad ref'],['keyFingerprint','0'.repeat(64)],['keyFingerprint','1'.repeat(64)+'\n'],['tx_hash','0x'+'1'.repeat(64)+'\n'],['tx_hash',{}]])denyReply({...reply(),[key]:value});});
test('reply serialized payload bounded before parsing',()=>{for(const raw of ['0x','0x0','0x'+'00'.repeat(131073)])denyReply({...reply(),signed_tx:raw});});
