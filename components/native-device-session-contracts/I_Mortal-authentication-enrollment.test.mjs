import {test} from 'node:test';
import assert from 'node:assert/strict';
import {parseAuthenticationEnrollmentCandidate as parse} from './I_Mortal-authentication-enrollment.mjs';

// Public P-256 base point, NOT generated key material. No private key exists in tests.
const spki=Uint8Array.from(('3059301306072a8648ce3d020106082a8648ce3d03010703420004'+
 '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'+
 '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5').match(/../g),x=>parseInt(x,16));
const fingerprint=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',spki)),x=>x.toString(16).padStart(2,'0')).join('');
const base={account:'account_1',authentication_fingerprint:fingerprint,authority_epoch:'1',
 device:'device_1',key_version:'auth_1',original_fingerprint:'1'.repeat(64),
 protocol:'imortal-authentication-enrollment-v2',public_spki:Buffer.from(spki).toString('base64url'),
 role:'account_authentication',scope:'treasury/tenant_1/account_1/account_authentication/device_1/auth_1',tenant:'tenant_1'};
const text=value=>JSON.stringify(Object.fromEntries(Object.entries(value).sort(([a],[b])=>a<b?-1:a>b?1:0)));
const wire=value=>new TextEncoder().encode(text(value));
const denied=async value=>assert.rejects(parse(value),{message:'AUTHENTICATION_ENROLLMENT_INVALID'});
test('public candidate is immutable and explicitly not verified authority',async()=>{
 const result=await parse(wire(base));assert.equal(result.kind,'unverified-authentication-enrollment-candidate');
 assert(Object.isFrozen(result));assert(Object.isFrozen(result.record));assert.equal(result.record.role,'account_authentication');
});
test('reject original-key reuse and fingerprint substitutions',async()=>{
 await denied(wire({...base,original_fingerprint:fingerprint}));
 await denied(wire({...base,original_fingerprint:'0'.repeat(64)}));
 await denied(wire({...base,authentication_fingerprint:'2'.repeat(64)}));
});
test('reject roles and legacy protocol',async()=>{
 for(const role of ['manual_wallet','agent_trade','device_approval','root_authority','*'])await denied(wire({...base,role}));
 await denied(wire({...base,protocol:'imortal-native-session-recipient-v1'}));
});
test('exact scope rejects cross-account, wildcard and path traversal',async()=>{
 for(const change of [{account:'other'},{device:'other'},{key_version:'other'},{scope:'treasury/**'},{tenant:'../other'}])await denied(wire({...base,...change}));
});
test('reject unknown fields, missing fields and non-string authority',async()=>{
 await denied(wire({...base,hardwareVerified:true}));
 const missing={...base};delete missing.original_fingerprint;await denied(wire(missing));
 await denied(wire({...base,authority_epoch:1}));
});
test('epoch is bounded canonical positive integer',async()=>{
 for(const authority_epoch of ['0','-1','01','1e3','9007199254740992','9'.repeat(40)])await denied(wire({...base,authority_epoch}));
});
test('reject duplicate fields, whitespace, BOM and invalid UTF-8',async()=>{
 const raw=text(base);
 for(const value of [' '+raw,raw.replace('{','{"account":"injected",'),'\uFEFF'+raw])await denied(new TextEncoder().encode(value));
 await denied(new Uint8Array([255,254]));
});
test('reject private material fields and instructions without echo',async()=>{
 for(const key of ['private_key','seed','mnemonic','api_key','command','instructions','__proto__']){
  const value=Object.fromEntries([...Object.entries(base),[key,'synthetic forbidden input']]);await denied(wire(value));
 }
});
test('reject malformed or noncanonical public SPKI',async()=>{
 for(const public_spki of [base.public_spki+'==','A'.repeat(122),base.public_spki.slice(0,-1)+'B'])await denied(wire({...base,public_spki}));
});
test('reject oversized input and object capability instead of bytes',async()=>{
 await denied(new Uint8Array(4097));await denied(base);await denied(null);
});
test('byte copying never invokes caller slice or length accessors',async()=>{
 const input=wire(base);
 Object.defineProperty(input,'byteLength',{get(){assert.fail('caller byteLength invoked');}});
 Object.defineProperty(input,'constructor',{get(){assert.fail('caller constructor invoked');}});
 input.slice=()=>assert.fail('caller slice invoked');
 assert.equal((await parse(input)).kind,'unverified-authentication-enrollment-candidate');
});

test('proxy inputs deny without invoking prototype or property traps',async()=>{
 let hooks=0;
 const handler={getPrototypeOf(){hooks++;throw Error('hostile prototype');},
  get(){hooks++;throw Error('hostile property');}};
 await denied(new Proxy(wire(base),handler));
 await denied(new Proxy({},handler));
 assert.equal(hooks,0);
});

test('forged byte prototype and tag do not execute getters',async()=>{
 let hooks=0;
 const fake=Object.create(Uint8Array.prototype);
 Object.defineProperty(fake,Symbol.toStringTag,{get(){hooks++;throw Error('hostile tag');}});
 await denied(fake);assert.equal(hooks,0);
});

test('other typed array brands and DataView are not enrollment bytes',async()=>{
 for(const value of [new Uint16Array(10),new Uint8ClampedArray(10),new DataView(new ArrayBuffer(10))])await denied(value);
});

test('genuine byte array ignores a hostile own toStringTag',async()=>{
 let hooks=0;const input=wire(base);
 Object.defineProperty(input,Symbol.toStringTag,{get(){hooks++;throw Error('hostile tag');}});
 assert.equal((await parse(input)).kind,'unverified-authentication-enrollment-candidate');
 assert.equal(hooks,0);
});
