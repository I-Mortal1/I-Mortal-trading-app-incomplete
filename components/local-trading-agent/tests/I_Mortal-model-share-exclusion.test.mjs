import test from 'node:test';
import assert from 'node:assert/strict';
import {publicToolData} from '../src/llm-auth-boundary.mjs';
const fields=['encryptedKey','wrappedKey','sealedKey','keyBlob','privateKeyBlob','keyBackup','keyCiphertext','encryptedKeyBlob','wrappedKeyBlob','keyMaterial','secretShareBytes','keyShare','thresholdShare','secretShare','shareFragment','keyFragment','secretFragment','privateScalar','partialSignature','signatureShare','secretNonce','signingNonce','noncePair','presignature','presignatureSecret','dkgRoundPackage','deviceKeyExport','registrationKeyBackup','ownerKeyCiphertext'];
for(const platform of ['windows','linux','android','ios','macos','browser']){
 test(`I_Mortal ${platform} shared model boundary excludes signing material before property access`,()=>{
  let reads=0;const data={available:true,publicKey:'public-reference',keyFingerprint:'public-fingerprint',signature:'public-final-signature',policyDigest:'public-policy-digest'};
  for(const field of fields)for(const name of [field,field.replace(/[A-Z]/g,x=>'_'+x.toLowerCase())])Object.defineProperty(data,name,{enumerable:true,configurable:true,get(){reads++;throw Error('MUST_NOT_READ');}});
  for(const field of fields.slice(11,26))Object.defineProperty(data,'provider'+field,{enumerable:true,get(){reads++;throw Error('MUST_NOT_READ');}});
  assert.deepEqual(JSON.parse(JSON.stringify(publicToolData({result:data}))),{result:{available:true,publicKey:'public-reference',keyFingerprint:'public-fingerprint',signature:'public-final-signature',policyDigest:'public-policy-digest'}});
  assert.equal(reads,0);
 });
 test(`I_Mortal ${platform} shared model boundary removes nested public canaries under private fields`,()=>{
  const data={price:12,network:'public-network'};for(const field of fields)data[field]='PUBLIC_TEST_CANARY';
  assert.deepEqual(JSON.parse(JSON.stringify(publicToolData([data]))),[{price:12,network:'public-network'}]);
 });
}
