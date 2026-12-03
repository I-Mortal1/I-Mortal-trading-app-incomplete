import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {syncBuiltinESMExports} from 'node:module';
import {recognizedSecretText,recognizedSolanaKeypair} from '../src/recognized-secret-text.mjs';
import {publicToolData} from '../src/llm-auth-boundary.mjs';

// Public malformed shape markers only; no usable private key or signing fixture.
const seq=body=>Buffer.from([0x30,body.length,...body]);
const oct=Array(40).fill(0x55);
const pkcs8=seq([2,1,0,0x30,3,6,1,0,4,oct.length,...oct]);
const sec1=seq([2,1,1,4,oct.length,...oct]);
const encrypted=seq([0x30,3,6,1,0,4,oct.length,...oct]);
const publicSpki=seq([0x30,3,6,1,0,3,oct.length+1,0,...oct]);
test('secret classification never imports or derives a private/public crypto key',()=>{
 const originalPrivate=crypto.createPrivateKey,originalPublic=crypto.createPublicKey;let calls=0;
 try{
  crypto.createPrivateKey=crypto.createPublicKey=()=>{calls++;throw Error('FORBIDDEN_KEY_IMPORT');};syncBuiltinESMExports();
  for(const raw of [pkcs8,sec1,encrypted])for(const text of [raw.toString('hex'),raw.toString('base64')])assert.equal(recognizedSecretText(text),true);
  assert.equal(recognizedSolanaKeypair(Array(64).fill(0)),true);
  assert.equal(calls,0);
 }finally{crypto.createPrivateKey=originalPrivate;crypto.createPublicKey=originalPublic;syncBuiltinESMExports();}
});
test('public SPKI-like data and fingerprints stay usable',()=>{
 for(const text of [publicSpki.toString('base64'),'a'.repeat(64),Buffer.from('b'.repeat(64)).toString('base64')])assert.equal(recognizedSecretText(text),false);
 assert.equal(publicToolData({fingerprint:'a'.repeat(64)}).fingerprint,'a'.repeat(64));
});
test('ambiguous 64-byte key-shaped arrays and encoded blobs are denied',()=>{
 const bytes=Array.from({length:64},(_,i)=>i);
 assert.equal(recognizedSolanaKeypair(bytes),true);
 assert.equal(recognizedSecretText(JSON.stringify(bytes)),true);
 assert.equal(recognizedSecretText(Buffer.from(bytes).toString('base64')),true);
 assert.throws(()=>publicToolData({content:JSON.stringify(bytes)}),/CHAT_DATA_UNAVAILABLE/);
});
test('array proxies and accessors are not executed by classification',()=>{
 let calls=0;const array=Array(64).fill(0);Object.defineProperty(array,'0',{get(){calls++;throw Error('getter');}});
 assert.equal(recognizedSolanaKeypair(array),false);
 const proxy=new Proxy(Array(64).fill(0),{get(){calls++;throw Error('trap');},getPrototypeOf(){calls++;throw Error('trap');},ownKeys(){calls++;throw Error('trap');}});
 assert.equal(recognizedSolanaKeypair(proxy),false);assert.equal(calls,0);
});
test('private-like nested encodings are rejected before model data delivery',()=>{
 const encoded=Buffer.from(pkcs8.toString('base64')).toString('base64');
 assert.equal(recognizedSecretText(encoded),true);
 assert.throws(()=>publicToolData({message:encoded}),/CHAT_DATA_UNAVAILABLE/);
});
