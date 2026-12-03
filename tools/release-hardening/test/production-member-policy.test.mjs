// I_Mortal public path fixtures; no build/transform, keys or provider execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {assertProductionMemberName} from '../production-member-policy.mjs';
const vectors=JSON.parse(await readFile(new URL('../production-member-vectors.json',import.meta.url),'utf8'));
test('public runtime and testnet icon names remain allowed',()=>{for(const name of vectors.allowed)assertProductionMemberName(name);});
test('diagnostic fixtures and test binaries are rejected',()=>{for(const name of vectors.diagnostic)assert.throws(()=>assertProductionMemberName(name),/^Error: DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE$/);});
test('ambiguous and compatibility-normalized paths are rejected',()=>{for(const name of vectors.invalid)assert.throws(()=>assertProductionMemberName(name),/^Error: PRODUCTION_MEMBER_PATH_REQUIRED$/);});
test('caller objects are rejected without coercion',()=>{let touched=0;const value=new Proxy({},{get(){touched++;throw Error();}});assert.throws(()=>assertProductionMemberName(value),/^Error: PRODUCTION_MEMBER_PATH_REQUIRED$/);assert.equal(touched,0);});
test('web builder applies member policy before copying or transforming',async()=>{const source=await readFile(new URL('../harden-web.mjs',import.meta.url),'utf8');assert.ok(source.includes('assertProductionMemberName(rel);'));assert.ok(source.indexOf('assertProductionMemberName(rel);')<source.indexOf('if(stat.isDirectory())'));});

import {assertNoDiagnosticAssetContent,assertNoDiagnosticContent} from '../production-member-policy.mjs';
import {assertNoEmbeddedPrivateMaterial} from '../embedded-private-material.mjs';
test('escaped operator JSON markers are denied',()=>{
 for(const marker of ['OPERATOR_ORIGIN_BINDING_INVALID','imortal-operator-instruction-origin-requirements-v1','I_Mortal operator instruction origin acceptance']){
  const escaped=Array.from(marker,char=>String.fromCharCode(92)+'u'+char.charCodeAt(0).toString(16).padStart(4,'0')).join('');
  for(const prefix of ['', '\uFEFF']){
   assert.throws(()=>assertNoDiagnosticContent(Buffer.from(prefix+'{"value":"'+escaped+'"}')), /^Error: DIAGNOSTIC_CONTENT_IN_PRODUCTION_RELEASE$/);
  }
 }
 assertNoDiagnosticContent(Buffer.from(String.raw`{"value":"\u0061"}`));
});
const contentVectors=JSON.parse(await readFile(new URL('../diagnostic-content-vectors.json',import.meta.url),'utf8'));
test('completed conversation fixture marker spanning asset chunks is rejected',()=>{
 const marker=Buffer.from('"state":"completed","message":"Public fixture reply"','utf16le');
 const chunk=4*1024*1024;
 const raw=Buffer.alloc(chunk+marker.length);
 marker.copy(raw,chunk-7);
 assert.throws(()=>assertNoDiagnosticAssetContent(raw),/^Error: DIAGNOSTIC_CONTENT_IN_PRODUCTION_RELEASE$/);
});
test('renamed diagnostic markers reject in UTF8 and UTF16 before material parsing',()=>{for(const marker of contentVectors.markers){const le=Buffer.from(marker,'utf16le'),be=Buffer.from(le);be.swap16();for(const raw of [Buffer.from(marker),le,be]){assert.throws(()=>assertNoDiagnosticContent(raw),/^Error: DIAGNOSTIC_CONTENT_IN_PRODUCTION_RELEASE$/);assert.throws(()=>assertNoEmbeddedPrivateMaterial(raw),/^Error: DIAGNOSTIC_CONTENT_IN_PRODUCTION_RELEASE$/);}}});
test('ordinary public content remains accepted',()=>{for(const text of contentVectors.ordinary)assertNoEmbeddedPrivateMaterial(Buffer.from(text));});
test('diagnostic byte guard rejects objects without hooks',()=>{let hooks=0;const value=new Proxy({}, {get(){hooks++;throw Error('HOOK');}});assert.throws(()=>assertNoDiagnosticContent(value),/^Error: BOUNDED_DIAGNOSTIC_CONTENT_REQUIRED$/);assert.equal(hooks,0);});

test('Unicode path limit counts UTF-8 bytes',()=>{
 const prefix=(String.fromCodePoint(0x00e9).repeat(63)+'a/').repeat(32);
 assertProductionMemberName(prefix.slice(0,-1)+'b');
 assert.throws(()=>assertProductionMemberName(prefix+'b'),/^Error: PRODUCTION_MEMBER_PATH_REQUIRED$/);
 const expanded='assets/'+String.fromCodePoint(0xfdfa).repeat(300)+'.js';
 assert.ok(Buffer.byteLength(expanded,'utf8')<4096);
 assert.throws(()=>assertProductionMemberName(expanded),/^Error: PRODUCTION_MEMBER_PATH_REQUIRED$/);
});

test('web packager checks private directory names and case collisions before stat or copy',async()=>{
 const source=await readFile(new URL('../harden-web.mjs',import.meta.url),'utf8');
 const start=source.indexOf('assertProductionMemberName(rel);');
 const stat=source.indexOf('await lstat(input,',start);
 assert.ok(start>=0&&stat>start);
 const checks=source.slice(start,stat);
 assert.ok(checks.includes('appsettings|secrets|credentials'));
 assert.ok(checks.includes('seenPaths.has(portablePath)'));
 assert.ok(checks.includes('rel.toLowerCase()'));
});
