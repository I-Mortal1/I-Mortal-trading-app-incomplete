// I_Mortal source/static artifact regression tests; no product execution/build.
import test from 'node:test';
import assert from 'node:assert/strict';
import {normalizeReceiverMetadataSyntax as normalize} from '../receiver-metadata-syntax.mjs';
import {auditReceiverModule} from '../build-model-receiver.mjs';

test('I_Mortal fixed metadata literal access preserves direct syntax',()=>{
 assert.equal(normalize('process["platform"];process["arch"];process["getuid"]();'),
  'process.platform;process.arch;process.getuid();');
});
test('I_Mortal unknown and dynamic process properties are never normalized',()=>{
 for(const source of ['process["env"];','process[name];','process["ex"+"ecPath"];'])assert.equal(normalize(source),source);
});
test('I_Mortal strings and unrelated objects retain their bytes',()=>{
 for(const source of ['const text="process[\'platform\']";','other["platform"];'])assert.equal(normalize(source),source);
});
test('I_Mortal metadata normalization is idempotent',()=>{
 const source='process["getuid"]();process.platform;';assert.equal(normalize(normalize(source)),normalize(source));
});
test('I_Mortal malformed source cannot produce a repaired artifact',()=>{
 assert.throws(()=>normalize('process['));assert.throws(()=>normalize(null));
});

test('I_Mortal preflight metadata syntax remains admissible without process authority',()=>{
 const name='components/local-trading-agent/src/private-store-parent-preflight.mjs';
 assert.doesNotThrow(()=>auditReceiverModule(normalize('if(process["platform"]!=="win32")process["getuid"]();'),name));
 for(const source of ['process["env"];','process[name];','process["execPath"];'])
  assert.throws(()=>auditReceiverModule(normalize(source),name));
});
