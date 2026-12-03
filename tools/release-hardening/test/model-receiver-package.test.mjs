// Operator-only adversarial package checks; no production/runtime acceptance.
import test,{before,after} from 'node:test';import assert from 'node:assert/strict';
import {mkdtemp,mkdir,cp,writeFile,readFile,rm,symlink,link,open,realpath} from 'node:fs/promises';
import {dirname,join} from 'node:path';
import {tmpdir} from 'node:os';import {fileURLToPath} from 'node:url';import {createHash} from 'node:crypto';
import {auditReceiverModule,buildModelReceiver,CHANNEL_SOURCE,RECEIVER_SOURCES,snapshot} from '../build-model-receiver.mjs';
import {verifyModelReceiver} from '../verify-model-receiver.mjs';
const root=fileURLToPath(new URL('../../..',import.meta.url));let temporary,base,pin,channelBase,channelPin;
const sha=raw=>createHash('sha256').update(raw).digest('hex');
async function syntheticComponent(folder,channel){
 const target=process.platform==='win32'?'windows':'linux';
 const sources=Object.create(null),files=Object.create(null);
 const native='components/local-trading-agent/native/bin/windows-private-store.node';
 const paths=[...RECEIVER_SOURCES,...(channel?[CHANNEL_SOURCE]:[]),
  ...(target==='windows'?[native,native+'.json']:[])];
 for(const name of [...paths,'service.mjs','package.json']){
  const raw=Buffer.from('Public inventory fixture. This file must never be executed.');
  const path=join(folder,'component',name);
  await mkdir(dirname(path),{recursive:true});
  await writeFile(path,raw,{flag:'wx'});
  files[name]={size:raw.length,sha256:sha(raw)};
  if(paths.includes(name))sources[name]=sha(raw);
 }
 const exports=['ModelCompletionLedger','createBankrModelBroker','createModelCompletionReceiver',
  ...(channel?['serveModelReceiverChannel']:[])];
 const builtins=['node:crypto','node:fs','node:module','node:path','node:sqlite','node:url',
  'node:util','node:perf_hooks',...(channel?['node:stream','node:events']:[])].sort();
 const raw=JSON.stringify({protocol:channel?'imortal-model-receiver-component-v2':'imortal-model-receiver-component-v1',
  target,entry:'service.mjs',exports,files,sources,builtins,tools:{acorn:'8.15.0',obfuscator:'5.9.0'},
  node_runtime_packaged:false,operating_system_packaged:false,release_approved:false,production_ready:false,
  live_signing_enabled:false,loaded_code_attestation_established:false,all_five_platforms_accepted:false});
 await writeFile(join(folder,'manifest.json'),raw,{flag:'wx'});
 return sha(raw);
}
before(async()=>{
 temporary=await mkdtemp(join(tmpdir(),'imortal-model-package-tests-'));
 base=join(temporary,'base');pin=await syntheticComponent(base,false);
 channelBase=join(temporary,'channel');channelPin=await syntheticComponent(channelBase,true);
});
after(async()=>{if(temporary)await rm(temporary,{recursive:true,force:true});});
async function copy(name){const path=join(temporary,name);await cp(base,path,{recursive:true});return path;}
test('exact component verifies without code execution or production approval',async()=>{const result=await verifyModelReceiver({folder:base,manifestSha256:pin});assert.ok(result.files_verified>=17);assert.equal(result.production_ready,false);assert.equal(result.loaded_code_attestation_established,false);});
test('missing or incorrect pins and malformed manifests fail without exposing input',async()=>{for(const manifestSha256 of [undefined,'0'.repeat(64)])await assert.rejects(verifyModelReceiver({folder:base,manifestSha256}));const folder=await copy('invalid-json'),raw='SYNTHETIC_PRIVATE_MARKER';await writeFile(join(folder,'manifest.json'),raw);await assert.rejects(verifyModelReceiver({folder,manifestSha256:sha(raw)}),/^Error: INVALID_COMPONENT_MANIFEST$/);});
test('changed runtime file is rejected before any import',async()=>{const folder=await copy('changed');await writeFile(join(folder,'component','service.mjs'),'throw Error("must not execute");');await assert.rejects(verifyModelReceiver({folder,manifestSha256:pin}),/COMPONENT_FILE_MISMATCH/);});
test('matching file and manifest hashes cannot override an incorrect declared size', async () => {
  const folder = await copy('incorrect-file-size');
  const path = join(folder, 'manifest.json');
  const manifest = JSON.parse(await readFile(path));
  const entry = manifest.files['service.mjs'];
  const service = await readFile(join(folder, 'component', 'service.mjs'));
  assert.equal(entry.sha256, sha(service));
  assert.equal(entry.size, service.length);

  entry.size += 1;
  const raw = JSON.stringify(manifest);
  await writeFile(path, raw);
  await assert.rejects(
    verifyModelReceiver({ folder, manifestSha256: sha(raw) }),
    /^Error: COMPONENT_FILE_MISMATCH$/,
  );
});
test('unlisted env file and empty directory are rejected',async()=>{for(const [name,directory] of [['extra.env',false],['extra-directory',true]]){const folder=await copy(name);if(directory)await mkdir(join(folder,'component',name));else await writeFile(join(folder,'component',name),'SYNTHETIC_ONLY');await assert.rejects(verifyModelReceiver({folder,manifestSha256:pin}),/COMPONENT_TREE_MISMATCH/);}});
test('symlink and hardlink component files are rejected',async()=>{for(const kind of ['symlink','hardlink']){const folder=await copy(kind),target=join(folder,'component','service.mjs'),outside=join(folder,'outside.mjs');if(kind==='hardlink')await link(target,outside);else{await writeFile(outside,'throw Error("fixture");');await rm(target);await symlink(outside,target);}await assert.rejects(verifyModelReceiver({folder,manifestSha256:pin}),/UNEXPECTED_COMPONENT_TREE/);}});
test('re-pinned traversal and production claims are still forbidden',async()=>{for(const kind of ['traversal','approval']){const folder=await copy(kind),path=join(folder,'manifest.json'),manifest=JSON.parse(await readFile(path));if(kind==='approval')manifest.production_ready=true;else manifest.files['../outside']={size:0,sha256:'0'.repeat(64)};const raw=JSON.stringify(manifest);await writeFile(path,raw);await assert.rejects(verifyModelReceiver({folder,manifestSha256:sha(raw)}));}});
test('a comma-joined path cannot stand in for two inventory entries',async()=>{
 const folder=await copy('joined-path'),path=join(folder,'manifest.json');
 const manifest=JSON.parse(await readFile(path));
 const [first,second]=[...RECEIVER_SOURCES].sort();
 for(const group of [manifest.sources,manifest.files]){
  group[first+','+second]=group[first];
  delete group[first];delete group[second];
 }
 const raw=JSON.stringify(manifest);await writeFile(path,raw);
 await assert.rejects(verifyModelReceiver({folder,manifestSha256:sha(raw)}),/REVIEWED_COMPONENT_CLOSURE_REQUIRED/);
});
test('a new pin cannot authorize extra or malformed tool metadata', async () => {
  const toolsCases = [
    { acorn: '8.15.0', obfuscator: '5.9.0', extra: 'synthetic' },
    { acorn: '8.15.0' },
    ['8.15.0', '5.9.0'],
    null,
  ];
  for (const [index, tools] of toolsCases.entries()) {
    const folder = await copy('tools-' + index);
    const path = join(folder, 'manifest.json');
    const manifest = JSON.parse(await readFile(path));
    const raw = JSON.stringify({ ...manifest, tools });
    await writeFile(path, raw);
    await assert.rejects(
      verifyModelReceiver({ folder, manifestSha256: sha(raw) }),
      /^Error: COMPONENT_PROFILE_MISMATCH$/,
    );
  }
});
test('re-pinned duplicate fields and invalid UTF-8 are rejected', async () => {
  const valid = (await readFile(join(base, 'manifest.json'))).toString('utf8');
  const cases = [
    valid.replace('{', '{"production_ready":true,'),
    valid.replace('"acorn":', '"\\u0061corn":"synthetic","acorn":'),
    Buffer.concat([Buffer.from(valid), Buffer.from([0xff])]),
  ];
  for (const [index, raw] of cases.entries()) {
    const folder = await copy('ambiguous-' + index);
    assert.notDeepEqual(Buffer.from(raw), Buffer.from(valid));
    await writeFile(join(folder, 'manifest.json'), raw);
    await assert.rejects(
      verifyModelReceiver({ folder, manifestSha256: sha(raw) }),
      /^Error: INVALID_COMPONENT_MANIFEST$/,
    );
  }
});
test('the manifest snapshot accepts exactly 1 MiB and rejects one byte more', async () => {
  const folder = await copy('manifest-size');
  const path = join(folder, 'manifest.json');
  const manifest = await readFile(path);
  const limit = 1024 * 1024;
  const atLimit = Buffer.concat([manifest, Buffer.alloc(limit - manifest.length, 0x20)]);
  await writeFile(path, atLimit);
  const result = await verifyModelReceiver({ folder, manifestSha256: sha(atLimit) });
  assert.equal(result.manifest_sha256, sha(atLimit));

  const overLimit = Buffer.concat([atLimit, Buffer.from(' ')]);
  await writeFile(path, overLimit);
  await assert.rejects(
    verifyModelReceiver({ folder, manifestSha256: sha(overLimit) }),
    /^Error: BOUNDED_REGULAR_SOURCE_REQUIRED$/,
  );
});
test('opened metadata drift rejects before reading and closes the handle', async t => {
  const path = await realpath(join(base, 'manifest.json'));
  const probe = await open(path, 'r');
  const prototype = Object.getPrototypeOf(probe);
  await probe.close();
  const stat = prototype.stat;
  const changed = t.mock.method(prototype, 'stat', async function () {
    const metadata = await stat.call(this);
    metadata.size += 1;
    return metadata;
  });
  const read = t.mock.method(prototype, 'read', () => {
    assert.fail('snapshot read after metadata drift');
  });

  await assert.rejects(snapshot(path), /^Error: SOURCE_CHANGED$/);
  assert.equal(changed.mock.callCount(), 1);
  assert.equal(changed.mock.calls[0].this.fd, -1);
  assert.equal(read.mock.callCount(), 0);
});
test('metadata drift after reading rejects the snapshot and closes the handle', async t => {
  const path = await realpath(join(base, 'manifest.json'));
  const probe = await open(path, 'r');
  const prototype = Object.getPrototypeOf(probe);
  await probe.close();
  const stat = prototype.stat;
  let statCalls = 0;
  const changed = t.mock.method(prototype, 'stat', async function () {
    const metadata = await stat.call(this);
    statCalls += 1;
    if (statCalls === 2) metadata.ctimeMs += 1;
    return metadata;
  });
  const read = t.mock.method(prototype, 'read');

  await assert.rejects(snapshot(path), /^Error: SOURCE_CHANGED$/);
  assert.equal(changed.mock.callCount(), 2);
  assert.ok(read.mock.callCount() > 0);
  assert.equal(changed.mock.calls[1].this.fd, -1);
});
test('existing output is never overwritten',async()=>{await assert.rejects(buildModelReceiver({root,output:base,target:'linux'}));assert.equal(sha(await readFile(join(base,'manifest.json'))),pin);});
test('AST guard rejects dynamic code imports and process aliases without executing them',()=>{for(const source of ['import("node:child_process")','const path=".env"; import(path)','const p=process;p.env','process["env"]','globalThis.process.env','const F=Function;F("return process")()','eval("process.env")'])assert.throws(()=>auditReceiverModule(source,'components/local-trading-agent/src/fixture.mjs'));});

test('channel profile has four reviewed exports and only two additional builtins',async()=>{
 const result=await verifyModelReceiver({folder:channelBase,manifestSha256:channelPin});
 const m=JSON.parse(await readFile(join(channelBase,'manifest.json')));
 assert.equal(m.protocol,'imortal-model-receiver-component-v2');assert.equal(m.exports.length,4);assert.equal(m.exports[3],'serveModelReceiverChannel');
 assert.ok(m.builtins.includes('node:stream')&&m.builtins.includes('node:events'));assert.equal(result.files_verified,RECEIVER_SOURCES.length+(process.platform==='win32'?5:3));
});
test('channel package cannot downgrade protocol or add an unreviewed builtin with a new pin',async()=>{
 for(const kind of ['downgrade','builtin','missing-export','authority']){
  const folder=join(temporary,'channel-'+kind);await cp(channelBase,folder,{recursive:true});const path=join(folder,'manifest.json'),m=JSON.parse(await readFile(path));
  if(kind==='downgrade')m.protocol='imortal-model-receiver-component-v1';
  else if(kind==='builtin')m.builtins.push('node:child_process');
  else if(kind==='missing-export')m.exports.pop();else m.release_approved=true;
  const raw=JSON.stringify(m);await writeFile(path,raw);await assert.rejects(verifyModelReceiver({folder,manifestSha256:sha(raw)}));
 }
});
test('unknown builder profile is refused before output creation',async()=>{
 await assert.rejects(buildModelReceiver({root,output:join(temporary,'invalid-profile'),target:'linux',channel:'yes'}),/I_Mortal_PREBUILD_SECURITY_DENIED/);
});
