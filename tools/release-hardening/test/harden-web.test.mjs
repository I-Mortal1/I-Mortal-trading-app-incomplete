import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,mkdir,writeFile,readFile,readdir,symlink,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import vm from 'node:vm';
import {buildWeb,hardenPublishedWebroot} from '../harden-web.mjs';
async function fixture(t){const root=await mkdtemp(join(tmpdir(),'imortal-hardening-'));t.after(()=>rm(root,{recursive:true,force:true}));const src=join(root,'source');await mkdir(src);return {root,src,out:join(root,'release')};}
test('obfuscation preserves native protocol strings, exports and classic globals; hashes final bytes',async t=>{
 const {src,out}=await fixture(t);
 await writeFile(join(src,'bridge.mjs'),'// readable source\nexport function bridgeMessage(request) { const detailedResponse = {channel: "imortal.trading.v1", method: request.method}; return detailedResponse; }');
 await writeFile(join(src,'theme.js'),'function publicThemeFunction(value) { const localValue = value + "!"; return localValue; } globalThis.themeResult = publicThemeFunction("dark");');
 await writeFile(join(src,'wallet.css'),'.button { color: white; padding: 1px 2px; }');
 const r=await buildWeb({source:src,output:out}),w=join(out,'wwwroot');
 assert.equal(r.transformedFiles,3);assert.equal(r.sourceMapsPublished,false);assert.equal(r.signingPerformed,false);
 const mod=await import('file://'+join(w,'bridge.mjs'));assert.deepEqual(mod.bridgeMessage({method:'connect'}),{channel:'imortal.trading.v1',method:'connect'});
 const classic=await readFile(join(w,'theme.js'),'utf8'),ctx={};vm.runInNewContext(classic,ctx);assert.equal(ctx.themeResult,'dark!');assert.equal(typeof ctx.publicThemeFunction,'function');
 const {createHash}=await import('node:crypto');assert.equal(r.files['theme.js'],createHash('sha256').update(classic).digest('hex'));
 assert.equal((await readFile(join(src,'bridge.mjs'),'utf8')).startsWith('// readable source'),true);
 assert(!classic.includes('sourceMappingURL'));
 assert.equal(r.obfuscator.version,'5.9.0');assert.equal(r.obfuscatedFiles.length,2);
});
test('vendor licenses and assets remain byte-identical',async t=>{
 const {src,out}=await fixture(t);await mkdir(join(src,'vendor'));const code='// Licensed fixture\nwindow.QRFixture = function () { return 42; };';await writeFile(join(src,'vendor','qr.js'),code);
 await writeFile(join(src,'index.html'),'<script src="/vendor/qr.js"></script>');const r=await buildWeb({source:src,output:out});assert.equal(r.transformedFiles,0);assert.equal(await readFile(join(out,'wwwroot','vendor','qr.js'),'utf8'),code);
});
test('source map, secret/config, source and symlink files fail without partial release',async t=>{
 for(const [name,value] of [['wallet.js.map','{}'],['credentials.json','private'],['code.cs','source'],['wallet.js','//# sourceMappingURL=data:application/json;base64,e30=']]){
  const f=await fixture(t);await writeFile(join(f.src,name),value);await assert.rejects(buildWeb({source:f.src,output:f.out}));assert(!(await readdir(f.root)).includes('release'));
 }
 const f=await fixture(t);await writeFile(join(f.root,'private.js'),'private');await symlink(join(f.root,'private.js'),join(f.src,'link.js'));await assert.rejects(buildWeb({source:f.src,output:f.out}));
});
test('existing release cannot be overwritten or nested into input',async t=>{
 const {src,out}=await fixture(t);await mkdir(out);await writeFile(join(out,'original'),'preserve');await assert.rejects(buildWeb({source:src,output:out}));assert.equal(await readFile(join(out,'original'),'utf8'),'preserve');await assert.rejects(buildWeb({source:src,output:join(src,'output')}));
});
test('publish transforms only after successful staging; failed minification preserves original',async t=>{
 const {root}=await fixture(t),pub=join(root,'publish');await mkdir(pub);await mkdir(join(pub,'wwwroot'));await writeFile(join(pub,'wwwroot','theme.js'),'const broken = ;');
 await assert.rejects(hardenPublishedWebroot(pub));assert.equal(await readFile(join(pub,'wwwroot','theme.js'),'utf8'),'const broken = ;');assert.deepEqual((await readdir(pub)).sort(),['wwwroot']);
 await writeFile(join(pub,'wwwroot','theme.js'),'globalThis.message = "ready";');await hardenPublishedWebroot(pub);assert.equal(JSON.parse(await readFile(join(pub,'web-hardening-inventory.json'))).transformedFiles,1);assert.deepEqual((await readdir(pub)).sort(),['web-hardening-inventory.json','wwwroot']);
});
test('repeated identical inputs produce identical inventories',async t=>{
 const {src,out,root}=await fixture(t);await writeFile(join(src,'theme.js'),'let verboseLocal = 1; console.log(verboseLocal);');const a=await buildWeb({source:src,output:out});const b=await buildWeb({source:src,output:join(root,'second')});assert.deepEqual(a,b);
});
test('inline executable HTML cannot bypass the obfuscation pipeline',async t=>{
 for(const html of ['<script>window.privateImplementation=1;</script>','<button onclick="sign()">Go</button>','<a href="javascript:sign()">Go</a>']){
  const {src,out}=await fixture(t);await writeFile(join(src,'index.html'),html);
  await assert.rejects(buildWeb({source:src,output:out}),/INLINE_/);
 }
});

test('hashed demo icons are raster-only and cannot hide untransformed code',async t=>{
 const f=await fixture(t);await mkdir(join(f.src,'market','icons'),{recursive:true});
 const name='market/icons/'+'a'.repeat(64),bytes=Buffer.from([137,80,78,71,13,10,26,10]);
 await writeFile(join(f.src,name),bytes);const report=await buildWeb({source:f.src,output:f.out});
 assert.equal(report.files[name].length,64);assert.deepEqual(await readFile(join(f.out,'wwwroot',name)),bytes);
 const g=await fixture(t);await mkdir(join(g.src,'market','icons'),{recursive:true});
 await writeFile(join(g.src,name),'globalThis.untransformed=true;');
 await assert.rejects(buildWeb({source:g.src,output:g.out}),/NON_IMAGE_CACHED_ICON_REJECTED/);
 await assert.rejects(readFile(join(g.out,'wwwroot',name)));
});

test('private DER hidden in ordinary JSON cannot enter a web candidate',async t=>{
 const f=await fixture(t);const{generateKeyPairSync}=await import('node:crypto');
 const key=generateKeyPairSync('ed25519').privateKey.export({format:'der',type:'pkcs8'});
 await writeFile(join(f.src,'ordinary.json'),JSON.stringify({ordinary:key.toString('base64')}));
 await assert.rejects(buildWeb({source:f.src,output:f.out}),/EMBEDDED_PRIVATE_MATERIAL_REJECTED/);
 assert(!(await readdir(f.root)).includes('release'));
});
test('encoded private JWK cannot enter a web candidate through an ordinary field',async t=>{
 const f=await fixture(t),encoded=Buffer.from(JSON.stringify({kty:'OKP',d:'synthetic-only'})).toString('base64');
 await writeFile(join(f.src,'ordinary.json'),JSON.stringify({ordinary:encoded}));
 await assert.rejects(buildWeb({source:f.src,output:f.out}),/EMBEDDED_PRIVATE_MATERIAL_REJECTED/);
 assert(!(await readdir(f.root)).includes('release'));
});
