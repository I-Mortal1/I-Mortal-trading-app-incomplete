import {test} from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {obfuscateJavaScript} from '../obfuscate-javascript.mjs';
test('offline identifier obfuscation preserves properties, globals and authorization denial',()=>{
 const source=`function dispatch(request){const trustedSession=request.session;function denyUnapprovedSession(input){if(input!=="approved")throw new Error("SESSION_DENIED");return {channel:"imortal.trading.v1",ok:true};}return denyUnapprovedSession(trustedSession);}globalThis.dispatch=dispatch;`;
 const code=obfuscateJavaScript(source,'fixture.js');
 assert(!code.includes('trustedSession'));assert(!code.includes('denyUnapprovedSession'));
 assert(!/\beval\s*\(|new Function\s*\(/.test(code));
 const context={};vm.runInNewContext(code,context);
 assert.throws(()=>context.dispatch({session:'unapproved'}),/SESSION_DENIED/);
 assert.equal(context.dispatch({session:'approved'}).channel,'imortal.trading.v1');
 assert.equal(code,obfuscateJavaScript(source,'fixture.js'));
});
test('module exports and literal imports remain interoperable',async()=>{
 const code=obfuscateJavaScript('export async function verify(input){const copiedInput={...input};return copiedInput.session_ref;}','module.mjs');
 const module=await import('data:text/javascript;base64,'+Buffer.from(code).toString('base64'));
 assert.equal(await module.verify({session_ref:'fixture'}),'fixture');
});
test('JSON import attributes survive transformation and execute on the real Node loader',async t=>{
 const root=await mkdtemp(join(tmpdir(),'imortal-json-import-'));t.after(()=>rm(root,{recursive:true,force:true}));
 await writeFile(join(root,'data.json'),'{"channel":"imortal.trading.v1"}');
 const code=obfuscateJavaScript('import data from "./data.json" with {type:"json"}; export const channel=data.channel;','fixture.mjs');
 await writeFile(join(root,'fixture.mjs'),code);
 const module=await import(pathToFileURL(join(root,'fixture.mjs')));
 assert.equal(module.channel,'imortal.trading.v1');
});
