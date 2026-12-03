// Verify the built export with local fixtures only; no browser or cloud access.
import assert from 'node:assert/strict';
import {JSDOM} from 'jsdom';
import {readFile} from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const dist=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../../artifacts/external-demo-2026-10-18/dist/',import.meta.url);
const dom=new JSDOM(await readFile(new URL('wallet.html',dist),'utf8'),{url:'http://localhost:8080/wallet.html?preview=1',runScripts:'outside-only'}),w=dom.window;
for(const k of ['window','document','location','history','localStorage','CustomEvent','Event','NodeFilter','MutationObserver'])globalThis[k]=k==='window'?w:w[k];
globalThis.Option=w.Option;w.Response=Response;
w.matchMedia=()=>({matches:false,addEventListener(){}});
w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};
w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};
w.HTMLElement.prototype.scrollIntoView=function(){};w.scrollTo=()=>{};
const reads=[];
w.fetch=async path=>{reads.push(String(path));return new Response(await readFile(new URL(String(path).replace(/^\//,''),dist),'utf8'),{status:200});};
w.eval(await readFile(new URL('demo-bootstrap.js',dist),'utf8'));
globalThis.fetch=w.fetch;const interval=globalThis.setInterval;globalThis.setInterval=()=>0;
try{
 w.eval(await readFile(new URL('theme.js',dist),'utf8'));
 await import(new URL('wallet.js',dist));await import(new URL('wallet-settings.js',dist));
 await import(new URL('demo-populate.js',dist));await import(new URL('account-recovery.js',dist));
 await import(new URL('device-manager-bootstrap.mjs',dist));
 await new Promise(r=>setTimeout(r,30));
 assert(document.getElementById('wallet-status').textContent.includes('fictional holdings'));
 assert(document.querySelectorAll('.demo-holding').length>0);
 // Wallet settings intentionally has one Linked devices menu. Recovery login
 // is exercised separately by the exported recovery-walkthrough suite.
 assert.equal(document.querySelector('[data-open-recovery="setup"]'),null);
 document.querySelector('[data-device-manager]').click();await new Promise(r=>setTimeout(r,0));
 assert(document.getElementById('device-manager').open);
 assert(document.querySelector('#device-manager [data-status]').textContent.includes('not connected'));
 const nativeActions=[...document.querySelectorAll('[data-native-recovery-action]')];
 assert(nativeActions.length>0&&nativeActions.every(b=>b.disabled));
 assert.equal((await w.fetch('/auth/register',{method:'POST',body:'{}'})).status,409);
 assert.equal((await w.fetch('https://example.invalid/anything')).status,409);
 assert(reads.every(p=>!p.startsWith('/auth/')&&!p.startsWith('http')));
 console.log('Passed exported demo: current wallet renders fictional holdings, linked devices opens in-page, native controls stay disabled, auth writes/external fetches are blocked.');
}finally{globalThis.setInterval=interval;w.close();}
