// Synthetic UI transports only; no enrollment, keys or revocations.
import assert from 'node:assert/strict';import{JSDOM}from'jsdom';import{resolve}from'node:path';import{pathToFileURL}from'node:url';
const root=pathToFileURL(resolve(process.argv[2]??'components/account-authentication-host/wwwroot')+'/');
const {mountDeviceManager}=await import(new URL('device-manager.mjs',root));
const ref='a'.repeat(64),row=()=>({device_ref:ref,label:'Linked',platform:'Android',can_unlink:true}),wait=()=>new Promise(r=>setTimeout(r,20));
function fixture(transport){const dom=new JSDOM('<button data-device-manager>Devices</button>',{url:'https://example.test'}),w=dom.window;w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};const api=mountDeviceManager(w.document,transport);return{w,open:()=>w.document.querySelector('[data-device-manager]').click(),close:()=>{api.destroy();w.close();}};}
const base=()=>({async listDevices(){return[row()];},async enrollDevice(){},async unlinkDevice(){throw Error('SYNTHETIC_STOP');}});
let cases=0;
for(const name of ['listDevices','listSharedDevices'])for(const inherited of [false,true]){
 let reads=0;const t=base();Object.defineProperty(t,name,{get(){reads++;return async()=>[];}});const f=fixture(inherited?Object.create(t):t);f.open();await wait();assert.equal(reads,0);assert.match(f.w.document.querySelector('[data-status]').textContent,/not connected/);f.close();cases++;
}
for(const kind of ['getter','replacement','prototype']){
 let reads=0,calls=0;const t=base();t.unlinkDevice=async()=>{calls++;throw Error('WRONG_PROVIDER');};const f=fixture(t);f.open();await wait();
 if(kind==='getter')Object.defineProperty(t,'unlinkDevice',{get(){reads++;return async()=>{calls++;};}});
 if(kind==='replacement')t.unlinkDevice=async()=>{calls++;};
 if(kind==='prototype')Object.setPrototypeOf(t,{});
 f.w.document.querySelector('[data-unlink]').click();await wait();assert.equal(reads,0);assert.equal(calls,0);assert.equal(f.w.document.querySelectorAll('[data-unlink]').length,0);assert.match(f.w.document.querySelector('[data-status]').textContent,/could not be confirmed/);f.close();cases++;
}
{
 let release;const t=base();t.listDevices=()=>new Promise(r=>release=r);const f=fixture(t);f.open();t.listSharedDevices=async()=>[];release([row()]);await wait();assert.equal(f.w.document.querySelectorAll('[data-unlink]').length,0);assert.match(f.w.document.querySelector('[data-status]').textContent,/could not be confirmed/);f.close();cases++;
}
{
 class Provider{async listDevices(){assert.equal(this,p);return[row()];}async enrollDevice(){}async unlinkDevice(){}}
 const p=new Provider(),f=fixture(p);f.open();await wait();assert.equal(f.w.document.querySelectorAll('[data-unlink]').length,1);f.close();cases++;
}
console.log(`Passed ${cases} device-manager accessor, method/prototype replacement, optional-method insertion and receiver cases. Synthetic providers only.`);
