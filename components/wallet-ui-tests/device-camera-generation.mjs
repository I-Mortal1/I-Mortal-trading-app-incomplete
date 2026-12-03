// Synthetic cameras only; no physical permission or native linking.
import assert from 'node:assert/strict';import{JSDOM}from'jsdom';import{resolve}from'node:path';import{pathToFileURL}from'node:url';
const root=pathToFileURL(resolve(process.argv[2]??'components/account-authentication-host/wwwroot')+'/');
const {mountDeviceManager}=await import(new URL('device-manager.mjs',root));
const wait=()=>new Promise(r=>setTimeout(r,20));let cases=0;
for(const stage of ['permission','play'])for(const staleOutcome of ['reject','resolve']){
 const dom=new JSDOM('<button data-device-manager>Devices</button>',{url:'https://example.test'}),w=dom.window;
 w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};
 let oldResolve,oldReject,permissions=0,plays=0,oldStopped=0,newStopped=0;
 const oldStream={getTracks:()=>[{stop(){oldStopped++;}}]},newStream={getTracks:()=>[{stop(){newStopped++;}}]};
 Object.defineProperty(w.navigator,'mediaDevices',{value:{getUserMedia(){permissions++;return stage==='permission'&&permissions===1?new Promise((ok,no)=>{oldResolve=ok;oldReject=no;}):Promise.resolve(permissions===1?oldStream:newStream);}}});
 w.HTMLMediaElement.prototype.play=function(){plays++;return stage==='play'&&plays===1?new Promise((ok,no)=>{oldResolve=ok;oldReject=no;}):Promise.resolve();};
 w.jsQR=()=>null;
 const api=mountDeviceManager(w.document),q=s=>w.document.querySelector(s);q('[data-device-manager]').click();q('[data-link]').click();q('[data-scan]').click();await wait();
 q('[data-scan]').click();await wait();assert.equal(q('video').srcObject,newStream);const before=q('[data-status]').textContent;
 staleOutcome==='reject'?oldReject(Error('OLD_CAMERA_FAILURE')):oldResolve(stage==='permission'?oldStream:undefined);await wait();
 assert.equal(newStopped,0);assert.equal(q('video').srcObject,newStream);assert.equal(q('[data-status]').textContent,before);assert(oldStopped>=1||staleOutcome==='reject'&&stage==='permission');api.destroy();assert.equal(newStopped,1);w.close();cases++;
}
{
 const dom=new JSDOM('<button data-device-manager>Devices</button>',{url:'https://example.test'}),w=dom.window;w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};let stopped=0;
 Object.defineProperty(w.navigator,'mediaDevices',{value:{async getUserMedia(){return{getTracks:()=>[{stop(){stopped++;}}]};}}});w.HTMLMediaElement.prototype.play=async()=>{throw Error('CURRENT_FAILURE');};w.jsQR=()=>null;
 const api=mountDeviceManager(w.document),q=s=>w.document.querySelector(s);q('[data-device-manager]').click();q('[data-link]').click();q('[data-scan]').click();await wait();assert.equal(stopped,1);assert.match(q('[data-status]').textContent,/Camera unavailable/);api.destroy();w.close();cases++;
}
console.log(`Passed ${cases} camera-generation isolation, stale permission/play completion and active-error cleanup cases. Synthetic cameras only.`);
