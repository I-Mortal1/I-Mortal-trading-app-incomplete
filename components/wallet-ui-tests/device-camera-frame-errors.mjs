// Synthetic canvas/camera failures; no native or account service.
import assert from 'node:assert/strict';import{JSDOM}from'jsdom';import{resolve}from'node:path';import{pathToFileURL}from'node:url';
const root=pathToFileURL(resolve(process.argv[2]??'components/account-authentication-host/wwwroot')+'/');
const {mountDeviceManager}=await import(new URL('device-manager.mjs',root));
const wait=()=>new Promise(r=>setTimeout(r,20));let cases=0;
for(const kind of ['context','draw','pixels','decoder','valid']){
 const dom=new JSDOM('<button data-device-manager>Devices</button>',{url:'https://example.test'}),w=dom.window;
 w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};
 let stopped=0,frames=0,decodes=0,dispatches=0;const callbacks=[];
 Object.defineProperty(w.navigator,'mediaDevices',{value:{async getUserMedia(){return{getTracks:()=>[{stop(){stopped++;}}]};}}});w.HTMLMediaElement.prototype.play=async()=>{};
 Object.defineProperty(w.HTMLVideoElement.prototype,'videoWidth',{get:()=>640});Object.defineProperty(w.HTMLVideoElement.prototype,'videoHeight',{get:()=>480});
 w.HTMLCanvasElement.prototype.getContext=()=>{frames++;if(frames===2&&kind==='context')return null;return{drawImage(){if(frames===2&&kind==='draw')throw Error('SYNTHETIC_DRAW');},getImageData(){if(frames===2&&kind==='pixels')throw Error('SYNTHETIC_PIXELS');return{data:new Uint8ClampedArray(4)};}};};
 w.jsQR=()=>{decodes++;if(frames===2&&kind==='decoder')throw Error('SYNTHETIC_DECODE');return null;};
 const api=mountDeviceManager(w.document,{async approveHostPairingRequest(){dispatches++;}}),q=s=>w.document.querySelector(s);q('[data-device-manager]').click();q('[data-link]').click();
 const schedule=globalThis.setTimeout;globalThis.setTimeout=(fn,ms,...args)=>ms===180?(callbacks.push(fn),schedule(()=>{},1)):schedule(fn,ms,...args);
 try{
  q('[data-scan]').click();await wait();assert.equal(frames,1);assert.equal(callbacks.length,1);
  assert.doesNotThrow(()=>callbacks.shift()());assert.equal(frames,2);assert.equal(dispatches,0);
  if(kind==='valid'){assert.equal(stopped,0);assert.equal(callbacks.length,1);assert.equal(decodes,2);}else{assert.equal(stopped,1);assert.equal(callbacks.length,0);assert.equal(q('video').srcObject,null);assert.match(q('[data-status]').textContent,/Camera frame could not be processed/);}
 }finally{globalThis.setTimeout=schedule;api.destroy();w.close();}
 assert.equal(stopped,1);cases++;
}
console.log(`Passed ${cases} delayed camera-frame context/draw/pixel/decoder cleanup and healthy-loop cases. Synthetic camera only.`);
