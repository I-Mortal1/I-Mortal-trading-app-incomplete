import assert from 'node:assert/strict';
import {JSDOM} from 'jsdom';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url);
const wait=()=>new Promise(r=>setTimeout(r,10));
let checks=0;
for(const file of ['recovery-journey.mjs','combined-recovery.mjs'])for(const mode of ['proxy','accessor','extra','metadata-failure','metadata-reset']){
 const combined=file==='combined-recovery.mjs';
 const snapshot={protocol:combined?'imortal-combined-recovery-ui-v2':'imortal-recovery-journey-ui-v1',stage:'waiting',account_revoked:false,sessions_revoked:false,wallet_confirmed:false,unchanged_address:false,account_verification:'verified',wallet_request:combined?'submitted':'pending',request_ref:'a'.repeat(64),requested_at:1700000000,ready_at:1700000240,server_now:1700000000,wallet_wait_seconds:240,wallet_frozen:combined,completion_email:'not-queued',...(combined?{wallet_requested_at:1700000000,wallet_ready_at:1700000240,account_recovered_at:0,wallet_confirmed_at:0,account_expires_at:1700007200,wallet_expires_at:1700007200}:{})};
 let reads=0,verified=0,journey;
 const transport={
  async loadRecoveryJourney(){
   const value={...snapshot};
   if(mode==='accessor')Object.defineProperty(value,'stage',{enumerable:true,get(){reads++;return 'complete';}});
   if(mode==='extra')Object.defineProperty(value,Symbol('unexpected'),{value:true});
   // Promise resolution probes `then` before the controller receives a reply.
   return mode==='proxy'?new Proxy(value,{get(_target,key){if(key==='then')return undefined;reads++;throw Error('provider property get must not run');}}):
    mode==='metadata-failure'?new Proxy(value,{ownKeys(){throw Error('synthetic metadata failure');}}):
    mode==='metadata-reset'?new Proxy(value,{ownKeys(target){journey.close();return Reflect.ownKeys(target);}}):value;
  },
  async verifyRecoveryJourney(copy){verified++;assert.equal(Object.isFrozen(copy),true);assert.deepEqual(copy,snapshot);return true;},
  async executeRecoveryJourney(){throw Error('no recovery mutation expected');}
 };
 const dom=new JSDOM('<p id="recovery-timing-explanation">POLICY</p><div id="recovery-journey-root" hidden></div>',{url:'https://wallet.example/',runScripts:'outside-only'});
 const {mountRecoveryJourney}=await import(new URL(file,root));const d=dom.window.document;journey=mountRecoveryJourney(d,transport);
 try{
  journey.open();await wait();
  assert.equal(reads,0,file+' '+mode+' never reads provider properties');checks++;
  assert.equal(verified,mode==='proxy'?1:0);checks++;
  assert.equal(d.getElementById('recovery-live-status').hidden,mode!=='proxy');checks++;
  if(mode!=='proxy'){assert.equal(d.querySelector('[data-recovery-journey-next]').disabled,true);checks++;}
 }finally{journey.close();dom.window.close();}
}
console.log(`Passed ${checks} recovery descriptor-snapshot checks; synthetic providers only.`);
