import assert from 'node:assert/strict';import {JSDOM} from 'jsdom';import{pathToFileURL}from'node:url';import{resolve}from'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url),wait=()=>new Promise(r=>setTimeout(r,10));
let cases=0;
for(const file of ['recovery-journey.mjs','combined-recovery.mjs']){
 const {mountRecoveryJourney}=await import(new URL(file,root));
 for(const changed of [null,'request_ref','requested_at','ready_at','wallet_wait_seconds']){
  let reads=0,calls=0;
  const initial={protocol:file==='combined-recovery.mjs'?'imortal-combined-recovery-ui-v2':'imortal-recovery-journey-ui-v1',stage:'request-email',account_revoked:false,sessions_revoked:false,wallet_confirmed:false,unchanged_address:false,account_verification:'verified',wallet_request:'pending',request_ref:'a'.repeat(64),requested_at:1700000000,ready_at:1700000240,server_now:1700000000,wallet_wait_seconds:240,wallet_frozen:false,completion_email:'not-queued',...(file==='combined-recovery.mjs'?{wallet_requested_at:0,wallet_ready_at:0,account_recovered_at:0,wallet_confirmed_at:0,account_expires_at:1700007200,wallet_expires_at:0}:{})};
  const transport={async loadRecoveryJourney(){const value={...initial};if(++reads>1&&changed)value[changed]=changed==='request_ref'?'b'.repeat(64):value[changed]+(changed==='requested_at'?-1:1);return value;},async verifyRecoveryJourney(){return true;},async executeRecoveryJourney(request){calls++;assert.equal(request.code,'12345678');return {...initial};}};
  const dom=new JSDOM('<p id="recovery-timing-explanation"></p><div id="recovery-journey-root" hidden></div>',{url:'https://wallet.example/',runScripts:'outside-only'}),d=dom.window.document,journey=mountRecoveryJourney(d,transport);
  journey.open();await wait();assert.equal(d.querySelector('[data-recovery-journey-next]').disabled,false);
  d.getElementById('recovery-stage-code').value='12345678';d.getElementById('recovery-journey-form').dispatchEvent(new dom.window.Event('submit',{cancelable:true}));await wait();
  assert.equal(calls,changed?0:1,file+': '+changed+' must not forward a code to a changed recovery context');assert.equal(d.getElementById('recovery-stage-code').value,'');
  if(changed)assert.match(d.getElementById('recovery-journey-status').textContent,/changed/);
  journey.close();dom.window.close();cases++;
 }
}
console.log(`Passed ${cases} recovery request/schedule binding cases across combined and legacy journeys. Synthetic services only.`);
