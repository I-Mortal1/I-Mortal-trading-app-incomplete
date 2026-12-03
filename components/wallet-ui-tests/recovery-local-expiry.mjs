import assert from 'node:assert/strict';import {JSDOM} from 'jsdom';import{pathToFileURL}from'node:url';import{resolve}from'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url),{mountRecoveryJourney}=await import(new URL('combined-recovery.mjs',root));
for(const stage of ['completion-email','waiting'])for(const boundary of ['account','wallet']){
 const start=1700000000;let elapsed=0,calls=0;
 const snapshot={protocol:'imortal-combined-recovery-ui-v2',stage,account_revoked:false,sessions_revoked:false,wallet_confirmed:false,unchanged_address:false,account_verification:'verified',wallet_request:'submitted',request_ref:'a'.repeat(64),requested_at:start,ready_at:start+240,server_now:start+240,wallet_wait_seconds:240,wallet_frozen:true,completion_email:'not-queued',wallet_requested_at:start,wallet_ready_at:start+240,account_recovered_at:0,wallet_confirmed_at:0,account_expires_at:start+(boundary==='account'?300:600),wallet_expires_at:start+(boundary==='wallet'?300:600)};
 const transport={async loadRecoveryJourney(){return{...snapshot};},async verifyRecoveryJourney(){return true;},async executeRecoveryJourney(){calls++;throw Error('expired action must not execute');}};
 const dom=new JSDOM('<p id="recovery-timing-explanation"></p><div id="recovery-journey-root" hidden></div>',{url:'https://wallet.example/',runScripts:'outside-only'}),w=dom.window,d=w.document;
 Object.defineProperty(w.performance,'now',{value:()=>elapsed});const intervals=new Map();let nextId=0;w.setInterval=(fn,ms)=>{const id=++nextId;intervals.set(id,{fn,ms});return id;};w.clearInterval=id=>intervals.delete(id);
 const journey=mountRecoveryJourney(d,transport);journey.open();await new Promise(r=>setTimeout(r,10));
 const button=d.querySelector('[data-recovery-journey-next]'),code=d.getElementById('recovery-stage-code');assert.equal(button.disabled,false);code.value='12345678';
 elapsed=59000;for(const {fn,ms}of [...intervals.values()])if(ms===1000)fn();assert.equal(button.disabled,false,'valid authorization remains usable before the deadline');
 if(stage==='waiting'){for(const {fn,ms}of [...intervals.values()])if(ms===5000)fn();await new Promise(r=>setTimeout(r,10));assert.equal(button.disabled,false,'repeated snapshot remains readable before expiry');}
 elapsed=60000;for(const {fn,ms}of [...intervals.values()])if(ms===1000)fn();assert.equal(button.disabled,true,boundary+' expiry disables approval without a network refresh');assert.equal(code.value,'','expired approval input is cleared');assert.match(d.getElementById('recovery-journey-status').textContent,/expired/);
 d.getElementById('recovery-journey-form').dispatchEvent(new w.Event('submit',{cancelable:true}));await new Promise(r=>setTimeout(r,0));assert.equal(calls,0);journey.close();assert.equal(intervals.size,0);w.close();
}
console.log('Passed four local monotonic account/wallet authorization expiry, pre-deadline usability, cleared code, blocked submission timer cleanup and repeated-snapshot non-extension. Synthetic clock/services only.');
