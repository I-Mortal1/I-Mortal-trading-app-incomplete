import assert from 'node:assert/strict';import{JSDOM}from'jsdom';import{pathToFileURL}from'node:url';import{resolve}from'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url),wait=()=>new Promise(r=>setTimeout(r,10));
const ids=['recovery-live-account','recovery-live-wallet','recovery-live-countdown','recovery-live-ready','recovery-live-freshness','recovery-live-policy','recovery-freeze-status','recovery-completion-email'];
for(const file of ['combined-recovery.mjs','recovery-journey.mjs'])for(const reset of ['close','failure']){
 const {mountRecoveryJourney}=await import(new URL(file,root));let fail=false;
 const snapshot={protocol:file==='combined-recovery.mjs'?'imortal-combined-recovery-ui-v2':'imortal-recovery-journey-ui-v1',stage:'waiting',account_revoked:false,sessions_revoked:false,wallet_confirmed:false,unchanged_address:false,account_verification:'verified',wallet_request:file==='combined-recovery.mjs'?'submitted':'pending',request_ref:'a'.repeat(64),requested_at:1700000000,ready_at:1700000240,server_now:1700000000,wallet_wait_seconds:240,wallet_frozen:file==='combined-recovery.mjs',completion_email:'not-queued',...(file==='combined-recovery.mjs'?{wallet_requested_at:1700000000,wallet_ready_at:1700000240,account_recovered_at:0,wallet_confirmed_at:0,account_expires_at:1700007200,wallet_expires_at:1700007200}:{})};
 const transport={async loadRecoveryJourney(){if(fail)throw Error('synthetic failure');return{...snapshot};},async verifyRecoveryJourney(){return true;},async executeRecoveryJourney(){throw Error('no mutation expected');}};
 const dom=new JSDOM('<p id="recovery-timing-explanation">DEFAULT POLICY</p><div id="recovery-journey-root" hidden></div>',{url:'https://wallet.example/',runScripts:'outside-only'}),d=dom.window.document,journey=mountRecoveryJourney(d,transport);
 journey.open();await wait();assert.match(d.getElementById('recovery-live-ready').textContent,/2023/);d.getElementById('recovery-stage-code').value='12345678';
 if(reset==='close')journey.close();else{fail=true;journey.open();await wait();}
 assert.equal(d.getElementById('recovery-timing-explanation').textContent,'DEFAULT POLICY',file+' '+reset+' restores static policy instead of retaining previous recovery deadline');
 for(const id of ids)assert.equal(d.getElementById(id).textContent,'',file+' '+reset+' clears hidden '+id);
 assert.equal(d.getElementById('recovery-stage-code').value,'');assert.equal(d.getElementById('recovery-live-status').hidden,true);assert.equal(d.getElementById('recovery-wallet-safety').hidden,true);
 journey.close();dom.window.close();
}
console.log('Passed four combined/legacy recovery display reset cases: static policy restoration, hidden status cleanup, code clearance and failed-load cleanup. Synthetic providers only.');
