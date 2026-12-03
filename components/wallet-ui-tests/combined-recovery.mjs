import assert from 'node:assert/strict';import{JSDOM}from'jsdom';import{pathToFileURL}from'node:url';import{resolve}from'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url),{mountRecoveryJourney}=await import(new URL('combined-recovery.mjs',root));
const stages=['request-email','waiting','completion-email','finalizing','unlock','complete'];let checks=0;
const check=(v,s)=>{assert.ok(v,s);checks++;},wait=()=>new Promise(r=>setTimeout(r,0));
function fixture(o={}){let index=o.index??0,clock=index>=2?240:0,calls=[];const snapshot=()=>({protocol:'imortal-combined-recovery-ui-v2',stage:stages[index],account_revoked:index>=3,sessions_revoked:index>=3,wallet_confirmed:index>=4,unchanged_address:index>=4,account_verification:'verified',wallet_request:index>=4?'confirmed':index>=1?'submitted':'pending',request_ref:'a'.repeat(64),requested_at:1700000000,ready_at:1700000240,server_now:1700000000+clock,wallet_wait_seconds:240,wallet_frozen:index>=1&&index<5,completion_email:index>=4?'queued':'not-queued',wallet_requested_at:index>=1?1700000000:0,wallet_ready_at:index>=1?1700000240:0,account_recovered_at:index>=3?1700000240:0,wallet_confirmed_at:index>=4?1700000240:0,account_expires_at:1700007200,wallet_expires_at:index>=1?1700007200:0,...o.schedule});
 const transport={async loadRecoveryJourney(){return snapshot();},async verifyRecoveryJourney(s){return !o.deny&&JSON.stringify(s)===JSON.stringify(snapshot());},async executeRecoveryJourney(r){calls.push(r);if(r.action==='advance'){if(index===1)clock=240;index+=o.jump??1;return snapshot();}return true;},...o.transport};
 const dom=new JSDOM('<p id="recovery-timing-explanation"></p><div id="recovery-journey-root" hidden></div>',{url:'https://wallet.invalid/',runScripts:'outside-only'}),d=dom.window.document,journey=mountRecoveryJourney(d,o.absent?null:transport);
 return{dom,d,transport,journey,calls,advanceClock:s=>clock+=s,next:()=>d.getElementById('recovery-journey-form').dispatchEvent(new dom.window.Event('submit',{bubbles:true,cancelable:true})),snapshot};}
const f=fixture();f.journey.open();await wait();check(f.d.getElementById('recovery-journey-title').textContent==='Authorize account & wallet recovery','single combined approval screen');
for(let i=0;i<stages.length-1;i++){
 if([0,2].includes(i))f.d.getElementById('recovery-stage-code').value='12345678';f.next();await wait();
 check(f.d.getElementById('recovery-journey-step').textContent===`Step ${i+2} of 6`,'ordered combined stage '+stages[i+1]);
 if(i===0){check(f.calls[0].scope==='account-and-wallet'&&f.calls[0].start_wallet_recovery===true,'initial approval requests both recovery tracks');check(f.d.getElementById('recovery-live-wallet').textContent.includes('Request executed'),'wallet starts during account waiting');check(f.d.getElementById('recovery-live-account').textContent.includes('Waiting for account'),'account stays unavailable before deadline');check(f.d.getElementById('recovery-timing-explanation').textContent.includes('Combined waiting period: 4 minutes'),'overlapping delays use later deadline not eight-minute sum');check(!f.d.getElementById('recovery-live-status').hidden,'one shared progress panel');}
 if(i===2)check(f.d.getElementById('recovery-journey-title').textContent==='Recovery status','no separate wallet-recovery navigation');
}
check(f.d.getElementById('recovery-journey-description').textContent.includes('enroll another recovery device'),'completion still requires backup preparation');f.next();await wait();check(f.d.getElementById('recovery-journey-status').textContent.includes('fresh sign-in'),'fresh session required after recovery');f.dom.window.close();
async function rejected(label,o){const x=fixture(o);x.journey.open();await wait();check(x.d.querySelector('[data-recovery-journey-next]').disabled,label);x.dom.window.close();}
await rejected('no native provider cannot recover',{absent:true});await rejected('unverified native state denied',{deny:true});
await rejected('account cannot recover a second before its deadline',{index:1,schedule:{server_now:1700000239,account_revoked:true,sessions_revoked:true,account_recovered_at:1700000239}});
await rejected('account cannot announce future recovery timestamp',{index:1,schedule:{account_revoked:true,sessions_revoked:true,account_recovered_at:1700000240}});
await rejected('completion approval cannot appear before account period ends',{index:2,schedule:{server_now:1700000239}});
await rejected('wallet cannot finalize before its own deadline',{index:4,schedule:{wallet_confirmed_at:1700000239}});
await rejected('cannot claim recovery without revoked original account sessions',{index:4,schedule:{account_revoked:false,sessions_revoked:false,account_recovered_at:0}});
await rejected('cannot claim recovery without wallet confirmation',{index:4,schedule:{wallet_confirmed:false,unchanged_address:false,wallet_confirmed_at:0,wallet_request:'submitted'}});
await rejected('account and session revocation must agree',{index:3,schedule:{sessions_revoked:false}});
await rejected('executed wallet recovery requires freeze',{index:1,schedule:{wallet_frozen:false}});
await rejected('finished recovery requires explicit verified unlock',{index:5,schedule:{wallet_frozen:true}});
await rejected('completion email cannot precede full recovery',{index:3,schedule:{completion_email:'sent'}});
await rejected('wallet deadline must match its actual start and policy',{index:1,schedule:{wallet_ready_at:1700000230}});
await rejected('non-overlapping recovery windows cannot promise combined recovery',{index:1,schedule:{ready_at:1700000100,account_expires_at:1700000200}});
await rejected('expired account approval window cannot complete recovery',{index:2,schedule:{server_now:1700007200}});
await rejected('legacy v1 snapshot cannot authorize the combined flow',{index:1,schedule:{protocol:'imortal-recovery-journey-ui-v1'}});
for(const protocol of ['imortal-shared-recovery-ready-v1','imortal-shared-recovery-storage-status-v1']){
 await rejected('stored grant is not recovered account/wallet authority: '+protocol,{transport:{
  async loadRecoveryJourney(){return {protocol,evidence_ref:'a'.repeat(64),operation_and_grant_stored:true,session_issued:false,can_transact:false};},
  async verifyRecoveryJourney(){return true;}
 }});
}
await rejected('incompatible account window denied before requesting either recovery',{schedule:{wallet_wait_seconds:86400}});
await rejected('account access cannot recover while wallet security delay remains',{index:3,schedule:{wallet_requested_at:1700000010,wallet_ready_at:1700000250,server_now:1700000250}});
const unknown=fixture({index:1,schedule:{wallet_requested_at:0,wallet_ready_at:0,wallet_expires_at:0,wallet_request:'pending',wallet_frozen:false}});unknown.journey.open();await wait();check(unknown.d.getElementById('recovery-live-countdown').textContent.includes('not yet verified'),'no invented total deadline while wallet request is preparing');check(unknown.d.getElementById('recovery-live-ready').textContent.includes('Awaiting verified'),'no invented UTC deadline');unknown.dom.window.close();
const later=fixture({index:1,schedule:{wallet_requested_at:1700000010,wallet_ready_at:1700000250,server_now:1700000010}});later.journey.open();await wait();check(later.d.getElementById('recovery-timing-explanation').textContent.includes('4 minutes 10 seconds'),'late wallet execution extends combined total honestly');later.dom.window.close();
const longer=fixture({index:1,schedule:{ready_at:1700003600}});longer.journey.open();await wait();check(longer.d.getElementById('recovery-timing-explanation').textContent.includes('Combined waiting period: 1 hour'),'later account deadline also dominates');longer.dom.window.close();
const elapsed=fixture({index:1,schedule:{server_now:1700000240}});elapsed.journey.open();await wait();check(elapsed.d.getElementById('recovery-live-countdown').textContent.includes('awaiting protected completion'),'elapsed clock is not authority');check(elapsed.d.getElementById('recovery-live-account').textContent.includes('Awaiting protected'),'no account access on timer alone');elapsed.dom.window.close();
const wrong=fixture();wrong.journey.open();await wait();wrong.d.getElementById('recovery-stage-code').value='123456';wrong.next();await wait();check(wrong.calls.length===0,'six-digit login code cannot authorize recovery');wrong.dom.window.close();
const jump=fixture({jump:2});jump.journey.open();await wait();jump.d.getElementById('recovery-stage-code').value='12345678';jump.next();await wait();check(jump.d.querySelector('[data-recovery-journey-next]').disabled,'cannot skip required waiting stage');jump.dom.window.close();
const typing=fixture();typing.journey.open();await wait();typing.advanceClock(120);typing.d.getElementById('recovery-stage-code').value='12345678';typing.next();await wait();check(typing.d.getElementById('recovery-journey-title').textContent==='Recovery status','two-minute typing pause preserved');typing.dom.window.close();
let release;const late=fixture({transport:{loadRecoveryJourney(){return new Promise(r=>release=r);}}});late.journey.open();late.journey.close();release({});await wait();check(late.d.getElementById('recovery-journey-root').hidden,'late native reply cannot reopen closed recovery');late.dom.window.close();
const expired=fixture({index:1,schedule:{server_now:1700007200}});expired.journey.open();await wait();check(expired.d.querySelector('[data-recovery-journey-next]').disabled,'expired waiting request disables further approval');check(expired.d.getElementById('recovery-journey-status').textContent.includes('expired'),'expired waiting request is explicit');expired.next();await wait();check(expired.calls.length===0,'expired recovery sends no mutation');expired.dom.window.close();
let verifierInput;
const mutableVerifier=fixture({transport:{async verifyRecoveryJourney(value){verifierInput=value;Reflect.set(value,'stage','complete');return true;}}});
mutableVerifier.journey.open();await wait();
check(Object.isFrozen(verifierInput),'verifier receives immutable validated snapshot');
check(mutableVerifier.d.getElementById('recovery-journey-title').textContent==='Authorize account & wallet recovery','verifier cannot rewrite validated recovery stage');
mutableVerifier.journey.close();mutableVerifier.dom.window.close();
let pendingVerification,heldSnapshot;
const deferredVerifier=fixture({transport:{verifyRecoveryJourney(value){heldSnapshot=value;return new Promise(resolve=>pendingVerification=resolve);}}});
deferredVerifier.journey.open();await wait();
check(Reflect.set(heldSnapshot,'stage','complete')===false,'pending verifier cannot mutate snapshot across await');
pendingVerification(true);await wait();
check(deferredVerifier.d.getElementById('recovery-journey-title').textContent==='Authorize account & wallet recovery','async verification preserves original validated stage');
deferredVerifier.journey.close();deferredVerifier.dom.window.close();
console.log(`Passed ${checks} combined account/wallet recovery checks. Synthetic native providers only.`);
