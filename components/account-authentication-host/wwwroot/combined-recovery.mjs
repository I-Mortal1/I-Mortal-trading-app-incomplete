import {pinDataMethods,publicDataSnapshot} from './device-operation-guard.mjs';
// Presentation only. Protected native providers own approvals, delays and finality.
const stages=['request-email','waiting','completion-email','finalizing','unlock','complete'];
const content={
 'request-email':['Authorize account & wallet recovery','Your linked device was verified during recovery login. Enter the fresh 8-digit approval code to request account recovery and prepare the supported wallet recovery together. The protected service obtains the required guardian and fresh replacement-key proofs; no key is copied. Both delays must finish before recovery can complete.','Verify & request recovery'],
 waiting:['Recovery status','Account and wallet recovery are tracked together. Once the recovery process is completed, you will be notified via email.','Check recovery readiness'],
 'completion-email':['Confirm combined recovery','The verified account and wallet security delays have elapsed. Approve a fresh linked-device challenge, the same replacement identity and a new 8-digit email code to finalize recovery. The request-stage code cannot be reused.','Verify & complete recovery'],
 finalizing:['Recovery status','The protected service is finalizing the account and supported wallet recovery. Account access cannot be restored before its verified deadline. Wallet access requires independently finalized on-chain evidence. Once recovery is completed, you will be notified via email.','Check recovery completion'],
 unlock:['Account & wallet access recovered','Both recovery periods have elapsed, account and wallet recovery are verified, and the original device’s account sessions and wallet signing authority are revoked. The wallet keeps the same address and remains frozen until your explicit unlock approval. Agent trading requires new permissions.','Approve wallet unlock'],
 complete:['Recovery complete','Sign in with the replacement identity on this linked device, confirm your balances and enroll another recovery device. Your original device cannot regain access using its old key.','Sign in on recovered device']
};
export function mountRecoveryJourney(doc,transport=null){
 const root=doc.getElementById('recovery-journey-root');if(!root)return {open(){},close(){}};
 const names=['loadRecoveryJourney','executeRecoveryJourney','verifyRecoveryJourney'];
 const binding=pinDataMethods(transport,names),available=binding!==null,pinned=binding?.methods??null;
 let epoch=0,busy=false,state=null,observedAt=0,observedServerNow=0,tick=null,poll=null;
 const validTransport=()=>available&&binding.current();
 root.innerHTML=`<section class="recovery-progress" aria-labelledby="recovery-journey-title"><p class="recovery-small" id="recovery-journey-step"></p><h3 id="recovery-journey-title" tabindex="-1">Recovery status</h3><p id="recovery-journey-description"></p><section id="recovery-live-status" class="recovery-progress" aria-labelledby="recovery-live-title" hidden><h4 id="recovery-live-title">Current progress</h4><dl class="recovery-status-grid"><div><dt>Account recovery</dt><dd id="recovery-live-account">Awaiting protected status</dd></div><div><dt>Wallet recovery request</dt><dd id="recovery-live-wallet">Awaiting protected status</dd></div><div><dt>Combined recovery waiting period</dt><dd id="recovery-live-countdown" role="timer">No verified deadline</dd></div><div><dt>Combined eligible time (UTC)</dt><dd id="recovery-live-ready">No verified deadline</dd></div></dl><p id="recovery-live-freshness" class="recovery-small"></p><p id="recovery-live-policy" class="recovery-small"></p></section><section id="recovery-wallet-safety" class="recovery-boundary" hidden><h4>Wallet protection &amp; notification</h4><p id="recovery-freeze-status" role="status"></p><p id="recovery-completion-email" role="status"></p><p class="recovery-small">Notification goes to your currently verified registered email. No password, private key or signing secret is included.</p></section><form id="recovery-journey-form"><div id="recovery-journey-code-fields" hidden><label for="recovery-stage-code">Fresh 8-digit recovery code</label><input id="recovery-stage-code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{8}" maxlength="8" minlength="8" placeholder="00000000"><p class="recovery-small">This email code expires 15 minutes after sending. A 2-minute typing pause is allowed within its validity period. Expired or revoked device authorization must be verified again.</p></div><p id="recovery-journey-status" role="status" aria-live="polite"></p><button type="submit" data-recovery-journey-next disabled>Continue on your verified native device</button><button type="button" data-recovery-journey-cancel disabled>Cancel pending recovery</button></form><p class="recovery-small">Supported V3 wallets only. Bitcoin, Solana and older immutable profiles do not gain this recovery route. No private key, encrypted key file or seed phrase is requested. Wallet freezes govern wallet-controlled calls; existing external token allowances and exchange-held funds require separate controls.</p></section>`;
 const $=id=>doc.getElementById(id),next=root.querySelector('[data-recovery-journey-next]'),cancel=root.querySelector('[data-recovery-journey-cancel]');
 const defaultTiming=$('recovery-timing-explanation')?.textContent??'';
 function stopMonitoring(){if(tick!==null)doc.defaultView.clearInterval(tick);if(poll!==null)doc.defaultView.clearInterval(poll);tick=poll=null;}
 function duration(seconds){const parts=[];for(const [unit,size]of [['day',86400],['hour',3600],['minute',60],['second',1]]){const n=Math.floor(seconds/size);seconds%=size;if(n)parts.push(`${n} ${unit}${n===1?'':'s'}`);}return parts.join(' ')||'0 seconds';}
 // This clock only disables stale UI; it never authorizes recovery. Preserve
 // elapsed time across repeated snapshots so refresh cannot extend a deadline.
 function estimatedServerNow(){const elapsed=(doc.defaultView.performance.now()-observedAt)/1000;return Number.isFinite(elapsed)?observedServerNow+Math.max(0,elapsed):Infinity;}
 function expired(){const now=estimatedServerNow();return state&&['waiting','completion-email','finalizing'].includes(state.stage)&&(now>=state.account_expires_at||(state.wallet_expires_at>0&&now>=state.wallet_expires_at));}
 function combinedReady(){return state?.wallet_ready_at?Math.max(state.ready_at,state.wallet_ready_at):null;}
 function status(){
  if(!state){
   const timing=$('recovery-timing-explanation');if(timing)timing.textContent=defaultTiming;
   // Hidden DOM is still retained DOM. Remove the previous account's verified
   // timing and status as well as the entered authorization code.
   for(const id of ['recovery-live-account','recovery-live-wallet','recovery-live-countdown','recovery-live-ready','recovery-live-freshness','recovery-live-policy','recovery-freeze-status','recovery-completion-email'])$(id).textContent='';
   $('recovery-live-status').hidden=true;$('recovery-wallet-safety').hidden=true;$('recovery-stage-code').value='';return;
  }
  const stage=state?.stage,timing=$('recovery-timing-explanation'),ready=combinedReady();
  if(state&&timing)timing.textContent=`One combined account and wallet recovery request. Account delay: ${duration(state.ready_at-state.requested_at)}; wallet delay: ${duration(state.wallet_wait_seconds)} from its verified on-chain request. ${ready?`Combined waiting period: ${duration(ready-state.requested_at)}, eligible at ${new Date(ready*1000).toISOString()}. Overlapping delays use the later deadline, not their sum.`:'The wallet request is still preparing; an exact combined deadline cannot be verified yet.'} Recovery is not complete when the timer reaches zero: fresh approvals, protected account completion and independently finalized wallet evidence are required. Spending freezes only when the wallet request executes on-chain and remains frozen until explicit unlock approval.`;
  $('recovery-wallet-safety').hidden=!state||stage==='request-email';
  if(state){$('recovery-freeze-status').textContent=stage==='complete'?'Verified wallet freeze released after confirmed recovery and explicit unlock approval. Agent trading still requires new permissions.':state.wallet_frozen?'Verified wallet spending freeze: active. Agent trading is paused; spending remains frozen until separately approved unlocking.':'Wallet freeze is not yet verified. The initial wallet request must execute on-chain first.';
   $('recovery-completion-email').textContent={'not-queued':'Completion email: not queued; full recovery is not yet confirmed.',queued:'Completion email: durably queued for the registered email; not yet confirmed sent.',sent:'Completion email: accepted by the email provider. Check your inbox and spam folder; receipt cannot be guaranteed.','delivery-failed':'Completion email: delivery failed. Protected delivery requires review.',unavailable:'Completion email status is not verified. Delivery may be unavailable or uncertain.'}[state.completion_email];
  }
  $('recovery-live-status').hidden=!state||stage==='request-email';if(!state||stage==='request-email')return;
  $('recovery-live-account').textContent=state.account_revoked?'Recovered · original device access revoked':state.account_verification==='failed'?'Verification failed':state.server_now<state.ready_at?'Waiting for account recovery period':'Awaiting protected account completion';
  $('recovery-live-wallet').textContent={'not-submitted':'Not submitted','pending':'Preparing initial wallet request',submitted:'Request executed · awaiting recovery finality',confirmed:'Recovered · final on-chain evidence verified'}[state.wallet_request];
  const remaining=ready===null?null:Math.max(0,Math.ceil(ready-estimatedServerNow()));
  $('recovery-live-countdown').textContent=remaining===null?'Preparing wallet request · total time not yet verified':remaining?`${Math.floor(remaining/60)}:${String(remaining%60).padStart(2,'0')} remaining`:'Security delays elapsed · awaiting protected completion';
  $('recovery-live-ready').textContent=ready===null?'Awaiting verified wallet deadline':new Date(ready*1000).toISOString().replace('T',' ').replace('.000Z',' UTC');
  $('recovery-live-freshness').textContent=`Last verified service time: ${new Date(state.server_now*1000).toISOString()}. Status refreshes every 5 seconds while this screen is open.`;
  $('recovery-live-policy').textContent='The combined timer covers both verified security deadlines. Final approvals, network confirmation and delivery may add time; zero on the timer grants no account or wallet access.';
 }
 function monitor(){stopMonitoring();status();if(state&&state.stage!=='request-email')tick=doc.defaultView.setInterval(()=>render($('recovery-journey-status').textContent),1000);if(['waiting','finalizing'].includes(state?.stage)||state?.completion_email==='queued')poll=doc.defaultView.setInterval(()=>{if(!busy)void run('refresh');},5000);}
 function render(message=''){
  const stage=state?.stage,copy=content[stage];$('recovery-journey-step').textContent=copy?`Step ${stages.indexOf(stage)+1} of ${stages.length}`:'';
  $('recovery-journey-title').textContent=copy?.[0]??(busy?'Checking recovery status':'Recovery status unavailable');$('recovery-journey-description').textContent=copy?.[1]??(busy?'Please wait while your recovery request is checked.':'Recovery is unavailable on this connection. Verify your linked device again before continuing.');
  $('recovery-journey-code-fields').hidden=!['request-email','completion-email'].includes(stage);
  $('recovery-stage-code').disabled=busy||!validTransport();
  if(expired())$('recovery-stage-code').value='';
  next.textContent=busy?'Verifying protected state…':copy?.[2]??'Continue on your verified native device';next.disabled=busy||!copy||!validTransport()||expired();
  cancel.hidden=!['waiting','completion-email'].includes(stage);cancel.disabled=busy||!validTransport();
  $('recovery-journey-status').textContent=expired()?'This recovery authorization window has expired. Recheck your linked device and protected recovery status before starting another request. Expired authorization cannot approve new recovery actions; submitted wallet operations may still need confirmation.':message;status();
 }
 async function accept(value,n){
  if(n!==epoch||!validTransport())throw Error();
  const copy=publicDataSnapshot(value,['account_revoked', 'protocol', 'sessions_revoked', 'stage', 'unchanged_address', 'wallet_confirmed', 'account_verification', 'wallet_request', 'request_ref', 'requested_at', 'ready_at', 'server_now', 'wallet_wait_seconds', 'wallet_frozen', 'completion_email', 'wallet_requested_at', 'wallet_ready_at', 'account_recovered_at', 'wallet_confirmed_at', 'account_expires_at', 'wallet_expires_at']);
  if(copy.protocol!=='imortal-combined-recovery-ui-v2'||!stages.includes(copy.stage)||
   ['account_revoked','sessions_revoked','unchanged_address','wallet_confirmed','wallet_frozen'].some(k=>typeof copy[k]!=='boolean'))throw Error();
  if(!['verified','pending','failed'].includes(copy.account_verification)||!['not-submitted','pending','submitted','confirmed'].includes(copy.wallet_request)||typeof copy.request_ref!=='string'||!/^[0-9a-f]{64}$/.test(copy.request_ref)||
   ['requested_at','ready_at','server_now','wallet_requested_at','wallet_ready_at','account_recovered_at','wallet_confirmed_at','account_expires_at','wallet_expires_at'].some(k=>!Number.isSafeInteger(copy[k])||copy[k]<0||copy[k]>8640000000000)||copy.requested_at>copy.server_now||copy.ready_at<=copy.requested_at||copy.account_expires_at<=copy.ready_at)throw Error();
  if(!Number.isInteger(copy.wallet_wait_seconds)||copy.wallet_wait_seconds<1||copy.wallet_wait_seconds>604800||!['not-queued','queued','sent','delivery-failed','unavailable'].includes(copy.completion_email))throw Error();
  if(copy.wallet_requested_at===0){if(copy.wallet_ready_at!==0||copy.wallet_expires_at!==0||!['not-submitted','pending'].includes(copy.wallet_request)||copy.wallet_confirmed)throw Error();}
  else if(copy.wallet_requested_at<copy.requested_at||copy.wallet_requested_at>copy.server_now||copy.wallet_ready_at!==copy.wallet_requested_at+copy.wallet_wait_seconds||copy.wallet_expires_at<=copy.wallet_ready_at||!['submitted','confirmed'].includes(copy.wallet_request))throw Error();
  if(copy.account_revoked!==copy.sessions_revoked)throw Error();
  if(copy.account_revoked){if(copy.account_recovered_at<copy.ready_at||copy.account_recovered_at>copy.server_now||copy.account_recovered_at>=copy.account_expires_at||copy.account_verification!=='verified')throw Error();}
  else if(copy.account_recovered_at!==0)throw Error();
  if(copy.wallet_confirmed){if(!copy.wallet_ready_at||copy.wallet_confirmed_at<copy.wallet_ready_at||copy.wallet_confirmed_at>copy.server_now||copy.wallet_confirmed_at>=copy.wallet_expires_at||copy.wallet_request!=='confirmed'||!copy.unchanged_address)throw Error();}
  else if(copy.wallet_confirmed_at!==0||copy.wallet_request==='confirmed'||copy.unchanged_address)throw Error();
  const ready=copy.wallet_ready_at?Math.max(copy.ready_at,copy.wallet_ready_at):null,i=stages.indexOf(copy.stage);
  if(i===0&&(copy.account_revoked||copy.wallet_confirmed||copy.wallet_requested_at))throw Error();
  // Refuse an impossible combined request before any account/chain mutation.
  if(i===0&&Math.max(copy.ready_at,copy.server_now+copy.wallet_wait_seconds)>=copy.account_expires_at)throw Error();
  // Account access must not be announced recovered before BOTH wait periods.
  if(copy.account_revoked&&(ready===null||copy.account_recovered_at<ready))throw Error();
  if(ready!==null&&(ready>=copy.account_expires_at||ready>=copy.wallet_expires_at))throw Error();
  if(i>=2&&(ready===null||copy.server_now<ready))throw Error();
  if(i===2&&(copy.server_now>=copy.account_expires_at||copy.server_now>=copy.wallet_expires_at))throw Error();
  if(i>=4&&(!copy.account_revoked||!copy.wallet_confirmed))throw Error();
  if(copy.wallet_requested_at&&i<5&&!copy.wallet_frozen||i===5&&copy.wallet_frozen)throw Error();
  if(['queued','sent'].includes(copy.completion_email)&&(!copy.account_revoked||!copy.wallet_confirmed))throw Error();
  if(state&&state.stage!=='request-email'){
   if(copy.request_ref!==state.request_ref||copy.requested_at!==state.requested_at||copy.ready_at!==state.ready_at||copy.server_now<state.server_now||copy.wallet_wait_seconds!==state.wallet_wait_seconds||copy.account_expires_at!==state.account_expires_at)throw Error();
   if(state.wallet_requested_at&&(copy.wallet_requested_at!==state.wallet_requested_at||copy.wallet_ready_at!==state.wallet_ready_at||copy.wallet_expires_at!==state.wallet_expires_at))throw Error();
   if(state.account_revoked&&(!copy.account_revoked||copy.account_recovered_at!==state.account_recovered_at)||state.wallet_confirmed&&(!copy.wallet_confirmed||copy.wallet_confirmed_at!==state.wallet_confirmed_at))throw Error();
  }
  // Verification must not rewrite the already validated presentation snapshot.
  Object.freeze(copy);
  if(n!==epoch||!validTransport())throw Error();
  if(await pinned.verifyRecoveryJourney.call(transport,copy)!==true||n!==epoch||!validTransport())throw Error();
  if(state){const prior=stages.indexOf(state.stage);if(i!==prior&&i!==prior+1)throw Error();}
  observedServerNow=state?.request_ref===copy.request_ref?Math.max(estimatedServerNow(),copy.server_now):copy.server_now;
  state=Object.freeze(copy);observedAt=doc.defaultView.performance.now();monitor();
 }
 async function run(action,input={}){
  if(busy)return;busy=true;const n=++epoch;if(action!=='refresh')render();const timer=setTimeout(()=>{if(n===epoch){epoch++;busy=false;state=null;stopMonitoring();render('Recovery verification timed out. Reauthenticate and check current state before retrying an uncertain operation.');}},30000);
  try{if(!validTransport())throw Error();if(action==='load'||action==='refresh')await accept(await pinned.loadRecoveryJourney.call(transport),n);
   else{if(!state||n!==epoch||!validTransport())throw Error();
    const expected=state;
    // A person can spend minutes entering a code. Revalidate fresh protected state,
    // rather than rejecting the old display snapshot for having aged meanwhile.
    await accept(await pinned.loadRecoveryJourney.call(transport),n);
    // Initial request-email snapshots may legitimately be replaced, but an
    // already-entered approval code must never follow that replacement.
    if(n!==epoch||!validTransport()||!state)throw Error();
    if(['stage','request_ref','requested_at','ready_at','wallet_wait_seconds'].some(k=>state[k]!==expected[k])){render('Recovery status or request has changed. Review the current step and use a fresh approval code before continuing.');return;}
    const result=await pinned.executeRecoveryJourney.call(transport,{action,stage:state.stage,...input,...(state.stage==='request-email'?{scope:'account-and-wallet',start_wallet_recovery:true}:{})});
    if(action==='cancel'){if(n!==epoch||!validTransport()||result!==true)throw Error();state=null;stopMonitoring();render('Cancellation result received. Reauthenticate to confirm current account and wallet state.');return;}
    if(action==='signin'){if(n!==epoch||!validTransport()||result!==true)throw Error();state=null;stopMonitoring();render('Complete fresh sign-in on the replacement device. This screen does not issue a wallet session.');return;}
    await accept(result,n);
   }
   if(n===epoch&&action!=='refresh'){render();$('recovery-journey-title').focus({preventScroll:true});$('recovery-journey-title').scrollIntoView?.({block:'start',behavior:'smooth'});}
  }catch{if(n===epoch){state=null;stopMonitoring();render('Recovery status could not be verified. Recheck your linked device before retrying. Your account and wallet have not been marked recovered here.');}}
  finally{clearTimeout(timer);if(n===epoch){busy=false;render($('recovery-journey-status').textContent);}}
 }
 $('recovery-journey-form').addEventListener('submit',event=>{event.preventDefault();if(!state||busy||expired())return;
  const code=$('recovery-stage-code').value;$('recovery-stage-code').value='';
  if(['request-email','completion-email'].includes(state.stage)&&!/^\d{8}$/.test(code)){render('Enter the fresh 8-digit recovery-approval code.');return;}
  void run(state.stage==='complete'?'signin':'advance',{code:code||undefined,replacement:'linked'});
 });cancel.addEventListener('click',()=>{if(state&&!busy)void run('cancel');});
 render();return Object.freeze({open(){root.hidden=false;void run('load');},close(){epoch++;busy=false;state=null;stopMonitoring();root.hidden=true;$('recovery-stage-code').value='';render();}});
}
