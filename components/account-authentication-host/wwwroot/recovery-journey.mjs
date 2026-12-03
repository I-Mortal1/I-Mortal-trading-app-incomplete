import {pinDataMethods,publicDataSnapshot} from './device-operation-guard.mjs';
// Presentation only. Protected native providers own approvals, delays and finality.
const stages=['request-email','waiting','completion-email','account-recovered','wallet-pending','wallet-confirmed','unlock','complete'];
const content={
 'request-email':['Authorize account recovery','Your linked device was verified during recovery login. The protected recovery process prepares a fresh replacement-key identity on this verified linked device; it does not copy or reuse your guardian key. Enter the fresh 8-digit recovery-approval code sent by the protected service. This is separate from the 6-digit recovery-login code.','Verify & request recovery'],
 waiting:['Recovery status','Once the recovery process is completed, you will be notified via email.','Check whether recovery is ready'],
 'completion-email':['Confirm recovery again','Approve a fresh linked-device challenge, the same replacement identity and a new 8-digit email code. The request-stage code cannot be reused.','Verify & recover account'],
 'account-recovered':['Account access recovered','The original device’s account membership and older sessions are revoked. Your replacement identity needs a fresh native session. Wallet access is not yet restored. The wallet’s automatic on-chain freeze begins when its valid recovery request executes.','Continue to wallet recovery'],
 'wallet-pending':['Wallet access recovery','The protected native service obtains fresh guardian and replacement-key approvals, then submits the supported wallet recovery. Wait for the wallet’s separate security delay and independently finalized device-signing authority update.','Check wallet confirmation'],
 'wallet-confirmed':['Wallet access confirmed','The supported wallet keeps the same address. The original device’s owner and approval signing keys no longer control it; earlier guardian and agent epochs are invalid. Spending remains frozen.','Review wallet unlock'],
 unlock:['Unlock the recovered wallet','Review confirmed wallet access on this linked device, then explicitly approve unlocking. Agent trading stays disabled until you authorize new permissions.','Approve wallet unlock'],
 complete:['Recovery complete','Sign in with the replacement identity, confirm your balances and enroll another recovery device. Your original device cannot regain access using its old key.','Sign in with replacement device']
};
export function mountRecoveryJourney(doc,transport=null){
 const root=doc.getElementById('recovery-journey-root');if(!root)return {open(){},close(){}};
 const names=['loadRecoveryJourney','executeRecoveryJourney','verifyRecoveryJourney'];
 const binding=pinDataMethods(transport,names),available=binding!==null,pinned=binding?.methods??null;
 let epoch=0,busy=false,state=null,observedAt=0,tick=null,poll=null;
 const validTransport=()=>available&&binding.current();
 root.innerHTML=`<section class="recovery-progress" aria-labelledby="recovery-journey-title"><p class="recovery-small" id="recovery-journey-step"></p><h3 id="recovery-journey-title" tabindex="-1">Recovery status</h3><p id="recovery-journey-description"></p><section id="recovery-live-status" class="recovery-progress" aria-labelledby="recovery-live-title" hidden><h4 id="recovery-live-title">Current progress</h4><dl class="recovery-status-grid"><div><dt>Account verification</dt><dd id="recovery-live-account">Awaiting protected status</dd></div><div><dt>Wallet recovery request</dt><dd id="recovery-live-wallet">Awaiting protected status</dd></div><div><dt>Waiting period</dt><dd id="recovery-live-countdown" role="timer">No verified deadline</dd></div><div><dt>Ready at (UTC)</dt><dd id="recovery-live-ready">No verified deadline</dd></div></dl><p id="recovery-live-freshness" class="recovery-small"></p><p id="recovery-live-policy" class="recovery-small"></p></section><section id="recovery-wallet-safety" class="recovery-boundary" hidden><h4>Wallet protection &amp; notification</h4><p id="recovery-freeze-status" role="status"></p><p id="recovery-completion-email" role="status"></p><p class="recovery-small">Notification goes to your currently verified registered email. No password, private key or signing secret is included.</p></section><form id="recovery-journey-form"><div id="recovery-journey-code-fields" hidden><label for="recovery-stage-code">Fresh 8-digit recovery code</label><input id="recovery-stage-code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{8}" maxlength="8" minlength="8" placeholder="00000000"><p class="recovery-small">This email code expires 15 minutes after sending. A 2-minute typing pause is allowed within its validity period. Expired or revoked device authorization must be verified again.</p></div><p id="recovery-journey-status" role="status" aria-live="polite"></p><button type="submit" data-recovery-journey-next disabled>Continue on your verified native device</button><button type="button" data-recovery-journey-cancel disabled>Cancel pending recovery</button></form><p class="recovery-small">Supported V3 wallets only. Bitcoin, Solana and older immutable profiles do not gain this recovery route. No private key, encrypted key file or seed phrase is requested. Wallet freezes govern wallet-controlled calls; existing external token allowances and exchange-held funds require separate controls.</p></section>`;
 const $=id=>doc.getElementById(id),next=root.querySelector('[data-recovery-journey-next]'),cancel=root.querySelector('[data-recovery-journey-cancel]');
 const defaultTiming=$('recovery-timing-explanation')?.textContent??'';
 function stopMonitoring(){if(tick!==null)doc.defaultView.clearInterval(tick);if(poll!==null)doc.defaultView.clearInterval(poll);tick=poll=null;}
 function duration(seconds){const parts=[];for(const [unit,size]of [['day',86400],['hour',3600],['minute',60],['second',1]]){const n=Math.floor(seconds/size);seconds%=size;if(n)parts.push(`${n} ${unit}${n===1?'':'s'}`);}return parts.join(' ')||'0 seconds';}
 function status(){
  if(!state){
   const timing=$('recovery-timing-explanation');if(timing)timing.textContent=defaultTiming;
   // Hidden DOM is still retained DOM. Remove the previous account's verified
   // timing and status as well as the entered authorization code.
   for(const id of ['recovery-live-account','recovery-live-wallet','recovery-live-countdown','recovery-live-ready','recovery-live-freshness','recovery-live-policy','recovery-freeze-status','recovery-completion-email'])$(id).textContent='';
   $('recovery-live-status').hidden=true;$('recovery-wallet-safety').hidden=true;$('recovery-stage-code').value='';return;
  }
  const stage=state?.stage;
  const timing=$('recovery-timing-explanation');
  if(state&&timing)timing.textContent=`Account security delay: ${duration(state.ready_at-state.requested_at)}. Wallet recovery has a separate security delay of ${duration(state.wallet_wait_seconds)}, starting when its valid request executes on-chain. The two policy waits total at least ${duration(state.ready_at-state.requested_at+state.wallet_wait_seconds)} if performed sequentially. Approvals and independent network confirmation add time, so the total completion time cannot be guaranteed. The countdown below covers the account delay only. Wallet-controlled spending freezes when the valid wallet-recovery request executes and stays frozen until explicit unlock approval. A completion notice is queued for your registered email after verified wallet recovery; delivery status is shown separately.`;
  $('recovery-wallet-safety').hidden=!state||stages.indexOf(stage)<4;
  if(state){$('recovery-freeze-status').textContent=state.stage==='complete'?'Verified wallet freeze released after confirmed recovery and explicit unlock approval. Agent trading still requires new permissions.':state.wallet_frozen?'Verified wallet spending freeze: active. Agent trading is paused; spending remains frozen until separately approved unlocking.':'No active wallet freeze is confirmed by this status. Do not assume funds are frozen before a valid request executes on-chain.';
   $('recovery-completion-email').textContent={ 'not-queued':'Completion email: not queued; wallet recovery has not been confirmed.',queued:'Completion email: durably queued for the registered email; not yet confirmed sent.',sent:'Completion email: accepted by the email provider. Check your inbox and spam folder; receipt cannot be guaranteed.','delivery-failed':'Completion email: delivery failed. Protected delivery requires review; recovery confirmation is a separate state.',unavailable:'Completion email status is not verified. Delivery may be unavailable or uncertain; recovery confirmation is a separate state.'}[state.completion_email];
  }

  $('recovery-live-status').hidden=state?.stage!=='waiting';if(state?.stage!=='waiting')return;
  $('recovery-live-account').textContent={verified:'Verified',pending:'Pending verification',failed:'Verification failed'}[state.account_verification];
  $('recovery-live-wallet').textContent={'not-submitted':'Not submitted','pending':'Preparing request',submitted:'Submitted · awaiting confirmation',confirmed:'Confirmed'}[state.wallet_request];
  const elapsed=Math.max(0,(doc.defaultView.performance.now()-observedAt)/1000),remaining=Math.max(0,Math.ceil(state.ready_at-state.server_now-elapsed));
  $('recovery-live-countdown').textContent=remaining?`${Math.floor(remaining/60)}:${String(remaining%60).padStart(2,'0')} remaining`:'Delay elapsed · awaiting protected readiness confirmation';
  $('recovery-live-ready').textContent=new Date(state.ready_at*1000).toISOString().replace('T',' ').replace('.000Z',' UTC');
  $('recovery-live-freshness').textContent=`Last verified service time: ${new Date(state.server_now*1000).toISOString()}. Status refreshes every 5 seconds while this screen is open.`;
  $('recovery-live-policy').textContent=state.ready_at-state.requested_at>=300?'The current protected policy exceeds the requested limit of less than 5 minutes. This display cannot shorten its real deadline.':'Verified waiting period is under 5 minutes. Network finality and additional security checks may take longer.';
 }
 function monitor(){stopMonitoring();status();if(state?.stage==='waiting')tick=doc.defaultView.setInterval(status,1000);if(['waiting','wallet-pending'].includes(state?.stage)||state?.completion_email==='queued')poll=doc.defaultView.setInterval(()=>{if(!busy)void run('refresh');},5000);}
 function render(message=''){
  const stage=state?.stage,copy=content[stage];$('recovery-journey-step').textContent=copy?`Step ${stages.indexOf(stage)+1} of ${stages.length}`:'';
  $('recovery-journey-title').textContent=copy?.[0]??(busy?'Checking recovery status':'Recovery status unavailable');$('recovery-journey-description').textContent=copy?.[1]??(busy?'Please wait while your recovery request is checked.':'Recovery is unavailable on this connection. Verify your linked device again before continuing.');
  $('recovery-journey-code-fields').hidden=!['request-email','completion-email'].includes(stage);
  $('recovery-stage-code').disabled=busy||!validTransport();
  next.textContent=busy?'Verifying protected state…':copy?.[2]??'Continue on your verified native device';next.disabled=busy||!copy||!validTransport();
  cancel.hidden=!['waiting','completion-email'].includes(stage);cancel.disabled=busy||!validTransport();
  $('recovery-journey-status').textContent=message;status();
 }
 async function accept(value,n){
  if(n!==epoch||!validTransport())throw Error();
  const copy=publicDataSnapshot(value,['account_revoked', 'protocol', 'sessions_revoked', 'stage', 'unchanged_address', 'wallet_confirmed', 'account_verification', 'wallet_request', 'request_ref', 'requested_at', 'ready_at', 'server_now', 'wallet_wait_seconds', 'wallet_frozen', 'completion_email']);
  if(copy.protocol!=='imortal-recovery-journey-ui-v1'||!stages.includes(copy.stage)||
   ['account_revoked','sessions_revoked','unchanged_address','wallet_confirmed','wallet_frozen'].some(k=>typeof copy[k]!=='boolean'))throw Error();
  if(!['verified','pending','failed'].includes(copy.account_verification)||!['not-submitted','pending','submitted','confirmed'].includes(copy.wallet_request)||typeof copy.request_ref!=='string'||!/^[0-9a-f]{64}$/.test(copy.request_ref)||
   ['requested_at','ready_at','server_now'].some(k=>!Number.isSafeInteger(copy[k])||copy[k]<0||copy[k]>8640000000000)||copy.requested_at>copy.server_now||copy.ready_at<=copy.requested_at)throw Error();
  if(!Number.isInteger(copy.wallet_wait_seconds)||copy.wallet_wait_seconds<1||copy.wallet_wait_seconds>604800||!['not-queued','queued','sent','delivery-failed','unavailable'].includes(copy.completion_email))throw Error();
  if(state&&state.stage!=='request-email'&&(copy.request_ref!==state.request_ref||copy.requested_at!==state.requested_at||copy.ready_at!==state.ready_at||copy.server_now<state.server_now||copy.wallet_wait_seconds!==state.wallet_wait_seconds))throw Error();
  // Verification must not rewrite the already validated presentation snapshot.
  Object.freeze(copy);
  if(n!==epoch||!validTransport())throw Error();
  if(await pinned.verifyRecoveryJourney.call(transport,copy)!==true||n!==epoch||!validTransport())throw Error();
  const i=stages.indexOf(copy.stage);
  if(i>=3&&(copy.account_verification!=='verified'||!copy.account_revoked||!copy.sessions_revoked)||i>=5&&(!copy.wallet_confirmed||!copy.unchanged_address))throw Error();
  if(i>=4&&i<7&&!copy.wallet_frozen||i===7&&copy.wallet_frozen||i>=5&&copy.wallet_request!=='confirmed')throw Error();
  if(i<5&&['queued','sent'].includes(copy.completion_email))throw Error();
  if(state){const prior=stages.indexOf(state.stage);if(i!==prior&&i!==prior+1)throw Error();}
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
    const result=await pinned.executeRecoveryJourney.call(transport,{action,stage:state.stage,...input});
    if(action==='cancel'){if(n!==epoch||!validTransport()||result!==true)throw Error();state=null;stopMonitoring();render('Cancellation result received. Reauthenticate to confirm current account and wallet state.');return;}
    if(action==='signin'){if(n!==epoch||!validTransport()||result!==true)throw Error();state=null;stopMonitoring();render('Complete fresh sign-in on the replacement device. This screen does not issue a wallet session.');return;}
    await accept(result,n);
   }
   if(n===epoch&&action!=='refresh'){render();$('recovery-journey-title').focus({preventScroll:true});$('recovery-journey-title').scrollIntoView?.({block:'start',behavior:'smooth'});}
  }catch{if(n===epoch){state=null;stopMonitoring();render('Recovery status could not be verified. Recheck your linked device before retrying. Your account and wallet have not been marked recovered here.');}}
  finally{clearTimeout(timer);if(n===epoch){busy=false;render($('recovery-journey-status').textContent);}}
 }
 $('recovery-journey-form').addEventListener('submit',event=>{event.preventDefault();if(!state||busy)return;
  const code=$('recovery-stage-code').value;$('recovery-stage-code').value='';
  if(['request-email','completion-email'].includes(state.stage)&&!/^\d{8}$/.test(code)){render('Enter the fresh 8-digit recovery-approval code.');return;}
  void run(state.stage==='complete'?'signin':'advance',{code:code||undefined,replacement:'linked'});
 });cancel.addEventListener('click',()=>{if(state&&!busy)void run('cancel');});
 render();return Object.freeze({open(){root.hidden=false;void run('load');},close(){epoch++;busy=false;state=null;stopMonitoring();root.hidden=true;$('recovery-stage-code').value='';render();}});
}
