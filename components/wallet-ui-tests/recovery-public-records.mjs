// Synthetic status records only: no email, account writes, keys or network.
import assert from 'node:assert/strict';import{JSDOM}from'jsdom';import{pathToFileURL}from'node:url';import{resolve}from'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url),wait=()=>new Promise(r=>setTimeout(r,20));
let cases=0;
for(const file of ['combined-recovery.mjs','recovery-journey.mjs']){
 const {mountRecoveryJourney}=await import(new URL(file,root));
 for(const kind of ['valid','hidden','symbol','accessor','enumerable']){
  const value={protocol:file==='combined-recovery.mjs'?'imortal-combined-recovery-ui-v2':'imortal-recovery-journey-ui-v1',stage:'request-email',account_revoked:false,sessions_revoked:false,wallet_confirmed:false,unchanged_address:false,account_verification:'verified',wallet_request:'pending',request_ref:'a'.repeat(64),requested_at:1700000000,ready_at:1700000240,server_now:1700000000,wallet_wait_seconds:240,wallet_frozen:false,completion_email:'not-queued',...(file==='combined-recovery.mjs'?{wallet_requested_at:0,wallet_ready_at:0,account_recovered_at:0,wallet_confirmed_at:0,account_expires_at:1700007200,wallet_expires_at:0}:{})};
  if(kind==='hidden')Object.defineProperty(value,'encrypted_private_key',{value:'SYNTHETIC_NEVER_FORWARD'});
  if(kind==='symbol')value[Symbol('secret')]='SYNTHETIC_NEVER_FORWARD';
  if(kind==='enumerable')value.encrypted_private_key='SYNTHETIC_NEVER_FORWARD';
  if(kind==='accessor')Object.defineProperty(value,'stage',{get(){throw Error('ACCESSOR_MUST_NOT_RUN');}});
  let verifications=0,writes=0;
  const transport={async loadRecoveryJourney(){return value;},async verifyRecoveryJourney(record){verifications++;assert(Object.isFrozen(record));assert.equal(Reflect.ownKeys(record).filter(k=>typeof k==='symbol').length,0);return true;},async executeRecoveryJourney(){writes++;throw Error('NO_WRITE_EXPECTED');}};
  const dom=new JSDOM('<p id="recovery-timing-explanation"></p><div id="recovery-journey-root" hidden></div>',{url:'https://wallet.invalid/',runScripts:'outside-only'}),d=dom.window.document,api=mountRecoveryJourney(d,transport);
  api.open();await wait();assert.equal(verifications,kind==='valid'?1:0,file+' '+kind+' must not forward unexpected metadata');
  assert.equal(d.querySelector('[data-recovery-journey-next]').disabled,kind!=='valid');assert.equal(writes,0);api.close();dom.window.close();cases++;
 }
}
console.log(`Passed ${cases} combined/legacy recovery public-record dispatch cases. Synthetic providers only.`);
