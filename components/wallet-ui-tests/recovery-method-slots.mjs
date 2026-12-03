// Synthetic transport methods only; no device, email or account services.
import assert from 'node:assert/strict';import{JSDOM}from'jsdom';import{pathToFileURL}from'node:url';import{resolve}from'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url),{createLinkedDeviceAccess}=await import(new URL('linked-device-access.mjs',root)),wait=()=>new Promise(r=>setTimeout(r,20));
const names=['authenticateDevice','verifyLinkedDevice','sendRecoveryLoginCode','completeRecoveryLogin','verifySession','listLinkedDevices','revokeLinkedDevice','removeRevokedDevice','beginRecovery'];
let cases=0;
for(const mode of ['own-getter','inherited-getter','late-getter','new-prototype']){
 let getters=0,calls=0,state;const base=Object.fromEntries(names.map(name=>[name,async()=>{calls++;return{};}]));
 let transport=base;
 if(mode.endsWith('getter')&&mode!=='late-getter'){Object.defineProperty(base,'authenticateDevice',{get(){getters++;return async()=>{calls++;return{};};}});if(mode==='inherited-getter')transport=Object.create(base);}
 if(mode==='new-prototype')transport=Object.create(base);
 const api=createLinkedDeviceAccess(transport,s=>state=s);
 if(mode==='late-getter')Object.defineProperty(base,'authenticateDevice',{get(){getters++;return async()=>{calls++;return{};};}});
 if(mode==='new-prototype')Object.setPrototypeOf(transport,{...base});
 await api.start();assert.equal(getters,0,mode+' must not invoke getters');assert.equal(calls,0);assert.equal(state.available,false);api.reset();cases++;
}
for(const file of ['combined-recovery.mjs','recovery-journey.mjs']){
 const {mountRecoveryJourney}=await import(new URL(file,root));
 for(const mode of ['getter','late-getter','during-load','inherited-valid']){
  let getters=0,loads=0,verifications=0;
  const value={protocol:file==='combined-recovery.mjs'?'imortal-combined-recovery-ui-v2':'imortal-recovery-journey-ui-v1',stage:'request-email',account_revoked:false,sessions_revoked:false,wallet_confirmed:false,unchanged_address:false,account_verification:'verified',wallet_request:'pending',request_ref:'a'.repeat(64),requested_at:1700000000,ready_at:1700000240,server_now:1700000000,wallet_wait_seconds:240,wallet_frozen:false,completion_email:'not-queued',...(file==='combined-recovery.mjs'?{wallet_requested_at:0,wallet_ready_at:0,account_recovered_at:0,wallet_confirmed_at:0,account_expires_at:1700007200,wallet_expires_at:0}:{})};
  const base={tag:'receiver',async loadRecoveryJourney(){assert.equal(this.tag,'receiver');loads++;if(mode==='during-load')Object.defineProperty(base,'verifyRecoveryJourney',{get(){getters++;return async()=>true;}});return value;},async executeRecoveryJourney(){throw Error('NO_WRITE_EXPECTED');},async verifyRecoveryJourney(){assert.equal(this.tag,'receiver');verifications++;return true;}};
  const getter=()=>{getters++;return async()=>{loads++;return value;};};
  if(mode==='getter')Object.defineProperty(base,'loadRecoveryJourney',{get:getter});
  const transport=mode==='inherited-valid'?Object.create(base):base;
  const dom=new JSDOM('<div id="recovery-journey-root" hidden></div>',{url:'https://wallet.invalid/',runScripts:'outside-only'}),d=dom.window.document,api=mountRecoveryJourney(d,transport);
  if(mode==='late-getter')Object.defineProperty(base,'loadRecoveryJourney',{get:getter});
  api.open();await wait();assert.equal(getters,0,file+' '+mode);
  assert.equal(loads,mode==='getter'||mode==='late-getter'?0:1);assert.equal(verifications,mode==='inherited-valid'?1:0);
  assert.equal(d.querySelector('[data-recovery-journey-next]').disabled,mode!=='inherited-valid');api.close();dom.window.close();cases++;
 }
}
console.log(`Passed ${cases} recovery transport getter, prototype-substitution and inherited-method cases. Synthetic providers only.`);
