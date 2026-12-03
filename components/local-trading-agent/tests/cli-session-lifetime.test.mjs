import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
// This suite exercises session lifetime after admission using synthetic runners.
// The separate exchange-egress denial suite exercises the real admission gate.
test.mock.module('../src/I_Mortal-provider-transport.mjs', {
 namedExports: {requireAcceptedExchangeEgress() {}},
});
const {OfficialCliMarketData} = await import('../src/official-cli-market.mjs');
const {KrakenCliPaperConnector} = await import('../src/kraken-cli-paper.mjs');
const identity=()=>({accountId:'account',agentId:'agent',ownerDeviceId:'device',sessionId:'session',deviceAuthenticated:true});
async function check(kind, change, {expectSuccess = false, revokeBeforeRun = false} = {}){
 const root=await mkdtemp(join(tmpdir(),'imortal-cli-lifetime-'));
 let caller=identity(),runs=0;
 let authorizationChecks = 0;
 const authorizeSession = async () => {
  authorizationChecks++;
  return revokeBeforeRun && authorizationChecks === 2 ? null : caller;
 };
 try{
  let invoke;
  if(kind==='official'){
   const reader=new OfficialCliMarketData({toolsRoot:fileURLToPath(new URL('../../exchange-cli-tools',import.meta.url)),authorizeSession,run:async()=>{runs++;caller=change(caller);return {stdout:JSON.stringify({code:'0',data:[{instId:'BTC-USDT',last:'100'}]})};}});
   invoke=()=>reader.ticker('native','okx','BTC/USDT');
  }else{
   const binary=join(root,'fixture');await writeFile(binary,'synthetic binary');
   const reader=new KrakenCliPaperConnector({binaryPath:binary,binarySha256:createHash('sha256').update('synthetic binary').digest('hex'),stateRoot:join(root,'state'),authorizeSession,verifyWindowsPrivateDirectory:()=>true,run:async()=>{runs++;caller=change(caller);return {stdout:JSON.stringify({mode:'paper',detail:'SYNTHETIC_PROCESS_RESULT'})};}});
   invoke=()=>reader.order('native',{market:'BTC/USD',side:'buy',quantity:'1',price:'100'});
  }
  if (expectSuccess) {
   const result = await invoke();
   if (kind === 'official') {
    assert.equal(result.source, 'official-cli');
    assert.equal(result.liveOrderSubmitted, false);
   } else {
    assert.deepEqual(result, {mode:'paper', detail:'SYNTHETIC_PROCESS_RESULT'});
   }
  } else {
   await assert.rejects(invoke,/^Error: VERIFIED_NATIVE_SESSION_REQUIRED$/);
  }
  assert.equal(runs, revokeBeforeRun ? 0 : 1);
 }finally{await rm(root,{recursive:true,force:true});}
}
test('official public CLI withholds output after native session revocation',()=>check('official',()=>null));
test('official public CLI withholds output after in-place identity rotation',()=>check('official',caller=>{caller.sessionId='rotated';return caller;}));
test('paper CLI withholds output after native session revocation without retry',()=>check('paper',()=>null));
test('paper CLI binds the session lifetime as well as account and device',()=>check('paper',caller=>{caller.sessionId='rotated';return caller;}));
test('official CLI returns market data for a current session',()=>check('official',caller=>caller,{expectSuccess:true}));
test('paper CLI returns a simulated order for a current session',()=>check('paper',caller=>caller,{expectSuccess:true}));
test('official CLI does not run after pre-execution revocation',()=>check('official',caller=>caller,{revokeBeforeRun:true}));
test('paper CLI does not run after pre-execution revocation',()=>check('paper',caller=>caller,{revokeBeforeRun:true}));
