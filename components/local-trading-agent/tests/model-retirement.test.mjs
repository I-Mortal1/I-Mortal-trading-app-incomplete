// I_Mortal isolated retirement fixtures. No native attestation or live credentials.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes,randomUUID} from 'node:crypto';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {rmSync} from 'node:fs';
import {mkdtempSync} from './private-temp.mjs';
import {TeeModelCompletion} from '../src/tee-model-completion.mjs';
import {createModelCompletionReceiver} from '../src/model-completion-receiver.mjs';
import {createBankrModelBroker} from '../src/bankr-model-broker.mjs';
import {ModelCompletionLedger} from '../src/model-completion-ledger.mjs';
import {softwareInspection} from './inspection-fixture.mjs';

const caller=Object.freeze({accountId:'account',agentId:'agent',ownerDeviceId:'device',sessionId:'session'});
const wire=JSON.stringify({purpose:'conversation',model:'fixture',privacy:'private',messages:[{role:'system',content:'Fixture policy'},{role:'user',content:'Status'}]});
const data=()=>({choices:[{message:{role:'assistant',content:'Available'}}]});
const reply=(command)=>({protocol:'imortal-model-completion-result-v1',requestId:command.requestId,requestDigest:command.requestDigest,caller,data:data()});
const denied=/^Error: PROTECTED_MODEL_COMPLETION_REQUIRED$/;
const deferred=()=>{let resolve,reject;const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});return {promise,resolve,reject};};
const flush=()=>new Promise(resolve=>setImmediate(resolve));

function deadline(t){
 const real=globalThis.setTimeout,timers=[];
 // Fire only the adapter deadline. Server/inspection deadlines retain real time.
 t.mock.method(globalThis,'setTimeout',(callback,ms,...args)=>{
  if(ms!==30000)return real(callback,ms,...args);
  const handle=real(()=>{},ms);handle.unref();timers.push({callback,args,handle});return handle;
 });
 t.after(()=>{for(const {handle} of timers)clearTimeout(handle);});
 return (index=0)=>{assert(timers[index]);const {callback,args,handle}=timers[index];clearTimeout(handle);callback(...args);};
}

test('late authentication after timeout cannot admit a gateway command',async t=>{
 const expire=deadline(t),entered=deferred(),authentication=deferred();let checks=0,executions=0;
 const client=new TeeModelCompletion({authenticate:async()=>{entered.resolve();return authentication.promise;},gateway:{verifyCurrentChannel:async()=>{checks++;return true;},executeModelCompletion:async(_,command)=>{executions++;return reply(command);}}});
 const operation=client.complete('native',wire),rejected=assert.rejects(operation,denied);
 await entered.promise;expire();await rejected;authentication.resolve(caller);await flush();
 assert.equal(checks,0);assert.equal(executions,0);
});

test('retained authorization cannot reauthenticate after a provider timeout',async t=>{
 const expire=deadline(t),entered=deferred(),provider=deferred();let authorize,authentications=0;
 const client=new TeeModelCompletion({authenticate:async()=>{authentications++;return caller;},gateway:{verifyCurrentChannel:async()=>true,executeModelCompletion:async(_,command,port)=>{authorize=port.authorize;entered.resolve(command);return provider.promise;}}});
 const operation=client.complete('native',wire),rejected=assert.rejects(operation,denied),command=await entered.promise;
 expire();await rejected;const count=authentications;await assert.rejects(authorize(),denied);assert.equal(authentications,count);
 provider.resolve(reply(command));await flush();
});

test('late old results cannot release a newer account concurrency reservation',async t=>{
 const expire=deadline(t),firstReady=deferred(),secondReady=deferred(),firstProvider=deferred(),secondProvider=deferred();let executions=0;
 const client=new TeeModelCompletion({authenticate:async()=>caller,gateway:{verifyCurrentChannel:async()=>true,executeModelCompletion:async(_,command)=>{
  if(++executions===1){firstReady.resolve(command);return firstProvider.promise;}
  secondReady.resolve(command);return secondProvider.promise;
 }}});
 const first=client.complete('native',wire),firstDenied=assert.rejects(first,denied),firstCommand=await firstReady.promise;
 expire();await firstDenied;
 const second=client.complete('native',wire),secondCommand=await secondReady.promise;
 firstProvider.resolve(reply(firstCommand));await flush();
 await assert.rejects(client.complete('native',wire),denied);assert.equal(executions,2);
 secondProvider.resolve(reply(secondCommand));assert.equal(JSON.stringify(await second),JSON.stringify(data()));
});

test('client retirement blocks late credential egress and preserves durable uncertainty',async t=>{
 const expire=deadline(t),root=mkdtempSync(join(tmpdir(),'imortal-retirement-')),key=randomBytes(32),path=join(root,'ledger.db');
 let ledger=new ModelCompletionLedger({path,storageKey:key});
 t.after(()=>{ledger.close();key.fill(0);rmSync(root,{recursive:true,force:true});});
 const entered=deferred(),credential=deferred(),session=Object.freeze({fixture:true}),peer=Object.freeze({fixture:true});let authorize,remote,egress=0,lookups=0,providerStarts=0;
 const broker=createBankrModelBroker({model:'fixture',authorizeSession:async actual=>actual===session,resolveCredential:async()=>{lookups++;entered.resolve();return credential.promise;},fetchImpl:async()=>{egress++;return new Response(JSON.stringify(data()));}});
 const options={model:'fixture',ledger,policy:{maxRequestsPerDay:10,maxCostMicrousd:10,dailyCostLimitMicrousd:100,maxConcurrentRequests:1},authenticatePeer:async actual=>{assert.equal(actual,peer);return {caller,session};},verifyCurrentChannel:async()=>authorize(),inspectConnection:async(_,packet)=>softwareInspection(packet),completeModel:async(...args)=>{providerStarts++;return broker(...args);}};
 const receive=createModelCompletionReceiver(options);
 const client=new TeeModelCompletion({authenticate:async()=>caller,gateway:{verifyCurrentChannel:async()=>true,executeModelCompletion:async(_,command,port)=>{authorize=port.authorize;remote=receive(peer,JSON.stringify(command));remote.catch(()=>{});return remote;}}});
 const operation=client.complete('native',wire),rejected=assert.rejects(operation,denied);
 await entered.promise;expire();await rejected;
 credential.resolve('bk_synthetic_fixture_only');await assert.rejects(remote,denied);
 assert.equal(egress,0);assert.equal(lookups,1);assert.equal(providerStarts,1);
 ledger.close();ledger=new ModelCompletionLedger({path,storageKey:key});let retries=0;
 const retry=createModelCompletionReceiver({...options,ledger,verifyCurrentChannel:async()=>true,completeModel:async()=>{retries++;return data();}});
 const command={protocol:'imortal-model-completion-command-v1',requestId:randomUUID(),requestDigest:createHash('sha256').update(wire).digest('hex'),request:wire};
 await assert.rejects(retry(peer,JSON.stringify(command)),denied);assert.equal(retries,0);assert.equal(egress,0);
});

test('late provider rejection after timeout remains handled and private',async t=>{
 const expire=deadline(t),entered=deferred(),provider=deferred();let executions=0;
 const client=new TeeModelCompletion({authenticate:async()=>caller,gateway:{verifyCurrentChannel:async()=>true,executeModelCompletion:async()=>{executions++;entered.resolve();return provider.promise;}}});
 const operation=client.complete('native',wire),rejected=assert.rejects(operation,denied);
 await entered.promise;expire();await rejected;provider.reject(Error('SYNTHETIC_PRIVATE_PROVIDER_DETAIL'));await flush();assert.equal(executions,1);
});

test('successful completion also retires its retained authorization',async()=>{
 let authorize,authentications=0;
 const client=new TeeModelCompletion({authenticate:async()=>{authentications++;return caller;},gateway:{verifyCurrentChannel:async()=>true,executeModelCompletion:async(_,command,port)=>{authorize=port.authorize;await authorize();return reply(command);}}});
 assert.equal(JSON.stringify(await client.complete('native',wire)),JSON.stringify(data()));const count=authentications;
 await assert.rejects(authorize(),denied);assert.equal(authentications,count);
});
