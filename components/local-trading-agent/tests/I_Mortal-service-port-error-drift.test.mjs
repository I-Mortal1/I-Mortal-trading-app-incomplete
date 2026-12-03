import test from 'node:test';
import assert from 'node:assert/strict';
import {captureTradingServiceAuthentication,captureTradingServiceController,captureTradingSignerResolver,captureTradingChat,captureTradingReadPort,captureTradingHistorySource} from '../src/I_Mortal-trading-service-options.mjs';
const profiles=[
 ['authentication','authenticateCaller',()=>async()=>true,captureTradingServiceAuthentication,null,'NATIVE_HOST_INTEGRATION_REQUIRED'],
 ['controller','agentController',()=>({start:async()=>true,stop:async()=>true}),captureTradingServiceController,'start','AGENT_RUNTIME_NOT_CONFIGURED'],
 ['resolver','resolveConnectedTradingSigner',()=>async()=>true,captureTradingSignerResolver,null,'CHAT_CONNECTIONS_REQUIRED'],
 ['chat','bankrChat',()=>({respond:async()=>true}),captureTradingChat,'respond','BANKR_CONFIGURATION_REQUIRED'],
 ['read','chatMarketRead',()=>async()=>true,h=>captureTradingReadPort(h,'chatMarketRead'),null,'CHAT_DATA_UNAVAILABLE'],
 ['history','transactionHistorySource',()=>({readVerified:async()=>true}),captureTradingHistorySource,'readVerified','VERIFIED_TRANSACTION_SOURCE_REQUIRED']
];
for(const [label,key,make,capture,method,code] of profiles){
 const invoke=port=>label==='history'?port.read({},{}):method?port.invoke(method,{}):port.invoke({});
 test(label+' preserves success',async()=>{const host={verifiedOwner:async()=>true,[key]:make()};assert.equal(await invoke(capture(host)),true);});
 test(label+' preserves ordinary failure without retirement',async()=>{
  const original=Error('PUBLIC_CALLBACK_FAILURE');const fn=async()=>{throw original;};const host={verifiedOwner:async()=>true,[key]:method?{[method]:fn,...(label==='controller'?{stop:async()=>true}:{})}:fn};
  const port=capture(host);await assert.rejects(invoke(port),e=>e===original);assert.doesNotThrow(()=>port.current());
 });
 test(label+' detects replacement on rejected callback and retires after restore',async()=>{
  let calls=0;const host={verifiedOwner:async()=>true};const fn=async()=>{calls++;host[key]=make();throw Error('PUBLIC_CALLBACK_FAILURE');};
  const initial=method?{[method]:fn,...(label==='controller'?{stop:async()=>true}:{})}:fn;host[key]=initial;
  const port=capture(host);await assert.rejects(invoke(port),e=>e.message===code);host[key]=initial;
  assert.throws(()=>port.current(),e=>e.message===code);await assert.rejects(invoke(port),e=>e.message===code);assert.equal(calls,1);
 });
}
