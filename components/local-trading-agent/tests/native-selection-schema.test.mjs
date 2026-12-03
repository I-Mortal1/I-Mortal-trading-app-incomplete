import test from 'node:test';
import assert from 'node:assert/strict';
import {allowsNativeSigningRequest} from '../src/native-signing-route-policy.mjs';
import {createWorkerDispatcher} from '../src/native-worker.mjs';
const id='11111111-1111-4111-8111-111111111111';
const cases=[
 ['signer',{signer:'forged'}],['account',{accountId:'forged'}],['grant',{grant:{mode:'live'}}],
 ['mode',{mode:'unrestricted'}],['stop',{action:'stop'}],['expiry',{tradeExpiry:'forever'}],
 ['network-array',{network:[]}],['network-empty',{network:''}]
].map(([name,selection])=>[name,'chat-agent-start',{selection}]);
for(const amount of ['0','01','1e3','-1','1.1234567890123456789','١'])cases.push(['amount-'+amount,'chat-transaction-prepare',{intent:{action:'send',amount}}]);
for(const [name,method,payload] of cases)test('closed selection/amount denial '+name+' precedes hooks',async()=>{
 assert.equal(allowsNativeSigningRequest(method,payload),false);let calls=0;
 const dispatch=createWorkerDispatcher({allowedOrigin:'https://wallet.example',service:{},nativeHost:{requestTradingAuthorization:async()=>null},getSession:async()=>{calls++;return 'native';},verifyReleaseCurrent:async()=>{calls++;return true;}});
 const reply=await dispatch({sourceOrigin:'https://wallet.example',message:{channel:'imortal.trading.v1',id,method,payload}});
 assert.equal(reply?.error,'SIGNING_ROUTE_REQUIRED');assert.equal(calls,0);
});
test('valid connected-selection and decimal shapes remain data, not authority',()=>{
 assert(allowsNativeSigningRequest('chat-agent-start',{selection:{action:'start',exchangeId:'uniswap',network:'Ethereum',mode:'paper',tradeExpiry:'1h'}}));
 for(const amount of ['1','0.000000000000000001','999999999999999999999999.123456789012345678'])
  assert(allowsNativeSigningRequest('chat-transaction-prepare',{intent:{action:'swap',amount}}));
});
test('amount matching consumes the entire string including final line terminators',()=>{
 for(const tail of ['\n','\r','\r\n','\u2028','\u2029'])assert.equal(allowsNativeSigningRequest('chat-transaction-prepare',{intent:{action:'send',amount:'1'+tail}}),false);
});
