import test from 'node:test';
import assert from 'node:assert/strict';
const root=process.env.IMORTAL_AGENT_SOURCE??new URL('../src/',import.meta.url).href;
const {createNativeTradingHandler}=await import(new URL('native-bridge.mjs',root));
for(const mode of ['paper','live'])for(const kind of ['data','getter','changing','proxy','unknown','null'])test(`${mode} reconnect failure: ${kind}`,async()=>{
 let reads=0,approvals=0;
 const code='TRADING_AUTHORIZATION_REQUIRED';
 const values={data:Error(code),getter:Object.defineProperty({},'message',{get(){reads++;return code;}}),changing:Object.defineProperty({},'message',{get(){return ++reads===1?code:'SYNTHETIC_SECRET';}}),proxy:new Proxy({},{getOwnPropertyDescriptor(){throw Error('SYNTHETIC_SECRET');}}),unknown:Error('SYNTHETIC_SECRET'),null:null};
 const service={reconnect:async()=>{throw values[kind];}};
 const nativeHost={requestAgentTradingAuthorization:async()=>{approvals++;throw Error('OWNER_DEVICE_CONFIRMATION_REQUIRED');}};
 const handle=createNativeTradingHandler({allowedOrigin:'https://wallet.example',service,nativeHost});
 const result=await handle({sourceOrigin:'https://wallet.example',session:'native',message:{channel:'imortal.trading.v1',id:'a1234567-1234-1234-1234-123456789abc',method:'connect',payload:{exchangeId:'kraken',network:'cex',mode}}});
 assert.equal(result.ok,false);assert.equal(approvals,kind==='data'?1:0);assert.equal(reads,0);assert(!JSON.stringify(result).includes('SYNTHETIC_SECRET'));
});
