import test from 'node:test';
import assert from 'node:assert/strict';
import {AgentDelegationSessions,isTradingSession} from '../src/trading-delegation.mjs';
test('serialized or forged handles cannot invoke grant lookups or verification',async()=>{
 let calls=0;const issuer=new AgentDelegationSessions({lookupGrant:async()=>{calls++;throw Error('must not query');},verifyGrant:async()=>{calls++;return true;},clock:()=>1700000000000});
 for(const value of [null,{},Object.freeze({}),{scope:'trade-only',appLoginAllowed:false},'trade_'+'0'.repeat(64),'public-reference'])await assert.rejects(issuer.authenticate(value),/TRADING_AUTHORIZATION_REQUIRED/);
 assert.equal(calls,0);
});
test('role detection never executes caller traps or coercion methods',()=>{
 let calls=0;const value=new Proxy({},{get(){calls++;throw Error('active');},getPrototypeOf(){calls++;throw Error('active');}});
 assert.equal(isTradingSession(value),false);assert.equal(isTradingSession({toString(){calls++;return 'trade_fake';}}),false);assert.equal(calls,0);
});
test('legacy trading strings stay excluded from owner-session routes',()=>{
 assert.equal(isTradingSession('trade_'+'0'.repeat(64)),true);
 assert.equal(isTradingSession('native-public-label'),false);
});
