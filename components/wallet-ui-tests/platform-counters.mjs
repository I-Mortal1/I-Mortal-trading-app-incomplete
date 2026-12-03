import assert from 'node:assert/strict';
import {presentStatistics} from '../account-authentication-host/wwwroot/platform-counters.mjs';
const development=presentStatistics({registeredUsers:23,scope:'development-process-only'});
assert.equal(development.count,'23');
assert.match(development.note,/Development registrations only/);
for(const invalid of [-1,NaN,Infinity,'123',Number.MAX_SAFE_INTEGER+1,null]){
 assert.equal(presentStatistics({registeredUsers:invalid}).count,'—');
}
assert.equal(presentStatistics({registeredUsers:0,scope:'development-process-only'}).count,'0');
assert.equal(presentStatistics({totalAgentNetProfitUsd:999999}).profit,'Not available');
assert.equal(presentStatistics(null).profit,'Not available');
console.log('Passed platform counter validation: development scope, malformed totals, zero and no fabricated profit.');
