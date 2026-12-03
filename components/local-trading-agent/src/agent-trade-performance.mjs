import {digest} from './I_Mortal-public-canonical.mjs';
import {snapshotAgentEnvelope} from './native-request-snapshot.mjs';
import {validAgentTradePerformance} from '../../account-authentication-host/wwwroot/agent-trade-performance.mjs';

export function projectAgentTradePerformance(scope, ledger, now) {
 const snapshot = value => snapshotAgentEnvelope({message:value}).message;
 const request = snapshot(scope);
 const envelope = snapshot(ledger);
 const {rows, scopeDigest, observedAt: emptyObservedAt} = envelope;
 const expected = digest(request);
 if (scopeDigest !== expected ||
     !Array.isArray(rows) || rows.length > 128)
  throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
 if (!rows.length) {
  const performance = Object.freeze({active:false,observedAt:emptyObservedAt});
  if (Object.keys(envelope).length !== 3 || !validAgentTradePerformance(performance,now))
   throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
  return Object.freeze({scopeDigest:expected,performance});
 }
 if (Object.keys(envelope).length !== 2) throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
 const allocations = new Set();
 let currency, observedAt = now, principal = 0n, pnl = 0n;
 for (const row of rows) {
  const {allocationRef, ...value} = row ?? {};
  if (typeof allocationRef !== 'string' || allocationRef.length !== 64 || !/^[a-f0-9]{64}$/.test(allocationRef) || allocationRef === '0'.repeat(64)
      || allocations.has(allocationRef) || value.active === false || !validAgentTradePerformance(value,now)
      || currency !== undefined && value.currency !== currency)
   throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
  allocations.add(allocationRef);
  currency = value.currency;
  observedAt = Math.min(observedAt,value.observedAt);
  principal += BigInt(value.principalMinor);
  pnl += BigInt(value.pnlMinor);
 }
 const performance = Object.freeze({currency,observedAt,principalMinor:String(principal),pnlMinor:String(pnl)});
 if (!validAgentTradePerformance(performance,now)) throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
 return Object.freeze({scopeDigest:expected,performance});
}
