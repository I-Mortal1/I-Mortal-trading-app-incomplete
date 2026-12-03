import {types} from 'node:util';
const ambientFetch = globalThis.fetch;

export function requireAcceptedExchangeEgress() {
 throw Error('TEE_PROTECTED_EGRESS_REQUIRED');
}

export function isExplicitProviderTransport(transport) {
 return typeof transport === 'function'
  && !types.isProxy(transport)
  && transport !== ambientFetch
  && transport !== globalThis.fetch;
}
// Configuration presence only; native transport admission remains mandatory.
// An injected function is not proof of OS/TEE isolation or provider authority.
export function requireProviderTransport(transport){
 if(!isExplicitProviderTransport(transport))throw Error('BANKR_CONFIGURATION_REQUIRED');
}
