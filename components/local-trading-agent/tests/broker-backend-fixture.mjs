// SOFTWARE TEST FIXTURE ONLY. No provider enrollment, attribution or live authority.
import {cexBrokerPrograms} from '../src/cex-broker-authorization.mjs';
export function softwareBrokerBackend(clock){return {
 async authorize(scope){return {...scope,program:cexBrokerPrograms[scope.exchangeId][0],providerAuthorizationRef:'b'.repeat(64),providerAccountRef:'c'.repeat(64),feeScheduleDigest:'d'.repeat(64),attributionRef:'e'.repeat(64),accountControl:'api-only-segregated',manualOrderEntryBlocked:true,ownerRevocationPreserved:true,expiresAt:clock()+1000};},
 async prepareOrder(context){return {contextDigest:context.contextDigest,orderAuthorizationRef:'a'.repeat(64),expiresAt:clock()+1000};},
 async assertOrder(){return true;},async bindOrder(){return true;},async observeOrder(){return true;}
};}
