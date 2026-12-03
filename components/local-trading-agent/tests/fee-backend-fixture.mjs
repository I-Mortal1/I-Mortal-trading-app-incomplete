// SOFTWARE FIXTURE ONLY: no real consent, escrow, protected signer or funds.
export function softwareFeeBackend(clock){return {
 async authorize(scope){return {...scope,expiresAt:clock()+60000};},
 async reserve(context){return {reservationRef:'a'.repeat(64),contextDigest:context.contextDigest,expiresAt:clock()+60000};},
 async assertReserved(){return true;},async bindOrder(){return true;},async observeOrder(){return true;}
};}
