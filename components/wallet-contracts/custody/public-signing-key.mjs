// I_Mortal public-only secp256k1 input boundary; no signing or key derivation.
import {SigningKey} from 'ethers';

export function normalizePublicSigningKey(value){
 if(typeof value!=='string'||![68,132].includes(value.length)
    ||!/^0x(?:0[23][0-9a-fA-F]{64}|04[0-9a-fA-F]{128})$/.test(value)){
  throw Error('PUBLIC_SIGNING_KEY_REQUIRED');
 }
 // The SDK also accepts private scalars. Exact public SEC1 encoding above is
 // therefore mandatory before invoking it. Never pass arbitrary key material.
 try{return SigningKey.computePublicKey(value,false);}
 catch{throw Error('PUBLIC_SIGNING_KEY_REQUIRED');}
}
