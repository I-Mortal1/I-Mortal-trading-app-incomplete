// I_Mortal immutable public execution data; never simulation or signing authority.
import {snapshotNativeEnvelope} from './native-request-snapshot.mjs';
export function I_MortalExecutionPlan(value){
 try{return snapshotNativeEnvelope({sourceOrigin:'https://local-plan.invalid',message:value}).message;}
 catch{throw Error('INVALID_SWAP_TRANSACTION');}
}
