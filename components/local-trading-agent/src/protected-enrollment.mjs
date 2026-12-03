// Native account-enrollment boundary. The injected gateway must use the actual
// attested transport and root-authorized provider permission query. Port presence
// and this sanitized response schema are not substitutes for that deployment.
import {randomUUID} from 'node:crypto';
import {digest} from './I_Mortal-public-canonical.mjs';
import {requireAcceptedExchangeEgress} from './I_Mortal-provider-transport.mjs';
import {snapshotAgentEnvelope} from './native-request-snapshot.mjs';
import {pinGateway} from './pinned-gateway.mjs';
const exact=(value,fields)=>value&&Object.getPrototypeOf(value)===Object.prototype&&Object.keys(value).sort().join(',')===[...fields].sort().join(',');
const denied=()=>{throw Error('TRADE_ONLY_PERMISSION_VERIFICATION_REQUIRED');};
export async function verifyProtectedEnrollmentPermissions(options){
 requireAcceptedExchangeEgress();
 const {gateway,caller,exchangeId,network,configuration,clock}=options;
 if(typeof clock!=='function')denied();
 const port=pinGateway(gateway,['verifyEnrollmentPermissions'],'TRADE_ONLY_PERMISSION_VERIFICATION_REQUIRED');
 const before=clock();if(!Number.isSafeInteger(before)||before<0)denied();
 const command={protocol:'imortal-tee-enrollment-permissions-v1',requestId:randomUUID(),
  accountId:caller.accountId,agentId:caller.agentId,ownerDeviceId:caller.ownerDeviceId,sessionId:caller.sessionId,
  exchangeId,network,executionRef:configuration.executionRef};
 const expected=digest(command);
 let result;
 try{result=snapshotAgentEnvelope({message:await port.invoke('verifyEnrollmentPermissions',structuredClone(command))}).message;}catch{denied();}
 const after=clock();
 if(!Number.isSafeInteger(after)||after<before||!exact(result,['protocol','commandDigest','verified','checkedAt','expiresAt'])
   ||result.protocol!=='imortal-tee-enrollment-permissions-result-v1'||result.commandDigest!==expected||result.verified!==true
   ||!Number.isSafeInteger(result.checkedAt)||!Number.isSafeInteger(result.expiresAt)
   ||result.checkedAt<before||result.checkedAt>after||result.expiresAt<=after||result.expiresAt>result.checkedAt+120000)denied();
 port.current();
 return Object.freeze({commandDigest:expected,checkedAt:result.checkedAt,expiresAt:result.expiresAt});
}
export function requireCurrentEnrollmentPermissions(evidence,now){
 if(!Number.isSafeInteger(now)||now<evidence.checkedAt||now>=evidence.expiresAt)denied();
}
