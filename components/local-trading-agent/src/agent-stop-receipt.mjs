import {digest} from './I_Mortal-public-canonical.mjs';
import {snapshotAgentEnvelope} from './native-request-snapshot.mjs';

export function confirmsAgentGrantRetirement(command, response) {
 try {
  const receipt = snapshotAgentEnvelope({message:response}).message;
  return Object.keys(receipt).length === 3 &&
   receipt.protocol === 'imortal-agent-stop-result-v1' &&
   receipt.commandDigest === digest(command) && receipt.exchangeDisconnected === true;
 } catch {
  return false;
 }
}
