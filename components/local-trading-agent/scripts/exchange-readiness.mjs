// Source/SDK inventory only. No authentication, credential loading or network.
import ccxt from 'ccxt';
import {permissionEndpoints} from '../src/permissions.mjs';
import catalog from '../../account-authentication-host/wwwroot/exchange-catalog.json' with {type:'json'};
const entries=[];
for(const provider of catalog.providers){
 const entry={exchangeId:provider.id,category:provider.category,accountPermissionsVerified:false,attestedSignerDeploymentVerified:false,liveSigningEnabled:false};
 if(provider.category==='cex'){
  const endpoint=permissionEndpoints[provider.id];let present=false;
  if(endpoint?.method){const client=new ccxt[provider.id]();try{present=typeof client[endpoint.method]==='function';}finally{await client.close();}}
  entry.permissionEndpointPresentInPinnedSdk=present;
  entry.blockers=provider.id==='robinhood'?['attested-robinhood-gateway-and-protected-enrollment','provider-permission-evidence']:provider.id==='bitget'?['spot-specific-permission-policy','protected-credential-executor']:provider.id==='okx'?['protected-policy-restricting-broad-trade-and-transfer-scope','protected-credential-executor']:['authenticated-account-permission-query','protected-credential-executor'];
 }else entry.blockers=['current-chain-deployment-and-router-verification','current-delegated-signer-policy-and-budget','protected-execution-and-transaction-simulation'];
 entries.push(entry);
}
console.log(JSON.stringify({scope:'source-and-sdk-inventory-not-account-verification',networkRequestsMade:false,productionReady:false,liveSigningEnabled:false,exchanges:entries},null,2));
