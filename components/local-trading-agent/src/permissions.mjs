// Provider-authenticated responses only. Never accept these objects from browser,
// QR, model output or a user checkbox. Unknown schema/permissions fail closed.
const endpointDefinitions = {
 binance:{method:'sapiGetAccountApiRestrictions',docs:'https://developers.binance.com/en/docs/wallet/account/api-key-permission'},
 coinbase:{method:'v3PrivateGetBrokerageKeyPermissions',docs:'https://docs.cdp.coinbase.com/api-reference/advanced-trade-api/rest-api/accounts/get-api-key-permissions'},
 bybit:{method:'privateGetV5UserQueryApi',docs:'https://bybit-exchange.github.io/docs/v5/user/apikey-info'},
 kraken:{method:'privatePostGetApiKeyInfo',docs:'https://docs.kraken.com/api/docs/rest-api/get-api-key-info'},
 okx:{method:'privateGetAccountConfig',docs:'https://www.okx.com/docs-v5/en/'},
 bitget:{method:'privateUtaGetV3AccountInfo',docs:'https://www.bitget.com/docs/catalog/account/account-settings'},
 kucoin:{method:'privateGetUserApiKey',docs:'https://www.kucoin.com/docs-new/api-3470130'},
 lbank:{method:'spotPrivatePostSupplementApiRestrictions',docs:'https://www.lbank.com/docs/index.html'},
 robinhood:{method:null,docs:'https://docs.robinhood.com/crypto/trading/'}
};
export const permissionEndpoints = Object.freeze(Object.fromEntries(
 Object.entries(endpointDefinitions).map(([venue, endpoint]) => [venue, Object.freeze(endpoint)])
));
const exact=(array,allowed,required)=>Array.isArray(array)&&new Set(array).size===array.length&&array.every(item=>typeof item==='string'&&allowed.includes(item))&&required.every(item=>array.includes(item));
export function tradeOnlyPermissions(id,response){
 try{
  if(id==='lbank'){const p=response.enableReading!==undefined?response:(response.error_code===0&&[true,'true'].includes(response.result)?response.data:null);return p?.enableReading===true&&p.enableSpotTrading===true&&p.enableWithdrawals===false&&Object.entries(p).every(([key,value])=>!key.startsWith('enable')||['enableReading','enableSpotTrading','enableWithdrawals'].includes(key)||value===false);}
  if(id==='binance')return response.enableReading===true&&response.enableSpotAndMarginTrading===true&&response.enableWithdrawals===false&&['enableInternalTransfer','permitsUniversalTransfer','enableMargin','enableFutures','enableVanillaOptions','enablePortfolioMarginTrading'].every(key=>response[key]===false)&&Object.entries(response).every(([key,value])=>!key.startsWith('enable')&&!key.startsWith('permits')||['enableReading','enableSpotAndMarginTrading'].includes(key)||value===false);
  if(id==='coinbase')return response.can_view===true&&response.can_trade===true&&response.can_transfer===false&&Object.entries(response).every(([key,value])=>!key.startsWith('can_')||['can_view','can_trade','can_transfer'].includes(key)||value===false);
  if(id==='bybit'){const result=response.result,p=result?.permissions;return response.retCode===0&&result.readOnly===0&&p&&Array.isArray(p.Wallet)&&exact(p.Spot,['SpotTrade'],['SpotTrade'])&&Object.entries(p).every(([key,value])=>key==='Spot'||Array.isArray(value)&&value.length===0);}
  if(id==='kraken')return Array.isArray(response.error)&&response.error.length===0&&exact(response.result?.permissions,['query-funds','query-open-trades','query-closed-trades','query-ledger','modify-trades','close-trades','create-ws-token'],['query-funds','modify-trades','close-trades']);
  // OKX Trade also authorizes funding transfers. This is not spot-only proof.
  if(id==='okx')return false;
  if(id==='kucoin')return response.code==='200000'&&exact(response.data?.permission?.split(',').map(x=>x.trim()),['General','Spot'],['General','Spot']);
  // UTA-wide permission does not prove that a classic spot key is trade-only.
  // Until a reviewed spot-specific response is available, Bitget is blocked.
  return false;
 }catch{return false;}
}
// Read-only authenticated queries only. No order, cancellation, transfer or
// withdrawal requests are used to test permission. Raw responses can contain
// API keys/account identity and must never be returned to WebView or logs.
export async function assessCexPermissions(id,client){
 const report=status=>({exchangeId:id,status,verified:status==='verified',liveSigningEnabled:false});
 if(typeof id!=='string')return {exchangeId:null,status:'unsupported-exchange',verified:false,liveSigningEnabled:false};
 if(!Object.hasOwn(permissionEndpoints,id))return report('unsupported-exchange');
 if(id==='robinhood')return report('provider-permission-evidence-required');
 if(id==='bitget')return report('spot-specific-policy-required');
 if(id==='okx')return report('protected-transfer-restriction-required');
 const endpoint=permissionEndpoints[id];
 try{
  const method=client?.[endpoint.method];
  if(typeof method!=='function')return report('authenticated-endpoint-unavailable');
  const response=await Reflect.apply(method,client,[]);
  return report(tradeOnlyPermissions(id,response)?'verified':'unsafe-or-unrecognized-permissions');
 }
 catch{return report('authenticated-query-failed');}
}
export async function checkCexPermissions(id,client){return (await assessCexPermissions(id,client)).verified;}
