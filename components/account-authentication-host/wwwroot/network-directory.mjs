let pending=null;
export function loadNetworkDirectory(){
 if(!pending)pending=fetch('/market/networks',{cache:'no-store',credentials:'omit',redirect:'error',signal:AbortSignal.timeout(5000)}).then(async response=>{
  if(!response.ok)throw Error('Network directory unavailable.');const data=await response.json();if(!Array.isArray(data))throw Error('Invalid network directory.');
  return normalizeNetworks(data);
 }).catch(async error=>{
  // A public catalog is navigation metadata only, never execution authority.
  // Keep selectors usable when the API is temporarily unavailable.
  try{
   const response=await fetch('/data/network-catalog.json',{credentials:'omit',redirect:'error',signal:AbortSignal.timeout(3000)});
   if(!response.ok)throw error;const data=await response.json();
   return normalizeNetworks([...(Array.isArray(data?.networks)?data.networks:[]),{id:'bitcoin',name:'Bitcoin'}]);
  }catch{pending=null;throw error;}
 });
 return pending;
}
export const canonicalNetwork=id=>({ethereum:'eth',polygon:'polygon_pos',avalanche:'avax',bnb:'bsc',xdai:'gnosis','sei-evm':'sei','zora-network':'zora',worldchain:'world-chain'}[id]||id);
function normalizeNetworks(rows){
 const ids=new Set(),names=new Set(),result=[];
 for(const item of rows){
  if(typeof item?.id!=='string'||!/^[a-z0-9_-]{1,100}$/.test(item.id)||typeof item.name!=='string'||!item.name.trim())continue;
  const id=canonicalNetwork(item.id),name=item.name.trim(),folded=name.toLowerCase();
  if(ids.has(id)||names.has(folded))continue;ids.add(id);names.add(folded);result.push({...item,id,name});
 }
 if(!result.length)throw Error('Invalid network directory.');return result;
}
