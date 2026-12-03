// Public market data only. Account balances and signing data never enter this cache.
export function createCoinDataReader(fetcher=fetch){
 const cache=new Map(),pending=new Map();
 const identity=t=>JSON.stringify([t?.detailKey,t?.network,t?.address||'',t?.url,t?.symbol]);
 const keyFor=(token,kind)=>identity(token)+':'+kind;
 function peek(token,kind='stats'){const entry=cache.get(keyFor(token,kind));return entry&&Date.now()-entry.at<(kind==='stats'&&!['priceUsd','marketCapUsd','fullyDilutedValuationUsd','volume24hUsd'].some(f=>typeof entry.data[f]==='number')?5000:90000)?entry.data:null;}
 async function load(token,kind='stats'){
  if(!/^[a-f0-9]{64}$/.test(token?.detailKey??'')||!['stats','details'].includes(kind))throw Error('Invalid coin reference.');
  const key=keyFor(token,kind),entry=cache.get(key);if(entry&&Date.now()-entry.at<(kind==='stats'&&!['priceUsd','marketCapUsd','fullyDilutedValuationUsd','volume24hUsd'].some(f=>typeof entry.data[f]==='number')?5000:30000))return entry.data;
  if(pending.has(key))return pending.get(key);
  const task=(async()=>{
   const response=await fetcher('/market/coins/'+token.detailKey+(kind==='stats'?'/stats':'?range=1d'),{credentials:'omit',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(kind==='stats'?8000:20000)});
   if(!response.ok)throw Error('Coin '+kind+' provider unavailable.');const data=await response.json();
   if(identity(data.token)!==identity(token))throw Error('Coin identity could not be verified.');
   for(const field of ['priceUsd','marketCapUsd','fullyDilutedValuationUsd','volume24hUsd'])if(data[field]!=null&&(!Number.isFinite(data[field])||data[field]<0))throw Error('Invalid market figure.');
   if(cache.size>=192)cache.delete(cache.keys().next().value);cache.set(key,{data,at:Date.now()});return data;
  })();pending.set(key,task);try{return await task;}finally{pending.delete(key);}
 }
 return {load,peek};
}
