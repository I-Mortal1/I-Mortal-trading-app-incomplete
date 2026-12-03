export function createCoinHistoryReader(fetcher=fetch){
 const cache=new Map(),pending=new Map();
 const identity=token=>JSON.stringify([token.detailKey,token.network,token.address||'',token.url,token.symbol]);
 const keyFor=(token,range)=>identity(token)+':'+range;
 function peek(token,range){const entry=cache.get(keyFor(token,range));return entry&&Date.now()-entry.at<(entry.data.prices.length>=2?300000:5000)?entry.data:null;}
 async function load(token,range='1d'){
  if(!/^[a-f0-9]{64}$/.test(token?.detailKey??'')||!['1h','1d','1w','1m','1y','all'].includes(range))throw Error('Invalid coin history reference.');
  const key=keyFor(token,range),entry=cache.get(key);
  if(entry&&Date.now()-entry.at<(entry.data.prices.length>=2?30000:5000))return entry.data;
  if(pending.has(key))return pending.get(key);
  const task=(async()=>{
   const response=await fetcher('/market/coins/'+token.detailKey+'/history?range='+range,{credentials:'omit',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(12000)});
   if(!response.ok)throw Error('Price history provider unavailable.');const data=await response.json();
   if(!Array.isArray(data.prices)||identity(data.token??{})!==identity(token)||data.range&&data.range!==range)throw Error('Chart identity could not be verified.');
   const points=new Map();for(const point of data.prices)if(Number.isFinite(point.at)&&point.at>0&&point.at<=Date.now()+300000&&Number.isFinite(point.price)&&point.price>0)points.set(point.at,point);
   const result={...data,prices:[...points.values()].sort((a,b)=>a.at-b.at)};
   if(result.prices.length<2&&result.retryAfterSeconds&&entry?.data.prices.length>=2&&Date.now()-entry.at<300000)return {...entry.data,chartSource:'Cached '+entry.data.chartSource,notes:[...(entry.data.notes??[]),'Showing recent cached history while the provider recovers.'],retryAfterSeconds:result.retryAfterSeconds};
   if(cache.size>=96)cache.delete(cache.keys().next().value);cache.set(key,{data:result,at:Date.now()});return result;
  })();pending.set(key,task);try{return await task;}finally{pending.delete(key);}
 }
 return {load,peek};
}
