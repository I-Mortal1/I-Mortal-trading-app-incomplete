export function createListingPriceFeed({getTokens,isOpen,onQuotes,fetcher=fetch}){
 let controller=null,epoch=0,pending=false,again=false;const checked=new Map();
 async function refresh(){
  if(!isOpen())return;
  const tokens=getTokens(),cached=tokens.map(t=>checked.get(t.detailKey)).filter(entry=>entry&&Date.now()-entry.at<20000).map(entry=>entry.quote);if(cached.length)onQuotes(cached);
  if(pending){again=true;return;}pending=true;const id=epoch;controller=new AbortController();const signal=controller.signal;
  try{
   const keys=[...new Set(getTokens().map(t=>t.detailKey).filter(key=>/^[a-f0-9]{64}$/.test(key??'')&&Date.now()-(checked.get(key)?.at??0)>=20000))];
   // Bound both request size and concurrency; every loaded page participates.
   let cursor=0;
   async function worker(){while(cursor<keys.length&&id===epoch&&!signal.aborted){const batch=keys.slice(cursor,cursor+=50);
    try{
     const response=await fetcher('/market/prices?'+new URLSearchParams({keys:batch.join(',')}),{cache:'no-store',credentials:'omit',redirect:'error',signal:AbortSignal.any([signal,AbortSignal.timeout(20000)])});
     if(!response.ok)throw Error('Price feed unavailable');const quotes=await response.json();if(!Array.isArray(quotes))throw Error('Invalid prices');
     if(id!==epoch||!isOpen())return;const accepted=batch.map(key=>quotes.find(q=>q.key===key)??{key,status:'unavailable',priceUsd:null,message:'Price omitted by provider; retrying automatically'});for(const quote of accepted)checked.set(quote.key,{at:Date.now(),quote});onQuotes(accepted);
    }catch{if(id!==epoch||signal.aborted)return;onQuotes(batch.map(key=>({key,status:'unavailable',priceUsd:null,message:'Price feed unavailable; retrying automatically'})));}
   }}
   await Promise.all([worker(),worker()]);
  }finally{if(id===epoch){pending=false;controller=null;if(again){again=false;void refresh();}}}
 }
 function stop(){epoch++;controller?.abort();controller=null;pending=false;again=false;checked.clear();}
 return {refresh,stop};
}
