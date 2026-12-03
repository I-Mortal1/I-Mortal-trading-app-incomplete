export const sourceNames={coinmarketcap:'CoinMarketCap',geckoterminal:'GeckoTerminal',bankr:'BNKR · Bankr',kraken:'Kraken',coinbase:'Coinbase',binance:'Binance'};
export function excludedListing(token){return token.source==='pump'||(token.network==='solana'&&typeof token.address==='string'&&token.address.endsWith('pump'))||typeof token.url==='string'&&token.url.startsWith('https://pump.fun/');}
const searchName=value=>value.toLocaleLowerCase().replace(/(.)\1+/g,'$1').replace(/[^\p{L}\p{N}]/gu,'');
export function filterFeed(tokens,query,network='all',source='all'){
 const raw=query.trim().replace(/^\$+/,'').trim(),needle=raw.toLocaleLowerCase(),normalized=searchName(raw),contract=/^(0x[0-9a-fA-F]{2,128}(?:::[a-zA-Z0-9_]+){0,2}|[1-9A-HJ-NP-Za-km-z]{32,64}|(?:EQ|UQ|kQ|0Q)[a-zA-Z0-9_-]{46}|-?[0-9]:[a-fA-F0-9]{64})$/.test(raw);return tokens.filter(token=>!excludedListing(token)&&(network==='all'||token.network===network)&&(source==='all'||(token.source===source||token.sources?.includes(source)))&&(contract?(raw.startsWith('0x')&&!raw.includes('::')?token.address?.toLowerCase()===needle:token.address===raw):[token.name,token.symbol,token.address,token.network].some(value=>typeof value==='string'&&(value.toLocaleLowerCase().includes(needle)||normalized.length>=4&&searchName(value).includes(normalized)))));
}
export function listingUrl(value){try{const url=new URL(value);return url.protocol==='https:'&&['coinmarketcap.com','www.geckoterminal.com','bankr.bot','www.kraken.com','www.coinbase.com','www.binance.com'].includes(url.hostname)&&url.username===''&&url.password===''&&url.port===''?url.href:null;}catch{return null;}}
export function iconUrl(value){return typeof value==='string'&&/^\/market\/icons\/[a-f0-9]{64}$/.test(value)?value:null;}

export function listingIdentity(token){
 const network=({ethereum:'eth',polygon:'polygon_pos',avalanche:'avax'}[token.network]||token.network);
 if(token.address&&network!=='unknown')return JSON.stringify(['contract',network,token.address.startsWith('0x')&&!token.address.includes('::')?token.address.toLowerCase():token.address]);
 const native={BTC:'bitcoin',XBT:'bitcoin',ETH:'eth',SOL:'solana'};
 const trustedExchange=['coinbase','binance','kraken'].includes(token.source),slug={BTC:'bitcoin',ETH:'ethereum',SOL:'solana'}[token.symbol];
 if(native[token.symbol]&&(trustedExchange||token.source==='coinmarketcap'&&token.url===`https://coinmarketcap.com/currencies/${slug}/`))return JSON.stringify(['native',native[token.symbol]]);
 return JSON.stringify(['listing',token.source,network,token.url,token.symbol]);
}
export function mergeListings(previous,incoming){
 const rows=new Map();
 for(const token of [...previous,...incoming]){
  const key=listingIdentity(token),old=rows.get(key);if(!old){rows.set(key,token);continue;}
  const sources=[...new Set([...(old.sources??[old.source]),...(token.sources??[token.source])])];
  const oldFresh=hasFreshPrice(old),newFresh=hasFreshPrice(token);
  // Never let metadata preference pin a superseded quote or pair a quote with another lookup key.
  const winner=newFresh&&(!oldFresh||Date.parse(token.observedAt)>=Date.parse(old.observedAt))?token:oldFresh?old:
   token.contractStatus==='confirmed'||old.network==='unknown'&&token.network!=='unknown'?token:old;
  rows.set(key,{...winner,sources,icon:(token.contractStatus==='confirmed'?token.icon:null)||winner.icon||old.icon||token.icon,
   projectId:old.projectId||token.projectId||([old,token].find(t=>t.source==='coinmarketcap')?.url?'coinmarketcap:'+[old,token].find(t=>t.source==='coinmarketcap').url:null), catalogListed:old.catalogListed||token.catalogListed||sources.includes('coinmarketcap'),
   marketRank:token.marketRank??old.marketRank,activeMarket:token.activeMarket??old.activeMarket,coinMarketCapId:token.coinMarketCapId??old.coinMarketCapId,
   contractStatus:old.contractStatus==='confirmed'||token.contractStatus==='confirmed'?'confirmed':winner.contractStatus});
 }
 return [...rows.values()];
}
export function hasFreshPrice(token){const at=Date.parse(token?.observedAt);return typeof token?.priceUsd==='number'&&Number.isFinite(token.priceUsd)&&token.priceUsd>0&&Number.isFinite(at)&&Date.now()-at<=90000&&at<=Date.now()+5000;}

// Catalog membership is evidence of identity, not an endorsement or safety guarantee.
export function projectListings(tokens,query,network='all',source='all'){
 const eligible=filterFeed(tokens,query,network,source).filter(token=>iconUrl(token.icon)&&(token.contractStatus==='confirmed'||token.source==='coinmarketcap'||token.catalogListed));
 const projects=new Map();
 for(const token of eligible){
  const slug=token.source==='coinmarketcap'&&/^https:\/\/coinmarketcap\.com\/currencies\/([a-z0-9_-]+)\/$/.exec(token.url)?.[1];
  const key=token.projectId||(slug?'coinmarketcap:'+token.url:listingIdentity(token));
  const old=projects.get(key);
  // A project row always retains one complete deployment and its matching price lookup.
  if(!old||token.source==='coinmarketcap'&&old.source!=='coinmarketcap')projects.set(key,token);
 }
 const active=t=>t.activeMarket===false?0:t.activeMarket===true?2:1;
 return [...projects.values()].sort((a,b)=>active(b)-active(a)||(query.trim()?Number(hasFreshPrice(b))-Number(hasFreshPrice(a)):0)||(a.marketRank??Infinity)-(b.marketRank??Infinity)||0);
}
