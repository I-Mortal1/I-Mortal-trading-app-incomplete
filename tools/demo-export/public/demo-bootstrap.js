(()=>{
 document.documentElement.dataset.demoKeyboard="true";
 const nativeFetch=window.fetch.bind(window),reply=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{'Content-Type':'application/json'}});
 const ready=Promise.all([nativeFetch('/demo-market.json').then(r=>r.json()),nativeFetch('/demo-networks.json').then(r=>r.json())]);
 const points=(price,range='1d')=>{const span=({'1h':3600000,'1d':86400000,'1w':604800000,'1m':2592000000,'1y':31536000000,all:63072000000})[range]||86400000;return Array.from({length:96},(_,i)=>({at:Date.now()-span+span*i/95,price:price*(.94+.06*i/95+.018*Math.sin(i*.2)+.006*Math.cos(i*.7))}));};
 window.fetch=async(input,options={})=>{
  const url=new URL(input&&typeof input.url==='string'?input.url:input,location.href),path=url.pathname;
  const requestedMethod=options.method;
  const method=String(requestedMethod===undefined?(input?.method??'GET'):requestedMethod).toUpperCase();
  if(url.origin!==location.origin)return reply({message:'This is an interactive UI demo. External account connections are disabled.'},409);
  if(path==='/auth/web/recovery/status')return reply({protocol:'imortal-recovery-ui-v1',available:false});
  if(path==='/auth/web/session')return reply({},401);
  if(path==='/auth/web/devices/qr/status')return reply({available:false,code:'DEVICE_ENROLLMENT_UNAVAILABLE'});
  if(path==='/auth/web/csrf')return reply({token:'ui-demo-only'});
  if(path.startsWith('/auth/')||path.startsWith('/api/')||path.startsWith('/native/')||method!=='GET')return reply({message:'UI review only. No account, API key, signer or live trading service is connected.'},409);
  if(!path.startsWith('/market/'))return nativeFetch(input,{...options,method});
  const [tokens,networks]=await ready;const now=new Date().toISOString();
  if(path==='/market/networks')return reply(networks);
  if(path==='/market/search/warm')return reply({});
  if(path==='/market/feed'||path==='/market/search'||path==='/market/catalog'){
   const q=(url.searchParams.get('q')||'').replace(/^\$/,'').toLowerCase(),network=url.searchParams.get('network')||'all';
   const rows=tokens.filter(t=>(network==='all'||t.network===network)&&(!q||[t.name,t.symbol,t.address].some(x=>x.toLowerCase().includes(q)))).map(t=>({...t,observedAt:now}));
   const page=Math.max(1,Number(url.searchParams.get('page'))||1),nextPage=rows.length>page*100?page+1:null;return reply({tokens:rows.slice((page-1)*100,page*100),observedAt:now,sources:[{source:'coinmarketcap',status:'available',count:Math.min(100,Math.max(0,rows.length-(page-1)*100)),hasMore:!!nextPage,nextPage,coverage:'Illustrative UI demo. This is a saved market snapshot, not a live trading feed.'}]});
  }
  if(path==='/market/prices')return reply((url.searchParams.get('keys')||'').split(',').map(key=>{const t=tokens.find(t=>t.detailKey===key);return{key,status:t?.priceUsd>0?'live':t?'unquoted':'unavailable',priceUsd:t?.priceUsd,source:'Demo snapshot',observedAt:now,message:'Demonstration data'};}));
  if(path==='/market/price'){
   const t=tokens.find(t=>t.detailKey===url.searchParams.get('key'))||tokens.find(t=>t.network===url.searchParams.get('network')&&(url.searchParams.get('address')?t.address.toLowerCase()===url.searchParams.get('address').toLowerCase():t.symbol===url.searchParams.get('symbol')));
   return t?reply({network:t.network,address:t.address,symbol:t.symbol,priceUsd:t.priceUsd,source:'Demo snapshot',observedAt:now}):reply({message:'Not included in this UI demo'},404);
  }
  const match=/^\/market\/coins\/([a-f0-9]{64})(?:\/(history|stats))?$/.exec(path);
  if(match){const token=tokens.find(t=>t.detailKey===match[1]);if(!token)return reply({},404);const range=url.searchParams.get('range')||'1d',base={token,range,priceUsd:token.priceUsd,marketCapUsd:token.marketCapUsd,fullyDilutedValuationUsd:token.marketCapUsd*1.08,volume24hUsd:token.marketCapUsd*.035,observedAt:now,source:'Demo data',notes:['Illustrative UI review data. Portfolio balances, returns and charts are fictional.']};
   if(match[2]==='stats')return reply(base);
   return reply({...base,prices:points(token.priceUsd,range),chartSource:'Illustrative demo chart · not live market data',high52wUsd:token.priceUsd*1.5,low52wUsd:token.priceUsd*.45,description:token.name+' market overview. Displayed here to demonstrate the I-Mortal coin interface.',networks:networks.filter(n=>n.id===token.network).map(n=>({...n,address:token.address})),links:[]});
  }
  return reply({message:'Not available in this UI mockup'},404);
 };
 document.addEventListener('click',event=>{const link=event.target.closest('a');if(!link)return;const url=new URL(link.href,location.href);if(url.origin!==location.origin){event.preventDefault();return;}if(url.pathname==='/wallet.html'||url.pathname==='/performance.html')url.searchParams.set('preview','1');else if(url.pathname==='/'){event.preventDefault();location.href='/wallet.html?preview=1';}},true);
 window.__demoReady=ready;
})();
