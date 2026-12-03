// Display only. Never an authorization, balance oracle or transaction quote.
export function performanceView(state,{hidden=false,now=Date.now()}={}){
 const valid=x=>typeof x==='number'&&Number.isFinite(x),money=x=>hidden?'••••••':valid(x)?new Intl.NumberFormat(undefined,{style:'currency',currency:'USD',maximumFractionDigits:2}).format(x):'$—';
 const percent=x=>hidden?'••••':valid(x)?`${x>=0?'+':''}${x.toFixed(2)}%`:'—%';
 const rows=Array.isArray(state?.history)&&state.history.length<=1026?state.history:[];
 let previous=-Infinity;
 const verified=rows.every(p=>p&&Number.isSafeInteger(p.at)&&p.at>previous&&(previous=p.at)>0&&p.at<=now/1000&&valid(p.valueUsd)&&p.valueUsd>=0);
 let path='';
 if(!hidden&&verified&&rows.length>1){
  const first=rows[0].at,last=rows.at(-1).at,min=Math.min(...rows.map(p=>p.valueUsd)),max=Math.max(...rows.map(p=>p.valueUsd));
  path=rows.map((p,i)=>`${i?'L':'M'}${((p.at-first)/(last-first)*800).toFixed(2)},${(max===min?140:260-(p.valueUsd-min)/(max-min)*240).toFixed(2)}`).join(' ');
 }
 const metrics=state?.metrics??{},fields={};
 for(const [name,key]of[['unrealised','unrealised'],['realized','realized'],['total','totalReturn']])fields[name]={value:money(metrics[key+'Usd']),percent:percent(metrics[key+'Percent'])};
 return {pnl:money(state?.periodPnlUsd)+' PNL',percent:hidden?'••••••':percent(state?.periodReturnPercent),fields,path,
  chartMessage:hidden?'Balance history hidden.':path?'':'No verified account history for this range.'};
}
