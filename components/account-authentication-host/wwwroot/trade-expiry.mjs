// Shared by browser selection, native consent and grant verification. Months
// mean UTC calendar months, clamped to the last day of the destination month.
export const tradeExpiryOptions=Object.freeze([
 ['1h','1H'],['2h','2H'],['4h','4H'],['8h','8H'],['12h','12H'],
 ['1d','1 day'],['3d','3 days'],['1w','1 week'],['2w','2 weeks'],
 ['1mo','1 month'],['2mo','2 months'],['3mo','3 months'],['6mo','6 months']
].map(([value,label])=>Object.freeze({value,label})));
export const validTradeExpiry=value=>tradeExpiryOptions.some(option=>option.value===value);
export function tradeExpiryAt(issuedAt,selection){
 if(!Number.isSafeInteger(issuedAt)||!validTradeExpiry(selection))throw Error('INVALID_TRADE_EXPIRY');
 const count=Number.parseInt(selection,10);
 if(selection.endsWith('mo')){
  const date=new Date(issuedAt),day=date.getUTCDate();date.setUTCDate(1);date.setUTCMonth(date.getUTCMonth()+count);
  const end=new Date(date.getTime());end.setUTCMonth(end.getUTCMonth()+1);end.setUTCDate(0);
  date.setUTCDate(Math.min(day,end.getUTCDate()));
  if(!Number.isSafeInteger(date.getTime()))throw Error('INVALID_TRADE_EXPIRY');return date.getTime();
 }
 return issuedAt+count*(selection.endsWith('w')?604800000:selection.endsWith('d')?86400000:3600000);
}
export const maximumTradeExpiry=issuedAt=>tradeExpiryAt(issuedAt,'6mo');
