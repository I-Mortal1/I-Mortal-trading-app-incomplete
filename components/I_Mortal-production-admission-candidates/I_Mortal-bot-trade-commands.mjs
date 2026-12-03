// I_Mortal unselected public proposal codec. No execution or signer authority.
const fail=()=>{throw Error('I_MORTAL_BOT_COMMAND_CLARIFICATION_REQUIRED');};
const duration=/^(?:1h|2h|4h|8h|12h|1d|3d|1w|2w|1mo|2mo|3mo|6mo)$/;
const market=/^[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}\/[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}$/;
export function normalizeBotBudgetUsd(value){
 if(typeof value!=='string'||!/^\$(?:0|[1-9]\d{0,11})(?:\.\d{1,2})?$/.test(value))fail();
 const [whole,fraction='']=value.slice(1).split('.');
 const cents=BigInt(whole)*100n+BigInt(fraction.padEnd(2,'0'));
 if(cents<=0n)fail();
 return `${cents/100n}.${String(cents%100n).padStart(2,'0')}`;
}
// Explicit grammar, order-independent fields. Exchanges/networks must be
// independently resolved by native UI; this codec does not authenticate a catalog.
// Example (public syntax only, never a live grant):
// start bot trade duration=1h pair=ETH/USDC exchange=uniswap amount=$100 mode=paper
export function parseBotTradeCommand(message){
 if(typeof message!=='string'||message.length<1||message.length>2000||/[\x00-\x1f\x7f]/.test(message))fail();
 const input=message.trim();
 if(/^stop bot trade$/i.test(input))return Object.freeze({kind:'bot-trade-proposal-not-authority',action:'stop',target:'native-selected-bot-session'});
 if(/^check bot trade$/i.test(input))return Object.freeze({kind:'bot-trade-read-request-not-authority',action:'check',target:'native-selected-bot-session'});
 const start=/^start bot trade\s+(.+)$/i.exec(input);
 if(!start)fail();
 const fields=Object.create(null);
 for(const part of start[1].split(/ +/)){
  const token=/^(duration|pair|exchange|amount|mode|network)=([^=\s]+)$/i.exec(part);
  if(!token)fail();const key=token[1].toLowerCase();if(Object.hasOwn(fields,key))fail();fields[key]=token[2];
 }
 if(!['duration','pair','exchange','amount','mode'].every(k=>Object.hasOwn(fields,k)))fail();
 if(!duration.test(fields.duration)||!market.test(fields.pair)||fields.pair.split('/')[0]===fields.pair.split('/')[1]||
    !/^[a-z0-9][a-z0-9-]{0,39}$/.test(fields.exchange)||!['live','paper'].includes(fields.mode)||
    fields.network!==undefined&&!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$/.test(fields.network))fail();
 return Object.freeze({kind:'bot-trade-proposal-not-authority',action:'start',exchangeId:fields.exchange,
  market:fields.pair,tradeExpiry:fields.duration,budgetUsd:normalizeBotBudgetUsd(fields.amount),mode:fields.mode,
  ...(fields.network===undefined?{}:{network:fields.network})});
}
