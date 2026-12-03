export class PaperOrderInputError extends Error {}
const scale=100000000n;
function decimal(value,digits){if(typeof value!=='string'||!new RegExp(`^\\d{1,12}(?:\\.\\d{1,${digits}})?$`).test(value))throw new PaperOrderInputError('Enter a positive amount with valid precision.');const[a,b='']=value.split('.');return BigInt(a)*10n**BigInt(digits)+BigInt(b.padEnd(digits,'0'));}
export class PaperAccount{
 constructor(){this.cash=1000000n;this.positions=new Map();this.orders=[];this.realized=0n;}
 #prepareOrder({symbol,side,quantity,price}){
  symbol=symbol.trim().toUpperCase();
  if(!/^[A-Z0-9]{1,12}$/.test(symbol)||!['buy','sell'].includes(side))throw new PaperOrderInputError('Choose an asset and order side.');
  const qty=decimal(quantity,8),cents=decimal(price,2);
  if(qty<=0n||cents<=0n)throw new PaperOrderInputError('Quantity and price must be positive.');
  const previous=this.positions.get(symbol)??{quantity:0n,cost:0n};
  const total=side==='buy'?(qty*cents+scale-1n)/scale:qty*cents/scale;
  if(side==='buy'&&total>this.cash)throw new PaperOrderInputError('Not enough virtual cash.');
  if(side==='sell'&&qty>previous.quantity)throw new PaperOrderInputError('Not enough virtual holdings.');
  return {symbol,qty,previous,total};
 }
 checkOrder(request){this.#prepareOrder(request);}
 order({symbol,side,quantity,price}){
  const {symbol:asset,qty,previous,total}=this.#prepareOrder({symbol,side,quantity,price});
  if(side==='buy'){this.cash-=total;this.positions.set(asset,{quantity:previous.quantity+qty,cost:previous.cost+total});}
  else{const cost=previous.cost*qty/previous.quantity;this.realized+=total-cost;this.cash+=total;this.positions.set(asset,{quantity:previous.quantity-qty,cost:previous.cost-cost});}
  const order={symbol:asset,side,quantity,price,valueCents:total};this.orders.push(order);return order;
 }
}
