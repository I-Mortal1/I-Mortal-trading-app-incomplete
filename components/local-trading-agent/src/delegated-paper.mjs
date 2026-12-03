import {PaperAccount} from '../../account-authentication-host/wwwroot/paper-trading.mjs';
// Explicit manual-price simulation, no exchange client or signing/broadcast path.
export function delegatedPaperAdapter(grant,account=new PaperAccount(),orders=new Map()){
 if(grant.mode!=='paper'||grant.kind!=='limit-order'||!/^[A-Z0-9]{2,12}\/USD$/.test(grant.market))throw Error('INVALID_TRADING_GRANT');
 const paperOrder=intent=>({symbol:intent.market.split('/')[0],side:intent.side,quantity:intent.amount,price:intent.price});
 return {mode:'paper',delegatedSignerAddress:grant.delegatedSigner.keyAddress,
  probe:async()=>({mode:'paper',exchangeConnected:false}),verifyTradingPermissions:async()=>true,
  checkLimit:intent=>account.checkOrder(paperOrder(intent)),
  placeLimit:async intent=>{const fill=account.order(paperOrder(intent));const order={id:intent.id,symbol:intent.market,status:'closed',filled:Number(fill.quantity),remaining:0,mode:'paper',virtualCashCents:account.cash.toString(),trades:account.orders.length,manualFill:true};orders.set(order.id,order);return order;},
  order:async id=>{if(!orders.has(id))throw Error('UNKNOWN_ORDER');return orders.get(id);},cancel:async()=>{throw Error('PAPER_ORDER_ALREADY_FILLED');},close:async()=>{}};
}
