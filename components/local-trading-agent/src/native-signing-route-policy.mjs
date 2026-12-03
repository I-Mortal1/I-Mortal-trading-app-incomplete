// Request shape/routing only; never transaction approval or key enrollment.
import {validTradeExpiry} from '../../account-authentication-host/wwwroot/trade-expiry.mjs';
import {isNativeWireId} from './native-wire-id.mjs';
import {snapshotAgentEnvelope} from './native-request-snapshot.mjs';
const routes=new Map([['chat-transaction-prepare','manual-tee-hsm'],['chat-transaction-execute','manual-tee-hsm'],['agent-start','agent-1claw-tee'],['chat-agent-start','agent-1claw-tee']]);
export const nativeSigningRoute=method=>routes.get(method);
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&(Object.getPrototypeOf(value)===Object.prototype||Object.getPrototypeOf(value)===null);
export function allowsNativeSigningRequest(method,payload){
 if(!routes.has(method))return true;
 // Direct callers receive the same data-only boundary as worker ingress.
 // No getter/proxy/coercion may run while inspecting a routed proposal.
 try{payload=snapshotAgentEnvelope({message:{payload}}).message.payload;}
 catch{return false;}
 if(!plain(payload))return false;
 const expected=method==='chat-transaction-prepare'?'intent':method==='chat-transaction-execute'?'requestId':method==='agent-start'?'connectionId':'selection';
 if(Object.keys(payload).length!==1||!Object.hasOwn(payload,expected))return false;
 if(method==='chat-transaction-prepare'){
  const intent=payload.intent;
  if(!plain(intent)||!Object.hasOwn(intent,'action')||!['swap','sell','send','buy'].includes(intent.action)||Object.keys(intent).some(k=>!['action','network','asset','amount','recipient','outputAsset','exchangeId'].includes(k)))return false;
  if(Object.values(intent).some(value=>typeof value!=='string'||value.length<1||value.length>2048))return false;
  if(Object.hasOwn(intent,'amount')&&(/^(?:0|[1-9][0-9]{0,23})(?:\.[0-9]{1,18})?$/.exec(intent.amount)?.[0]!==intent.amount||!/[1-9]/.test(intent.amount)))return false;
 }
 if(method==='chat-agent-start'){
  const s=payload.selection, fields=['action','exchangeId','network','mode','tradeExpiry','market','limits'];
  if(!plain(s)||Object.keys(s).length!==fields.length||!fields.every(k=>Object.hasOwn(s,k))||
   !fields.filter(k=>k!=='limits').every(k=>typeof s[k]==='string'&&s[k].length>=1&&s[k].length<=2048)||
   s.action!=='start'||!['paper','live'].includes(s.mode)||!validTradeExpiry(s.tradeExpiry)||
   /^[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}\/[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}$/.exec(s.market)?.[0]!==s.market||s.market.split('/')[0]===s.market.split('/')[1]||!plain(s.limits))return false;
  const l=s.limits, keys=Object.keys(l);
  if(Object.hasOwn(l,'maxInputUnits'))return keys.length===3&&['maxInputUnits','maxTotalInputUnits','maxSlippageBps'].every(k=>Object.hasOwn(l,k))&&
   ['maxInputUnits','maxTotalInputUnits'].every(k=>typeof l[k]==='string'&&/^[1-9][0-9]{0,77}$/.exec(l[k])?.[0]===l[k])&&
   BigInt(l.maxTotalInputUnits)>=BigInt(l.maxInputUnits)&&Number.isSafeInteger(l.maxSlippageBps)&&l.maxSlippageBps>=0&&l.maxSlippageBps<=10000;
  const decimal=v=>typeof v==='string'&&/^(?:0|[1-9][0-9]{0,23})(?:\.[0-9]{1,18})?$/.exec(v)?.[0]===v&&/[1-9]/.test(v);
  const scaled=v=>{const [w,f='']=v.split('.');return w.padStart(24,'0')+f.padEnd(18,'0');};
  return ['maxNotional','maxTotalNotional'].every(k=>Object.hasOwn(l,k))&&keys.every(k=>['maxNotional','maxTotalNotional','maxAmount'].includes(k)&&decimal(l[k]))&&scaled(l.maxTotalNotional)>=scaled(l.maxNotional);
 }
 if(method==='chat-transaction-execute'||method==='agent-start')return isNativeWireId(payload[expected]);
 return true;
}
