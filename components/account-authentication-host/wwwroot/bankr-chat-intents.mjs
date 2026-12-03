import {validTradeExpiry} from './trade-expiry.mjs';
const plain=value=>value&&typeof value==='object'&&!Array.isArray(value);
export function containsChatCredentialText(value){
 const scan=value.normalize('NFKC').replace(/\p{Cf}/gu,'');
 const secretLabel=/\b(?:(?:x[ _-]?)?api[ _-]?(?:key|secret|token|passphrase)|private[ _-]?key|seed[ _-]?phrase|mnemonic|client[ _-]?secret|(?:access|refresh|auth|bearer)[ _-]?token|passphrase|password)["']?\s*[:=]/i;
 const secretFormat=/\bbk_[a-z0-9_-]{12,}|\bauthorization["']?\s*[:=]\s*["']?\s*(?:bearer|basic)\s+\S|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i;
 return secretLabel.test(scan)||secretFormat.test(scan);
}
export function safeChatMessage(value){
 if(typeof value!=='string'||!value.trim()||value.length>2000)throw Error('CHAT_MESSAGE_INVALID');
 if(containsChatCredentialText(value)||/\b0x[a-f0-9]{64}\b/i.test(value.normalize('NFKC').replace(/\p{Cf}/gu,'')))throw Error('CHAT_SECRET_REJECTED');
 return value.trim();
}
export function validateChatPlan(plan,providers){
 if(!plain(plan)||!['start','status','stop'].includes(plan.action))throw Error('CHAT_PLAN_INVALID');
 if(plan.action==='status'){if(Object.keys(plan).length!==1)throw Error('CHAT_PLAN_INVALID');return {action:'status'};}
 return validateConnectedAgentPlan(plan,providers);
}
// Deliberately narrow offline grammar. Unrecognized prose needs the configured
// Bankr interpreter or clarification; no inferred live mode or expiry.
export function parseChatCommand(message,providers){
 const text=safeChatMessage(message).toLowerCase().replace(/[.!?]+$/,'').trim();
 if(/^(?:show )?(?:agent )?status$/.test(text))return {action:'status'};
 const match=/^(start|stop) (paper|live)(?: trading)? (?:on|with) ([a-z0-9-]+)(?: (?:on|network) ([a-z0-9 -]+?))?(?: for (1h|2h|4h|8h|12h|1d|3d|1w|2w|1mo|2mo|3mo|6mo))?$/.exec(text);
 if(!match)return null;
 const [,action,mode,id,networkText,expiry]=match,provider=providers.find(p=>p.id===id||p.name.toLowerCase()===id);
 if(!provider)return null;
 const network=networkText?provider.networks.find(n=>n.toLowerCase()===networkText):provider.networks.length===1?provider.networks[0]:null;
 // Start requires structured market/limits from the reviewed Bankr proposal;
 // this older short grammar must not silently invent those missing fields.
 if(!network||action==='start')return null;
 return validateChatPlan({action,exchangeId:provider.id,network,mode,...(action==='start'?{tradeExpiry:expiry}:{})},providers);
}
export function validateChatTransaction(plan,providers=null){
 const keys=['action','network','asset','amount','recipient','outputAsset','exchangeId'];
 if(!plain(plan)||Object.keys(plan).some(k=>!keys.includes(k))||!['swap','sell','send'].includes(plan.action)||typeof plan.network!=='string'||!/^[A-Za-z0-9 _-]{1,80}$/.test(plan.network)||typeof plan.asset!=='string'||!/^native$|^0x[\da-fA-F]{40}$|^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(plan.asset)||typeof plan.amount!=='string'||!/^(?:0|[1-9]\d{0,23})(?:\.\d{1,18})?$/.test(plan.amount)||!/[1-9]/.test(plan.amount))throw Error('CHAT_PLAN_INVALID');
 if(plan.action==='send'){
  if(typeof plan.recipient!=='string'||!/^0x[\da-fA-F]{40}$|^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(plan.recipient)||/^0x0{40}$/.test(plan.recipient)||plan.outputAsset!==undefined||plan.exchangeId!==undefined)throw Error('CHAT_PLAN_INVALID');
 }else{
  if(typeof plan.exchangeId!=='string'||!/^[a-z0-9-]{1,40}$/.test(plan.exchangeId)||plan.recipient!==undefined)throw Error('CHAT_PLAN_INVALID');
  if(plan.action==='swap'&&(typeof plan.outputAsset!=='string'||!/^native$|^0x[\da-fA-F]{40}$|^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(plan.outputAsset)||plan.outputAsset===plan.asset))throw Error('CHAT_PLAN_INVALID');
  if(plan.action==='sell'&&plan.outputAsset!==undefined)throw Error('CHAT_PLAN_INVALID');
 }
 if(providers&&plan.action!=='send'&&!providers.find(p=>p.id===plan.exchangeId)?.networks.includes(plan.network))throw Error('CHAT_PLAN_INVALID');
 if(/^0x0{40}$/i.test(plan.asset)||/^0x0{40}$/i.test(plan.outputAsset??''))throw Error('CHAT_PLAN_INVALID');
 return Object.freeze({...plan});
}
const decimal=value=>typeof value==='string'&&/^(?:0|[1-9]\d{0,23})(?:\.\d{1,18})?$/.test(value)&&/[1-9]/.test(value);
const scaled=value=>{const [whole,fraction='']=value.split('.');return BigInt(whole)*10n**18n+BigInt(fraction.padEnd(18,'0'));};
function tradingLimits(value){
 if(!plain(value))throw Error('CHAT_PLAN_INVALID');
 const descriptors=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(descriptors);
 if(keys.some(k=>typeof k!=='string'||!descriptors[k].enumerable||!Object.hasOwn(descriptors[k],'value')))throw Error('CHAT_PLAN_INVALID');
 const limits=Object.fromEntries(keys.map(k=>[k,descriptors[k].value]));
 if(keys.includes('maxInputUnits')){
  if(keys.length!==3||!['maxInputUnits','maxTotalInputUnits','maxSlippageBps'].every(k=>keys.includes(k))||
   !['maxInputUnits','maxTotalInputUnits'].every(k=>typeof limits[k]==='string'&&/^[1-9]\d{0,77}$/.test(limits[k]))||
   BigInt(limits.maxTotalInputUnits)<BigInt(limits.maxInputUnits)||!Number.isSafeInteger(limits.maxSlippageBps)||limits.maxSlippageBps<0||limits.maxSlippageBps>10000)throw Error('CHAT_PLAN_INVALID');
 }else{
  if(keys.some(k=>!['maxNotional','maxTotalNotional','maxAmount'].includes(k))||
   !keys.includes('maxNotional')||!keys.includes('maxTotalNotional')||!keys.every(k=>decimal(limits[k]))||
   scaled(limits.maxTotalNotional)<scaled(limits.maxNotional))throw Error('CHAT_PLAN_INVALID');
 }
 return Object.freeze(limits);
}
// Public proposal only: exact preapproved native scope is still required.
export function validateConnectedAgentPlan(plan,providers){
 if(!plain(plan)||Object.keys(plan).some(k=>!['action','exchangeId','network','mode','tradeExpiry','market','limits'].includes(k))||!['start','stop'].includes(plan.action))throw Error('CHAT_PLAN_INVALID');
 const provider=providers.find(p=>p.id===plan.exchangeId);
 if(!provider?.networks.includes(plan.network)||!['paper','live'].includes(plan.mode))throw Error('CHAT_PLAN_INVALID');
 if(plan.action==='stop'){
  if(['tradeExpiry','market','limits'].some(k=>Object.hasOwn(plan,k)))throw Error('CHAT_PLAN_INVALID');
  return Object.freeze({action:'stop',exchangeId:plan.exchangeId,network:plan.network,mode:plan.mode});
 }
 if(!validTradeExpiry(plan.tradeExpiry)||typeof plan.market!=='string'||!/^[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}\/[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}$/.test(plan.market)||plan.market.split('/')[0]===plan.market.split('/')[1])throw Error('CHAT_PLAN_INVALID');
 return Object.freeze({action:'start',exchangeId:plan.exchangeId,network:plan.network,mode:plan.mode,tradeExpiry:plan.tradeExpiry,market:plan.market,limits:tradingLimits(plan.limits)});
}
// Scope comparison is not grant verification/authority. Native service must
// independently verify current consent, session, venue/market and revocation.
export function connectedAgentSelectionMatchesGrant(selection,grant){
 return selection?.action==='start'&&['exchangeId','network','mode','tradeExpiry','market'].every(k=>selection[k]===grant?.[k])&&
  plain(selection.limits)&&Object.entries(selection.limits).every(([key,value])=>Object.hasOwn(grant,key)&&typeof grant[key]===typeof value&&grant[key]===value);
}
