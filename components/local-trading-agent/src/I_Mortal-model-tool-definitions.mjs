// I_Mortal public tool descriptions only; no operative policy or execution authority.
import {freezeToolDefinitions} from './llm-auth-boundary.mjs';
const schema=(properties,required=[])=>({type:'object',properties,required,additionalProperties:false});
const text={type:'string'},tool=(name,description,parameters)=>({type:'function',function:{name,description,parameters}});
export const conversationTools=freezeToolDefinitions([
 tool('agent_status','Read current connected signer, exchanges and local agent state.',schema({})),
 tool('account_data','Read actual balances, PnL or transaction history. Missing data is unavailable, never zero.',schema({section:{type:'string',enum:['balances','pnl','transactions']}},['section'])),
 tool('trade_status','Read an existing exchange order status belonging to this account.',schema({connectionId:text,orderId:text},['connectionId','orderId'])),
 tool('market_search','Find market listings and prices. Returns opaque detail keys for history.',schema({query:text,network:text},['query'])),
 tool('market_history','Read observed market history and sample return volatility, not a prediction.',schema({key:text,range:{type:'string',enum:['1h','1d','1w','1m','1y','all']}},['key','range'])),
 tool('prepare_agent','Propose start/stop for an existing 1Claw signer and venue. Start MUST include explicit duration, market and per-trade/total limits matching a preapproved grant; ask for missing fields, never invent or enlarge them. Input-unit limits also require explicit maxSlippageBps. Stop omits duration/market/limits. Executes nothing.',schema({action:{type:'string',enum:['start','stop']},exchangeId:text,network:text,mode:{type:'string',enum:['paper','live']},tradeExpiry:text,market:text,limits:schema({maxInputUnits:text,maxTotalInputUnits:text,maxSlippageBps:{type:'integer',minimum:0,maximum:10000},maxNotional:text,maxTotalNotional:text,maxAmount:text})},['action','exchangeId','network','mode'])),
 tool('prepare_transaction','Propose ONE swap, sell or send. Never signs or submits. Requires fresh native Face ID/strong biometric approval. Asset IDs must be exact network-specific contracts or native; ask if ambiguous.',schema({action:{type:'string',enum:['swap','sell','send']},network:text,asset:text,amount:text,recipient:text,outputAsset:text,exchangeId:text},['action','network','asset','amount']))
]);
