import {requireAcceptedCexSigningProfile} from './treasury-jit-signing.mjs';
import {requireAcceptedExchangeEgress} from './I_Mortal-provider-transport.mjs';
import {types} from 'node:util';
import {readBoundedResponseJson} from './I_Mortal-bounded-response.mjs';
import {retryConnectionRead} from './connection-reliability.mjs';
import {checkCexPermissions,assessCexPermissions} from './permissions.mjs';
import ccxt from 'ccxt';
import {validCoinbaseScopes} from './coinbase-oauth.mjs';
const ids = new Set(['binance', 'coinbase', 'bybit', 'bitget', 'kraken', 'lbank', 'okx', 'kucoin']);

// Constructed inside the native/local agent process. Credentials never cross into
// browser JS or the model context. Owner-device keys are not exchange credentials.
export class CexAdapter {
  #exchange; #oauthExpiry=null;
  constructor(id, credentials, factory = config => new ccxt[id](config)) {
    requireAcceptedCexSigningProfile();
    requireAcceptedExchangeEgress();
    if (!ids.has(id)) throw new Error('UNSUPPORTED_CEX');
    const oauth=id==='coinbase'&&typeof credentials?.accessToken==='string'&&credentials.accessToken.length>0;
    if(oauth){this.#oauthExpiry=Number(credentials.expiresAt);if(!Number.isSafeInteger(this.#oauthExpiry)||this.#oauthExpiry<=Date.now())throw new Error('OAUTH_TOKEN_EXPIRED');}
    else if (!credentials?.apiKey || !credentials?.secret) throw new Error('MISSING_LOCAL_EXCHANGE_CREDENTIALS');
    if (['bitget', 'okx', 'kucoin'].includes(id) && !credentials.password) throw new Error('MISSING_API_PASSPHRASE');
    // No client-selected URLs, proxy endpoints or arbitrary SDK options.
    this.exchangeId=id;
    this.#exchange = factory({ ...(oauth?{token:credentials.accessToken}:{apiKey: credentials.apiKey, secret: credentials.secret}),
      password: credentials.password, enableRateLimit: true, timeout: 15000,
      options: { defaultType: 'spot' } });
  }
  async probe() {
    await retryConnectionRead(()=>this.#exchange.loadMarkets());
    await retryConnectionRead(()=>this.#exchange.fetchBalance());
    // Authenticated API access is not evidence that withdrawal permission is off.
    return { authenticated: true, permissionVerificationRequired: true };
  }
  async permissionReport(){if(this.#oauthExpiry!==null)return {exchangeId:this.exchangeId,status:'oauth-scope-review-required',verified:false,liveSigningEnabled:false};return assessCexPermissions(this.exchangeId,this.#exchange);}
  async verifyTradingPermissions(){if(this.#oauthExpiry!==null){if(this.#oauthExpiry<=Date.now()||typeof this.#exchange.v2PrivateGetUserAuth!=='function')return false;try{const response=await this.#exchange.v2PrivateGetUserAuth();return validCoinbaseScopes(response?.data?.scopes);}catch{return false;}}return checkCexPermissions(this.#exchange.id??this.exchangeId,this.#exchange);}
  async placeLimit(intent) {
    if(!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(intent.id??''))throw new Error('VALID_CLIENT_ORDER_ID_REQUIRED');
    return this.#exchange.createOrder(intent.market, 'limit', intent.side, intent.amount, intent.price,{clientOrderId:intent.id.replaceAll('-','')});
  }
  async cancel(orderId, market) { return this.#exchange.cancelOrder(orderId, market); }
  async order(orderId, market) { return this.#exchange.fetchOrder(orderId, market); }
  async close() { await this.#exchange.close(); }
}

export class RobinhoodAdapter {
  #apiKey; #sign; #signRequest; #fetch; #clock;
  constructor(credentials, options) {
    requireAcceptedCexSigningProfile();
    requireAcceptedExchangeEgress();
    const {apiKey,sign,signRequest}=credentials;
    const {fetchImpl,clock=Date.now}=options??{};
    if (!apiKey || typeof sign !== 'function' && typeof signRequest !== 'function') throw new Error('MISSING_ROBINHOOD_SIGNER');
    this.#apiKey = apiKey; this.#sign = sign; this.#signRequest = signRequest; this.#fetch = fetchImpl; this.#clock = clock;
  }
  async #request(method, path, body = '') {
    if(typeof this.#fetch!=='function'||types.isProxy(this.#fetch))throw Error('ROBINHOOD_TRANSPORT_REQUIRED');
    const signer=this.#signRequest??this.#sign;
    if(typeof signer!=='function'||types.isProxy(signer))throw Error('MISSING_ROBINHOOD_SIGNER');
    const timestamp = Math.floor(this.#clock() / 1000).toString();
    const signature = this.#signRequest ? await this.#signRequest({timestamp,method,path,body}) : await this.#sign(Buffer.from(this.#apiKey + timestamp + path + method + body));
    const response = await this.#fetch('https://trading.robinhood.com' + path, {
      method, redirect: 'error', signal: AbortSignal.timeout(15000),
      headers: { 'x-api-key': this.#apiKey, 'x-timestamp': timestamp, 'x-signature': Buffer.from(signature).toString('base64'), 'Content-Type': 'application/json' },
      ...(body ? { body } : {})
    });
    if (!response.ok) {const error=new Error('ROBINHOOD_REQUEST_FAILED');error.name=response.status===429?'RateLimitExceeded':response.status>=500?'ExchangeNotAvailable':response.status===401||response.status===403?'AuthenticationError':'Error';error.headers=response.headers;throw error;}
    if(response.status===204)return null;
    try{return await readBoundedResponseJson(response,{maximum:262144,timeoutMs:15000});}
    catch{throw Error('ROBINHOOD_RESPONSE_REJECTED');}
  }
  async probe() {
    await retryConnectionRead(()=>this.#request('GET', '/api/v1/crypto/trading/accounts/'));
    return { authenticated: true, permissionVerificationRequired: true };
  }
  async placeLimit(intent) {
    return this.#request('POST', '/api/v1/crypto/trading/orders/', JSON.stringify({
      client_order_id: intent.id, side: intent.side, type: 'limit', symbol: intent.market.replace('/', '-'),
      limit_order_config: { asset_quantity: intent.amount, limit_price: intent.price, time_in_force: 'gtc' }
    }));
  }
  async verifyTradingPermissions(){return false;} // No reviewed permission-introspection response yet.
  async cancel(orderId) {
    if (!/^[a-f0-9-]{36}$/i.test(orderId)) throw new Error('INVALID_ORDER_ID');
    return this.#request('POST', `/api/v1/crypto/trading/orders/${orderId}/cancel/`);
  }
  async order(orderId) {
    if (!/^[a-f0-9-]{36}$/i.test(orderId)) throw new Error('INVALID_ORDER_ID');
    return this.#request('GET', `/api/v1/crypto/trading/orders/${orderId}/`);
  }
  async close() {}
}
