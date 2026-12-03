import {resolveNativeTradingTransport,hasNativeTradingTransport} from './native-trading-transport.mjs';
import {tradingReplyEnvelope} from './trading-reply-envelope.mjs';
import {allowsTradingResult,tradingResultConnectionScope} from './trading-result-policy.mjs';
export {hasNativeTradingTransport};
export const connectionMessages=Object.freeze({
NATIVE_PUBLIC_REPLY_REQUIRED:'The native response could not be verified. Check transaction history before trying again.',
AGENT_SESSION_BIOMETRIC_REQUIRED:'Approve this exact trading pair, limits and period with a fresh device biometric check before agent trading.',
TRADING_PAIR_UNVERIFIED:'This pair or its token deployments could not be verified for the selected venue and network. No agent session was activated.',
'TEE_PROTECTED_EXECUTION_REQUIRED':'The secure trading service is not connected yet. Live trading is unavailable.',
'TEE_PROTECTED_EGRESS_REQUIRED':'The verified exchange connection is unavailable. Exchange requests are paused.',
'TEE_PROTECTED_EXECUTION_UNCERTAIN':'The transaction outcome is uncertain. Check its status before trying again.',
'PROTECTED_DEX_DELEGATION_REQUIRED':'Complete the verified wallet delegation before connecting this exchange.',
'PROTECTED_EXCHANGE_SIGNER_REQUIRED':'The protected exchange signer is not configured yet.',
'TEE_PROTECTED_INFERENCE_REQUIRED':'Inference account operations require the configured attested I-Mortal TEE service. Local credential and signing fallbacks are disabled.',
'INFERENCE_ACCOUNT_CONSENT_REQUIRED':'Confirm provider account consent before continuing.',
'INFERENCE_ACCOUNT_UNAVAILABLE':'The protected native account connector is not configured or the provider is unavailable.',
'INFERENCE_ACCOUNT_PROVIDER_ENROLLMENT_REQUIRED':'This provider requires configured account onboarding or separate provider enrollment. Check its setup requirements before activation.',
'INFERENCE_ACCOUNT_SIGNER_REQUIRED':'Enroll a separate protected secp256k1 provider-account signer. The device authentication and owner keys will not be used.',
'INFERENCE_ACCOUNT_CHALLENGE_INVALID':'The provider login challenge could not be verified or has expired. No new account was linked.',
'INFERENCE_ACCOUNT_APPROVAL_CANCELLED':'Provider account approval was cancelled.',
'INFERENCE_ACCOUNT_RECONCILIATION_REQUIRED':'An account connection is pending or uncertain. Check its status before creating another credential.',
'INFERENCE_ACCOUNT_AUTHENTICATION_FAILED':'The provider credential or account authorization could not be verified.',
'INFERENCE_ACCOUNT_BUSY':'An account connection is already in progress.',

PROTECTED_CEX_BROKER_SERVICES_REQUIRED:'The protected exchange broker connection is not configured.',
CEX_BROKER_PROGRAM_NOT_VERIFIED:'No supported broker program has been verified for this exchange.',
CEX_BROKER_CURRENT_AUTHORIZATION_REQUIRED:'Verify your exchange broker enrollment, agent account and current fee schedule before trading.',
CEX_BROKER_OUTCOME_UNCERTAIN:'The order may already be submitted. Reconcile its status before trying again.',
CEX_BROKER_RECONCILIATION_UNAVAILABLE:'Exchange broker reporting is delayed. Check order history.',
RAYDIUM_TOKEN_ACCOUNT_REQUIRED:'Verify the wallet token account for this Raydium swap before trading.',
NATIVE_PREPARED_SWAP_EXECUTOR_REQUIRED:'The protected wallet simulator and approval-bundle executor must be configured before DEX trading.',
PREPARED_SWAP_BUNDLE_REQUIRED:'Prepare and simulate the exact DEX approval bundle before trading.',
PROTECTED_JUPITER_EXECUTOR_REQUIRED:'Jupiter requires a protected order-and-execute connection before trading.',
SOLANA_USER_FEE_PAYER_REQUIRED:'The swap does not use the approved user-wallet network fee payer.',
PROTECTED_PLATFORM_FEE_SERVICES_REQUIRED:'Platform fee setup is not ready. Live trading remains unavailable.',
HYPERLIQUID_BUILDER_FEE_POLICY_REQUIRED:'Hyperliquid requires its separately configured builder-fee policy. The fixed platform fee does not apply.',
CURRENT_REGISTRATION_CONSENT_AND_FEE_GRANT_REQUIRED:'Accept the current fee policy and complete your wallet fee authorization before live trading.',
PROTECTED_BASE_USDC_RESERVATION_REQUIRED:'The 0.05 USDC trading fee could not be reserved on Base. Check your fee funding before trading.',
FEE_CREDIT_REQUIRED:'Add Base USDC to your platform fee balance before placing a live order.',
FEE_RESERVATION_NOT_CURRENT:'Your trading fee reservation could not be verified. No new order was authorized.',
FEE_ORDER_BINDING_UNCERTAIN:'The order may already be submitted. Check its status before placing another order.',
FEE_RECONCILIATION_UNAVAILABLE:'Fee confirmation is delayed. Check order and transaction history.',
FEE_SERVICE_OUTCOME_UNCERTAIN:'Fee setup could not be confirmed. Check its status before trying again.',

BANKR_CREDITS_UNAVAILABLE:'Credit balance could not be verified. Connect Bankr and try again.',
BANKR_CREDIT_INVALID_REQUEST:'Enter a credit purchase between $1 and $1,000, with at most two decimal places.',
BANKR_CREDIT_CONSENT_REQUIRED:'Review and accept this exact credit purchase before approving.',
BANKR_CREDIT_REVIEW_EXPIRED:'This credit purchase review expired or belongs to another session. Review again.',
BANKR_CREDIT_TOPUP_ACTIVE:'A credit purchase is pending or uncertain. Reconcile it before starting another purchase.',
BANKR_CREDIT_TOPUP_NOT_CONFIGURED:'Credit payments remain disabled until native payment configuration is verified.',
BANKR_CREDIT_TOPUP_UNCERTAIN:'The payment outcome is uncertain. Do not purchase again; check Bankr payment activity first.',
BANKR_CREDIT_TOPUP_REJECTED:'Bankr rejected the purchase. Check the Bankr wallet balance and API permissions; no permissions were changed.',

INDEPENDENT_APPROVAL_KEY_REQUIRED:'Enroll a separate hardware trading approval key. The main registration key will not be used.',
OWNER_KEY_USE_FORBIDDEN:'The signing configuration would reuse the main owner key. Trading remains blocked.',
SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED:'App integrity could not be verified. Restart I-Mortal or contact support.',
LIVE_EXECUTION_DISABLED:'Live signing and payment execution are disabled in native configuration.',

BANKR_CLUB_CHAIN_UNAVAILABLE:'Base network verification is unavailable. No new payment was submitted.',
BANKR_CLUB_FUNDING_UNVERIFIED:'The BNKR funding receipt or Bankr wallet balance could not be verified. No subscription payment was sent.',
BANKR_CLUB_CHECKOUT_ACTIVE:'An existing checkout needs completion or reconciliation. No duplicate payment was submitted.',
BANKR_CLUB_ALREADY_MEMBER:'This Bankr account already has a membership. No additional subscription was purchased.',
BANKR_CLUB_EMBEDDED_BALANCE_PRESENT:'Your Bankr wallet already holds BNKR. This isolated funding flow requires an empty BNKR balance to avoid spending existing funds.',
BANKR_CLUB_REVIEW_EXPIRED:'This checkout review expired. Unfunded checkouts can be cancelled; funded checkouts need a new subscription review.',
BANKR_CLUB_FUNDING_REQUIRED:'Wait for confirmed BNKR funding before reviewing the subscription.',
BANKR_CLUB_CHECKOUT_NOT_FOUND:'This checkout does not belong to the current account and registered device.',
BANKR_CLUB_PRICE_INCREASED:'The BNKR subscription price exceeds the funded amount. No extra transfer or purchase was made.',
BANKR_CLUB_CONSENT_REQUIRED:'Review the Bankr wallet transfer, recurring subscription and separate LLM credits before approving.',
BANKR_CLUB_PAYMENT_UNCERTAIN:'The membership payment outcome is uncertain. Do not pay or fund again; this checkout requires reconciliation.',

BANKR_CLUB_INVALID_REQUEST:'Choose a monthly or yearly BNKR Club quote.',
BANKR_CLUB_UNAVAILABLE:'Bankr Club information is unavailable. No payment was made.',
BANKR_CLUB_UNVERIFIED_QUOTE:'The BNKR quote could not be verified. No payment was made.',

BANKR_ACCOUNT_CONSENT_REQUIRED:'Enter your Bankr email and accept the account-linking notice and Bankr terms.',
BANKR_ACCOUNT_FLOW_EXPIRED:'This email login expired or belongs to another session. Start again.',
BANKR_EMAIL_VERIFICATION_FAILED:'The email verification code was rejected. Check the code or start a new login.',
BANKR_ACCOUNT_RATE_LIMITED:'Bankr is rate limiting account requests. Wait before trying again.',
BANKR_ACCOUNT_UNAVAILABLE:'Bankr account setup is temporarily unavailable.',
BANKR_ACCOUNT_UNCERTAIN:'The account setup outcome is uncertain. Check account status before retrying.',
BANKR_MFA_REQUIRED:'Approve BankrÃ¢â‚¬â„¢s additional authentication check, then check approval.',
BANKR_ACCOUNT_RECONCILIATION_REQUIRED:'A previous key-creation attempt needs reconciliation. No duplicate key was created.',

CHAT_CONNECTIONS_REQUIRED:'Connect 1Claw and the exchange, with matching mode and expiry, before starting trading. Chat cannot create these connections.',
CHAT_TRANSACTION_NOT_CONFIGURED:'The native transaction simulation, signing and receipt services are not configured. No transaction was sent.',
CHAT_BIOMETRIC_REQUIRED:'Fresh Face ID or hardware-backed strong biometric verification is required for this transaction.',
CHAT_APPROVAL_EXPIRED:'This transaction review expired or the account changed. Prepare a new review.',
CHAT_APPROVAL_CONSUMED:'This transaction approval was already used. Check transaction history before trying again.',
CHAT_TRANSACTION_UNCERTAIN:'The transaction outcome is uncertain. Check history before submitting anything again.',
CHAT_ONE_ACTION_AT_A_TIME:'Please request one transaction at a time.',
CHAT_DATA_UNAVAILABLE:'Verified data is temporarily unavailable.',

BANKR_CONFIGURATION_REQUIRED:'Connect a Bankr gateway key and choose a model in native setup.',
BANKR_CREDITS_REQUIRED:'Bankr LLM credits are required. No trading was started.',
BANKR_UNAVAILABLE:'Bankr is unavailable. No trading was started.',
CHAT_PLAN_INVALID:'Please specify the exchange, network, paper/live mode and trade expiry.',
CHAT_MESSAGE_INVALID:'Enter a message up to 2,000 characters.',
CHAT_SECRET_REJECTED:'Keep API keys and recovery secrets out of chat.',
AGENT_RUNTIME_NOT_CONFIGURED:'The local I-Mortal AI agent has not been installed/configured. No agent was started.',
AGENT_START_UNCONFIRMED:'The agent start could not be confirmed. Check its native status before retrying.',

 PUBLIC_MARKET_PROVIDER_REQUIRED:'This venue needs a configured public market data provider.',
 OFFICIAL_CLI_PUBLIC_DATA_UNAVAILABLE:'The official exchange tool could not obtain public prices. No trade was submitted.',
 UNVERIFIED_PUBLIC_TICKER:'The exchange price response could not be verified.',
 UNVERIFIED_OFFICIAL_CLI:'The installed exchange tool failed integrity verification.',
 STALE_PUBLIC_TICKER:'The exchange returned an outdated price. Request a fresh quote.',
 UNSUPPORTED_PUBLIC_MARKET:'This spot market is not available on the selected exchange.',
 INVALID_PUBLIC_MARKET:'Choose a valid exchange market pair.', 
 KRAKEN_CLI_COMMAND_FAILED_NO_AUTOMATIC_RETRY:'Kraken paper operation failed or pricing is unavailable. Check paper history before retrying; no live order was submitted.',
 KRAKEN_CLI_PAPER_MODE_NOT_CONFIRMED:'The CLI did not confirm paper mode. Trading remains blocked.',
 UNVERIFIED_KRAKEN_CLI_BINARY:'The configured Kraken CLI binary failed verification.',
 INVALID_PAPER_WORKSPACE:'The paper workspace could not be verified. Existing history was preserved.',
 NATIVE_HOST_INTEGRATION_REQUIRED:'The native wallet and encrypted credential host have not been integrated.',
 AUTHENTICATED_NATIVE_SESSION_REQUIRED:'Sign in through the verified native app before connecting.',
 VERIFIED_REGISTERED_DEVICE_REQUIRED:'This registered device could not be verified. Sign in through the protected native app.',
 ACCOUNT_CONTEXT_CHANGED:'Account access changed. The pending response was discarded. Check status before repeating an action.',
 OWNER_DEVICE_CONFIRMATION_REQUIRED:'Confirm this credential binding on the registered device.',
 UNVERIFIED_DEX_CONFIGURATION:'This networkÃ¢â‚¬â„¢s router, wallet and RPC configuration have not been verified.',
 OAUTH_APP_CONFIGURATION_REQUIRED:'Coinbase OAuth requires the registered I-Mortal OAuth app, callback and secure token broker configuration.',
 OAUTH_TOKEN_EXPIRED:'Exchange authorization expired. Relink your account to approve a fresh session.',
 OAUTH_SCOPE_VERIFICATION_REQUIRED:'Exchange OAuth did not grant the required trade-only scopes. Relink and review permissions.',
 OAUTH_AUTHORIZATION_CANCELLED:'Exchange sign-in was cancelled. No live connection was confirmed.',
 OAUTH_TOKEN_EXCHANGE_FAILED:'The secure OAuth token exchange did not complete. Start account linking again.',
 INVALID_OAUTH_STATE:'The sign-in request expired or belongs to a different session. Start again.',
 INVALID_OAUTH_CALLBACK:'The OAuth callback did not match the registered account-linking request.',
 NATIVE_CREDENTIAL_SETUP_REQUIRED:'The native secure credential-entry screen is not integrated yet.',
 ONBOARDING_ALREADY_ACTIVE:'Account linking is already open for this exchange.',
 OWNER_DEVICE_AUTHORIZATION_REQUIRED:'Verify this registered device and approve exchange access.',
 DEVICE_ENROLLMENT_REQUIRED:'Complete hardware-backed device enrollment first.',
 MISSING_LOCAL_EXCHANGE_CREDENTIALS:'Add this exchangeÃ¢â‚¬â„¢s API credentials through the native appÃ¢â‚¬â„¢s encrypted credential setup.',
 MISSING_API_PASSPHRASE:'This exchange also requires its API passphrase in native credential setup.',
 TRADE_ONLY_PERMISSION_VERIFICATION_REQUIRED:'Trading is blocked: read/trade permissions and disabled withdrawals could not be verified.',
 VERIFIED_EVM_WALLET_DRIVER_REQUIRED:'The EVM wallet signing driver is not configured.',
 VERIFIED_SOLANA_DRIVER_REQUIRED:'The Solana wallet signing driver is not configured.',
 NATIVE_DEX_DRIVER_NOT_CONFIGURED:'This venueÃ¢â‚¬â„¢s native signing driver is not configured.',
 EVM_DEVICE_WALLET_BINDING_REQUIRED:'The selected network or wallet delegation could not be verified.',
 INVALID_TRADING_GRANT:'The approved trading limits are invalid or expired. Review them on your device.',
 INVALID_TRADE_EXPIRY:'Choose a trade expiry between 1H and 6 months.',
 ONECLAW_USER_AUTHORIZATION_REQUIRED:'Link and authorize your 1Claw account through the configured native integration. The device key will not sign the trading grant.',
 DELEGATED_EXECUTION_NOT_CONFIGURED:'The confidential agent executor and exchange permissions must be configured before live trading can connect.',
 DELEGATED_SIGNER_MISMATCH:'The agent signing identity does not match the device-approved permission.',
 TRADING_MODE_MISMATCH:'Paper and live trading require separate device-approved permissions.',
 TRADING_AUTHORIZATION_REQUIRED:'Approve this exchange and its trading limits on the registered device.',
 EXCHANGE_AUTHENTICATION_FAILED:'The exchange rejected account access. Check API credentials, permissions and account eligibility in native setup.',
 EXCHANGE_RATE_LIMITED:'The exchange is rate limiting requests. Wait before retrying; no connection was confirmed.',
 EXCHANGE_NETWORK_UNAVAILABLE:'The exchange could not be reached after bounded read retries. Check connectivity and retry later.',
 EXCHANGE_CONNECTION_FAILED:'Connection verification failed. Check native setup and exchange availability. No live connection was confirmed.',
 TRADING_STOPPED:'Trading is stopped. Review the stop state in the native app before reconnecting.'
});
// Native Windows/Apple/Android/Linux transport. Ordinary browsers never fall back to a local
// HTTP port, window.postMessage or browser-stored exchange credentials.
const pending=new Map();let installed=false;let nativeTransport=null,bridgeGeneration=0;
const accessLossCodes=new Set(['AUTHENTICATED_NATIVE_SESSION_REQUIRED','VERIFIED_REGISTERED_DEVICE_REQUIRED','SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED']);
function nativeError(code){const error=new Error(connectionMessages[code]??'Native authorization did not complete. Check the app connection status.');Object.defineProperty(error,'code',{value:code});return error;}
function invalidatePending(code){bridgeGeneration++;const requests=[...pending.values()];pending.clear();for(const request of requests){clearTimeout(request.timer);request.reject(nativeError(code));}}
function transport(){
 const bridge=nativeTransport??=resolveNativeTradingTransport(window);
 if(!bridge?.postMessage||!bridge?.addEventListener)throw new Error('Open the verified native I-Mortal app to authorize live exchange access. This browser has no native trading connection.');
 if(!installed){installed=true;bridge.addEventListener('message',event=>{
  let id;try{const field=Object.getOwnPropertyDescriptor(event.data,'id');if(!field||!Object.hasOwn(field,'value')||typeof field.value!=='string')return;id=field.value;}catch{return;}
  const request=pending.get(id);if(!request)return;
  if(request.generation!==bridgeGeneration){pending.delete(id);clearTimeout(request.timer);request.reject(nativeError('ACCOUNT_CONTEXT_CHANGED'));return;}
  const reply=tradingReplyEnvelope(event.data,'imortal.trading.v1',id);
  pending.delete(id);clearTimeout(request.timer);
  if(!reply){request.reject(nativeError('TEE_PROTECTED_EXECUTION_UNCERTAIN'));return;}
  if(reply.ok===true){if(!allowsTradingResult(request.method,reply.result,request.connectionId)){request.reject(nativeError('TEE_PROTECTED_EXECUTION_UNCERTAIN'));return;}request.resolve(reply.result);return;}
  const code=typeof reply.error==='string'&&Object.hasOwn(connectionMessages,reply.error)?reply.error:'EXCHANGE_CONNECTION_FAILED';
  if(accessLossCodes.has(code))window.dispatchEvent(new window.CustomEvent('imortal-account-access-lost',{detail:{code}}));
  request.reject(nativeError(code));
 });}
 return bridge;
}
function invalidateAccountContext(code='ACCOUNT_CONTEXT_CHANGED'){
 enrolledGeneration=null;
 queuedEnrollment=null;
 invalidatePending(code);
}
for(const event of ['imortal-account-loaded','imortal-session-ended','pagehide']){
 window.addEventListener(event,()=>invalidateAccountContext());
}
window.addEventListener('imortal-account-access-lost',event=>{
 const code=event.detail?.code;
 invalidateAccountContext(accessLossCodes.has(code)?code:undefined);
});
export function nativeTradingRequest(method,payload){if(!['inference-account-status','inference-account-connect','inference-account-create','inference-account-disconnect','transaction-history','bankr-credits-history','bankr-credits-status','bankr-credits-review','bankr-credits-pay','bankr-club-checkout-prepare','bankr-club-checkout-fund','bankr-club-checkout-status','bankr-club-checkout-review','bankr-club-checkout-pay','bankr-club-checkout-cancel','bankr-club-checkout-history','bankr-club-status','bankr-club-quote','bankr-account-begin','bankr-account-verify','bankr-account-resume','bankr-account-status','bankr-account-cancel','bankr-chat-clear','chat-agent-start','chat-transaction-prepare','chat-transaction-execute','bankr-status','bankr-chat','agent-start','agent-stop','agent-stoppable-connections','agent-trade-performance','cex-link-existing','cex-link-status','paper-quote','enroll','connect','paper-order','status','disconnect','revoke','onboard'].includes(method))return Promise.reject(new Error('Unsupported native trading action.'));return new Promise((resolve,reject)=>{const connectionId=tradingResultConnectionScope(method,payload);if(connectionId===null){reject(nativeError('TEE_PROTECTED_EXECUTION_UNCERTAIN'));return;}let bridge;try{bridge=transport();}catch(error){reject(error);return;}const id=crypto.randomUUID(),timer=setTimeout(()=>{pending.delete(id);reject(new Error('Native authorization timed out. No live connection was confirmed.'));},method==='agent-trade-performance'?6000:120000);pending.set(id,{resolve,reject,timer,method,connectionId,generation:bridgeGeneration});try{bridge.postMessage({channel:'imortal.trading.v1',id,method,payload});}catch{clearTimeout(timer);pending.delete(id);reject(new Error('Native connection unavailable.'));}});}

// Account session establishment automatically requests device trading enrollment.
// Public web previews have no native host and continue as unauthenticated demos.
let enrolling=false,enrolledGeneration=null,queuedEnrollment=null;
async function runNextEnrollment(){
 if(enrolling||!queuedEnrollment)return;
 const {generation}=queuedEnrollment;queuedEnrollment=null;
 if(generation!==bridgeGeneration)return;
 enrolling=true;
 try{
  const result=await nativeTradingRequest('enroll',{});
  if(generation!==bridgeGeneration)return;
  if(result?.deviceAuthenticated===true){enrolledGeneration=generation;window.dispatchEvent(new CustomEvent('imortal-trading-device-ready',{detail:result}));}
 }catch{if(generation===bridgeGeneration)window.dispatchEvent(new Event('imortal-trading-device-unavailable'));}
 finally{enrolling=false;if(queuedEnrollment?.generation===bridgeGeneration)void runNextEnrollment();}
}
window.addEventListener('imortal-account-loaded',()=>{
 if(!hasNativeTradingTransport(window)||enrolledGeneration===bridgeGeneration)return;
 // Advisory DOM account labels never identify or authorize a native session.
 // One latest context may wait; no failed generation or trade is retried.
 queuedEnrollment=Object.freeze({generation:bridgeGeneration});void runNextEnrollment();
});



