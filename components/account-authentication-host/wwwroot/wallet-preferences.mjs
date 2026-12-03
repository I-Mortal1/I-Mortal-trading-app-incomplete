const key='imortal-wallet-preferences-v1';
const defaults={currency:'USD',language:'en',hideBalances:false,hideUnknown:false,hideReported:false,feeSpeed:'standard'};
let preferences={...defaults};
try{const stored=JSON.parse(localStorage.getItem(key)??'{}');for(const field of Object.keys(defaults))if(typeof stored[field]===typeof defaults[field])preferences[field]=stored[field];}catch{}
const currencies=['USD','EUR','GBP','CAD','AUD','JPY','CHF','INR','BRL','SGD','AED','NZD','HKD','CNY','KRW','MXN','ZAR','SEK','NOK','DKK','PLN','CZK','TRY','SAR','ILS','THB','IDR','MYR','PHP','VND','NGN','ARS','CLP','COP'];
function validate(){if(!currencies.includes(preferences.currency))preferences.currency='USD';if(!['en','es','fr','de','it','pt'].includes(preferences.language))preferences.language='en';if(!['low','standard','fast'].includes(preferences.feeSpeed))preferences.feeSpeed='standard';}
validate();
export function getPreferences(){return {...preferences};}
export function setPreferences(next){for(const field of Object.keys(defaults))if(typeof next[field]===typeof defaults[field])preferences[field]=next[field];validate();try{localStorage.setItem(key,JSON.stringify(preferences));}catch{}window.dispatchEvent(new CustomEvent('imortal-preferences-change',{detail:getPreferences()}));}
