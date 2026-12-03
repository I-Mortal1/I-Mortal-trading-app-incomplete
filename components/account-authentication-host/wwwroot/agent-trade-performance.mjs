export function validAgentTradePerformance(value, now = Date.now()) {
 const fresh = value && Number.isSafeInteger(value.observedAt) && value.observedAt >= 0 &&
  Number.isSafeInteger(now) && value.observedAt <= now && now - value.observedAt <= 30000;
 if (fresh && Object.keys(value).length === 2 && Object.hasOwn(value,'observedAt') &&
     Object.hasOwn(value,'active') && value.active === false) return true;
 const fields = ['currency', 'observedAt', 'principalMinor', 'pnlMinor'];
 return !!fresh && Object.keys(value).length === fields.length &&
  fields.every(key => Object.hasOwn(value, key)) &&
  typeof value.currency === 'string' && value.currency.length === 3 && /^[A-Z]{3}$/.test(value.currency) &&
  typeof value.principalMinor === 'string' && /^(0|[1-9][0-9]{0,14})$/.exec(value.principalMinor)?.[0] === value.principalMinor &&
  typeof value.pnlMinor === 'string' && /^(0|-?[1-9][0-9]{0,14})$/.exec(value.pnlMinor)?.[0] === value.pnlMinor;
}
