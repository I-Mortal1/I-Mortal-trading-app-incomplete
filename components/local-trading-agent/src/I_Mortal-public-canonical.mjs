// I_Mortal encoding/hash compatibility only; not validation or authorization.
// Callers must supply independently validated plain data; no storage capability.
import {createHash} from 'node:crypto';
export function canonical(value){if(value===null||typeof value!=='object'){if(typeof value==='number'&&!Number.isSafeInteger(value))throw new Error('INVALID_CANONICAL_NUMBER');if(!['string','number','boolean','object'].includes(typeof value))throw new Error('INVALID_CANONICAL_VALUE');return JSON.stringify(value);}if(Array.isArray(value))return '['+value.map(canonical).join(',')+']';return '{'+Object.keys(value).sort().map(key=>JSON.stringify(key)+':'+canonical(value[key])).join(',')+'}';}
export const digest=value=>createHash('sha256').update(canonical(value)).digest('hex');
