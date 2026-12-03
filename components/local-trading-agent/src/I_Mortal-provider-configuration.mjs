import {types} from 'node:util';
// Plain-data configuration/action snapshot only, not provider/native authorization.
export function providerConfiguration(value,allowed,code='BANKR_CONFIGURATION_REQUIRED'){
 const deny=()=>{throw Error(code);};
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const d=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(d);
 if(keys.some(k=>typeof k!=='string'||!allowed.includes(k)||!d[k].enumerable||!Object.hasOwn(d[k],'value')))deny();
 return Object.freeze(Object.fromEntries(keys.map(k=>[k,d[k].value])));
}

// Public reference shape only; callers still need authenticated scoped ownership.
export function requireProviderReference(value,code){
 if(typeof value!=='string'||value.length!==36||! /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(value))throw Error(code);
}

// Optional unconfigured ports stay unavailable; supplied callbacks must be plain functions.
// Function shape is not native authorization or attested implementation identity.
export function requireProviderCallback(value){
 if(value!==undefined&&(typeof value!=='function'||types.isProxy(value)))throw Error('BANKR_CONFIGURATION_REQUIRED');
}
