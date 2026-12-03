// I_Mortal bounded native manual-plan wire data, never signing authority.
import {types} from 'node:util';
const privatePolicyField=/(?:policy|policies|policybundle|policyrules|policydecisiontrace|policycontent|policycontents|policybody|policydocument|policyartifact|policyfile|policysource|policyconfig|policysnapshot)$/;
export function snapshotManualPlanData(value){
 const deny=()=>{throw Error('CHAT_TRANSACTION_NOT_CONFIGURED');};
 let nodes=0,bytes=0;const active=new Set();
 const plain=item=>item&&typeof item==='object'&&!types.isProxy(item)&&[Object.prototype,null].includes(Object.getPrototypeOf(item));
 const text=item=>{if(item.length>262144)deny();bytes+=Buffer.byteLength(item);if(bytes>262144)deny();};
 function copy(item,depth){
  if(++nodes>4096||depth>24)deny();
  if(item===null||typeof item==='boolean')return item;
  if(typeof item==='string'){text(item);if(/-----BEGIN (?:(?:[A-Z0-9]+ )*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----/.test(item))deny();return item;}
  if(typeof item==='number'){if(!Number.isSafeInteger(item))deny();return item;}
  if(!item||typeof item!=='object'||types.isProxy(item)||active.has(item))deny();
  const array=Array.isArray(item);if(array?Object.getPrototypeOf(item)!==Array.prototype:!plain(item))deny();
  if(Reflect.ownKeys(item).length>4096)deny();
  const fields=Object.getOwnPropertyDescriptors(item),keys=Reflect.ownKeys(fields),length=array?fields.length.value:0;
  if(keys.length>4096||array&&(length>4096||keys.length!==length+1))deny();
  const out=array?[]:Object.create(null);active.add(item);
  for(const key of keys){
   if(typeof key!=='string'||!Object.hasOwn(fields[key],'value'))deny();
   if(array&&key==='length')continue;
   text(key);
   const normalized=key.normalize('NFKC').toLowerCase().replace(/[^a-z0-9]/g,'');
   if(privatePolicyField.test(normalized))deny();
   if(['device','owner','registration'].some(role=>normalized.includes(role))&&normalized.includes('key')&&['encrypted','wrapped','sealed','blob','backup','ciphertext','share','export'].some(kind=>normalized.includes(kind)))deny();
   if(['encryptedkey','wrappedkey','sealedkey','keyblob','keybackup','keyciphertext','keymaterial'].some(kind=>normalized.includes(kind)))deny();
   if(!fields[key].enumerable||['__proto__','prototype','constructor'].includes(key)||/(?:privatekey(?:pem|der)?|mnemonic|seedphrase|credentials|apikey|apisecret|password|secretkey|signingkey|authorization|cookie)$/.test(normalized)||/^(?:seed|secret|environment|env)$/.test(normalized)||array&&(!/^(?:0|[1-9]\d*)$/.test(key)||Number(key)>=length))deny();
   if(fields[key].value===undefined&&!array)continue;
   Object.defineProperty(out,key,{value:copy(fields[key].value,depth+1),enumerable:true});
  }
  active.delete(item);return Object.freeze(out);
 }
 if(!plain(value))deny();const result=copy(value,0);
 if(Buffer.byteLength(JSON.stringify(result))>262144)deny();return result;
}
