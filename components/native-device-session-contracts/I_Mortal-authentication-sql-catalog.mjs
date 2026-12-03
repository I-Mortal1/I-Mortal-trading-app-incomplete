// I_Mortal PUBLIC catalog capture validation only. No database/token/network port.
// expectedSha256 MUST come from independently admitted native policy; a caller-
// selected pin and matching capture prove no database identity or permission.
const fields=['database','database_create','database_owner','database_temp','functions','login_role','memberships',
 'owner_role','owner_role_flags','protocol','public_schema_create','public_schema_usage','replication_parameter_alter_system','replication_parameter_set','replication_role','role_flags','schema',
 'schema_create','schema_usage','session_role','tables','tls','transaction_read_only'];
const signatures=['imortal_authentication_requests_v2.consume(bytea)',
 'imortal_authentication_requests_v2.reserve(bytea,bytea,bigint,bytea)'];
const sizeOf=Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype),'byteLength').get;
const setBytes=Uint8Array.prototype.set;
const fail=()=>{throw new Error('AUTHENTICATION_SQL_CATALOG_DENIED');};
export async function inspectAuthenticationSqlCatalog(input,expectedSha256){
 try{
  if(!(input instanceof Uint8Array)||typeof expectedSha256!=='string'||!(/^[a-f0-9]{64}$/).test(expectedSha256))fail();
  const length=sizeOf.call(input);if(length<1||length>32768)fail();const bytes=new Uint8Array(length);setBytes.call(bytes,input);
  const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes),value=JSON.parse(text);
  if(!value||Array.isArray(value)||typeof value!=='object'||Object.keys(value).sort().join('|')!==fields.join('|'))fail();
  const role=value.login_role,owner=value.owner_role;
  if(typeof role!=='string'||typeof owner!=='string'||!(/^[a-z][a-z0-9_@.-]{0,126}$/).test(role)||
   !(/^[a-z][a-z0-9_@.-]{0,126}$/).test(owner)||role===owner||value.session_role!==role||
   value.protocol!=='imortal-authentication-sql-catalog-v2'||value.database!=='imortal_native_auth'||
   value.schema!=='imortal_authentication_requests_v2'||value.replication_role!=='origin'||value.tls!==true||value.schema_usage!==true)fail();
  for(const field of ['database_create','database_owner','database_temp','public_schema_create','public_schema_usage','replication_parameter_alter_system','replication_parameter_set','schema_create','transaction_read_only'])if(value[field]!==false)fail();
  if(!Array.isArray(value.memberships)||value.memberships.length!==0||
   !Array.isArray(value.role_flags)||value.role_flags.length!==6||value.role_flags.some((flag,i)=>flag!==(i===0))||
   !Array.isArray(value.owner_role_flags)||value.owner_role_flags.length!==6||value.owner_role_flags.some(flag=>flag!==false))fail();
  if(!Array.isArray(value.functions)||value.functions.length!==2||!Array.isArray(value.tables)||value.tables.length!==2)fail();
  for(let i=0;i<2;i++){
   const row=value.functions[i],table=value.tables[i];
   if(!Array.isArray(row)||row.length!==8||row[0]!==signatures[i]||row[1]!==owner||typeof row[2]!=='string'||
    !(/^[a-f0-9]{64}$/).test(row[2])||row[2]==='0'.repeat(64)||row[3]!==true||row[4]!=='search_path=pg_catalog'||
    row[5]!==true||row[6]!==false||row[7]!==false)fail();
   if(!Array.isArray(table)||table.length!==9||table[0]!==['limits','requests'][i]||table[1]!==owner||table.slice(2).some(flag=>flag!==false))fail();
  }
  if(JSON.stringify(Object.fromEntries(fields.map(key=>[key,value[key]])))!==text)fail();
  const actual=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');
  if(actual!==expectedSha256)fail();
  return Object.freeze({kind:'unverified-public-authentication-sql-catalog-review',catalogDigest:actual,runtimeRole:role,schemaOwner:owner});
 }catch{fail();}
}
