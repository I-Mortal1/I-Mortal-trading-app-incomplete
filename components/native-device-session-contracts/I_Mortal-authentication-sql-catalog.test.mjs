import {test} from 'node:test';
import assert from 'node:assert/strict';
import {inspectAuthenticationSqlCatalog as inspect} from './I_Mortal-authentication-sql-catalog.mjs';
const canonical=value=>JSON.stringify(Object.fromEntries(Object.entries(value).sort(([a],[b])=>a<b?-1:a>b?1:0)));
const wire=value=>new TextEncoder().encode(canonical(value));
const hash=async bytes=>Buffer.from(await crypto.subtle.digest('SHA-256',bytes)).toString('hex');
const base=()=>({database:'imortal_native_auth',database_create:false,database_owner:false,database_temp:false,
 functions:[['imortal_authentication_requests_v2.consume(bytea)','imortal_request_owner','1'.repeat(64),true,'search_path=pg_catalog',true,false,false],
  ['imortal_authentication_requests_v2.reserve(bytea,bytea,bigint,bytea)','imortal_request_owner','2'.repeat(64),true,'search_path=pg_catalog',true,false,false]],
 login_role:'imortal_request_runtime',memberships:[],owner_role:'imortal_request_owner',owner_role_flags:Array(6).fill(false),
 protocol:'imortal-authentication-sql-catalog-v2',public_schema_create:false,public_schema_usage:false,
 replication_parameter_alter_system:false,replication_parameter_set:false,replication_role:'origin',
 role_flags:[true,false,false,false,false,false],schema:'imortal_authentication_requests_v2',schema_create:false,schema_usage:true,
 session_role:'imortal_request_runtime',tables:[['limits','imortal_request_owner',...Array(7).fill(false)],['requests','imortal_request_owner',...Array(7).fill(false)]],tls:true,transaction_read_only:false});
const denied=async(value,pin)=>{const bytes=wire(value);await assert.rejects(inspect(bytes,pin??await hash(bytes)),{message:'AUTHENTICATION_SQL_CATALOG_DENIED'});};
test('restricted public capture returns an immutable non-authority review',async()=>{
 const bytes=wire(base()),result=await inspect(bytes,await hash(bytes));assert(Object.isFrozen(result));
 assert.equal(result.kind,'unverified-public-authentication-sql-catalog-review');assert(!('connection' in result));assert(!('token' in result));assert(!('accepted' in result));
});
test('catalog and function-body hash changes fail a fixed expected pin',async()=>{
 const value=base(),pin=await hash(wire(value));await denied(value,'0'.repeat(64));value.functions[0][2]='3'.repeat(64);await denied(value,pin);
});
test('every runtime administrative flag and owner login/privilege flag denies',async()=>{
 for(let i=0;i<6;i++){const value=base();value.role_flags[i]=!value.role_flags[i];await denied(value);const owner=base();owner.owner_role_flags[i]=true;await denied(owner);}
});
test('all direct table privileges deny independently',async()=>{
 for(let table=0;table<2;table++)for(let privilege=2;privilege<9;privilege++){const value=base();value.tables[table][privilege]=true;await denied(value);}
});
test('function execution, security-definer, search path and ACL constraints are exact',async()=>{
 for(const [index,bad] of [[3,false],[4,'search_path=public,pg_temp'],[5,false],[6,true],[7,true]]){
  const value=base();value.functions[0][index]=bad;await denied(value);
 }
});
test('database/schema ownership, create and temp privileges deny',async()=>{
 for(const key of ['database_create','database_owner','database_temp','public_schema_create','public_schema_usage','replication_parameter_alter_system','replication_parameter_set','schema_create','transaction_read_only'])await denied({...base(),[key]:true});
 for(const key of ['tls','schema_usage'])await denied({...base(),[key]:false});
});
test('role impersonation, membership escalation and owner reuse deny',async()=>{
 await denied({...base(),session_role:'another_role'});await denied({...base(),memberships:['admin_role']});
 await denied({...base(),owner_role:'imortal_request_runtime'});await denied({...base(),login_role:'bad role'});
});
test('wrong schema/database, extra tables or functions and wrong ownership deny',async()=>{
 await denied({...base(),database:'postgres'});await denied({...base(),schema:'imortal_scaling'});
 const table=base();table.tables.push(['extra',table.owner_role,...Array(7).fill(false)]);await denied(table);
 const fn=base();fn.functions.push(fn.functions[0]);await denied(fn);
 const owner=base();owner.tables[0][1]=owner.login_role;await denied(owner);
 await denied({...base(),replication_role:'replica'});
});
test('unknown fields, private material labels and authority flags are not accepted',async()=>{
 for(const key of ['private_key','api_key','password','hardwareVerified','approved','command'])await denied({...base(),[key]:'synthetic forbidden input'});
});
test('duplicates, whitespace, BOM and invalid UTF-8 deny',async()=>{
 const text=canonical(base());for(const raw of [' '+text,'\uFEFF'+text,text.replace('{','{"tls":false,')]){
  const bytes=new TextEncoder().encode(raw);await assert.rejects(inspect(bytes,await hash(bytes)),{message:'AUTHENTICATION_SQL_CATALOG_DENIED'});
 }
 const bad=new Uint8Array([255]);await assert.rejects(inspect(bad,await hash(bad)),{message:'AUTHENTICATION_SQL_CATALOG_DENIED'});
});
test('byte bounds, object substitutes and malformed row shapes deny',async()=>{
 await assert.rejects(inspect(new Uint8Array(32769),'1'.repeat(64)),{message:'AUTHENTICATION_SQL_CATALOG_DENIED'});
 await assert.rejects(inspect(base(),'1'.repeat(64)),{message:'AUTHENTICATION_SQL_CATALOG_DENIED'});
 const bad=base();bad.functions[0]={};await denied(bad);
});
test('caller mutation during asynchronous hashing does not change captured data',async()=>{
 const bytes=wire(base()),pin=await hash(bytes),operation=inspect(bytes,pin);bytes.fill(0);
 assert.equal((await operation).runtimeRole,'imortal_request_runtime');
});
