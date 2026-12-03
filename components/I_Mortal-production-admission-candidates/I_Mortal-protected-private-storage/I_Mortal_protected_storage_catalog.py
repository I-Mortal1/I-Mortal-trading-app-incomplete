"""Unselected bounded catalog decoder. A matching pin is not native authority."""
import hashlib
import json
import re
from dataclasses import dataclass
_ERROR = "I_MORTAL_STORAGE_CATALOG_REJECTED"
_LISTS = {
 "schema_acl": "grantee privilege grantable",
 "roles": "rolname rolcanlogin rolinherit rolsuper rolcreatedb rolcreaterole rolreplication rolbypassrls valid_until",
 "memberships": "role_name member_name admin_option",
 "routines": "proname arguments owner prosecdef provolatile proconfig definition_digest acl",
 "relations": "relname relkind relrowsecurity relforcerowsecurity reloptions owner acl",
 "constraints": "conname contype convalidated condeferrable condeferred enforced definition_digest",
 "indexes": "table_name index_name indisunique indisprimary indisvalid indisready definition_digest",
 "triggers": "table_name tgname tgenabled tgisinternal definition_digest",
 "columns": "table_name attname attnum data_type attnotnull attidentity attgenerated attisdropped attstorage attcompression collation default_digest acl",
 "types": "typname typtype owner typnotnull base_type default_digest acl enum_label_digests",
 "sequences": "relname data_type seqstart seqincrement seqmax seqmin seqcache seqcycle",
 "policies": "table_name polname polcmd polpermissive roles using_digest check_digest",
 "dependencies": "object_identity referenced_identity deptype",
 "extensions": "extname extversion extrelocatable owner",
 "publications": "pubname owner puballtables pubinsert pubupdate pubdelete pubtruncate pubviaroot",
}
_BOOL = set("grantable rolcanlogin rolinherit rolsuper rolcreatedb rolcreaterole rolreplication rolbypassrls admin_option prosecdef relrowsecurity relforcerowsecurity convalidated condeferrable condeferred enforced indisunique indisprimary indisvalid indisready tgisinternal attnotnull attisdropped typnotnull seqcycle polpermissive extrelocatable puballtables pubinsert pubupdate pubdelete pubtruncate pubviaroot".split())
_INT = set("attnum seqstart seqincrement seqmax seqmin seqcache".split())
_NULLABLE = set("valid_until collation default_digest base_type using_digest check_digest".split())
_ARRAY = set("proconfig reloptions roles enum_label_digests".split())
def _deny():
 raise ValueError(_ERROR)
def _digest(v):
 return type(v) is str and re.fullmatch("[a-f0-9]{64}",v) is not None and v!="0"*64
def _pairs(pairs):
 result={}
 for key,value in pairs:
  if key in result:_deny()
  result[key]=value
 return result
def _integer(raw):
 if len(raw)>20:_deny()
 value=int(raw)
 if not -(2**63)<=value<2**63:_deny()
 return value
def _bad_number(raw):
 _deny()
def _closed(v,fields):
 if type(v) is not dict or set(v)!=set(fields):_deny()
def _text(v):
 if type(v) is not str or len(v)>4096 or any(ord(c)<32 for c in v):_deny()
def _acl(v,schema=False):
 if type(v) is not list or len(v)>256:_deny()
 for entry in v:
  _closed(entry,('grantee','privilege','grantable') if schema else ('grantee','grantor','privilege','grantable'))
  for key,item in entry.items():
   if key=='grantable':
    if type(item) is not bool:_deny()
   else:_text(item)
def _bounded(v,depth=0,budget=None):
 if budget is None:budget=[0]
 budget[0]+=1
 if depth>12 or budget[0]>30000:_deny()
 if type(v) is dict:
  if len(v)>32:_deny()
  for k,item in v.items():_text(k);_bounded(item,depth+1,budget)
 elif type(v) is list:
  if len(v)>4096:_deny()
  for item in v:_bounded(item,depth+1,budget)
 elif type(v) is str:_text(v)
 elif v is not None and type(v) not in (bool,int):_deny()
@dataclass(frozen=True,slots=True)
class StorageCatalogReview:
 fingerprint:str
 schema_owner:str
 counts:tuple
 # This value is deliberately not an admission context or peer capability.
def review_storage_catalog(wire,expected_fingerprint):
 try:
  if type(wire) is not str or len(wire)>262144 or len(wire.encode('utf-8'))>262144 or not _digest(expected_fingerprint):_deny()
  value=json.loads(wire,object_pairs_hook=_pairs,parse_int=_integer,parse_float=_bad_number,parse_constant=_bad_number)
  _bounded(value);_closed(value,['schema_owner',*_LISTS]);_text(value['schema_owner'])
  if not value['schema_owner']:_deny()
  for group,fields in _LISTS.items():
   rows=value[group]
   if type(rows) is not list or len(rows)>4096:_deny()
   if group=='schema_acl':_acl(rows,True);continue
   for row in rows:
    _closed(row,fields.split())
    for key,item in row.items():
     if key in _BOOL:
      if type(item) is not bool:_deny()
     elif key in _INT:
      if type(item) is not int:_deny()
     elif key=='acl':_acl(item)
     elif key in _ARRAY:
      if item is None and key in ('proconfig','reloptions'):continue
      if type(item) is not list or len(item)>256:_deny()
      for part in item:
       if key=='enum_label_digests':
        if not _digest(part):_deny()
       else:_text(part)
     elif key.endswith('_digest'):
      if item is None and key in _NULLABLE:continue
      if not _digest(item):_deny()
     elif item is None and key in _NULLABLE:continue
     else:_text(item)
  canonical=json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
  fingerprint=hashlib.sha256(canonical).hexdigest()
  if fingerprint!=expected_fingerprint:_deny()
  return StorageCatalogReview(fingerprint,value['schema_owner'],tuple((k,len(value[k])) for k in _LISTS))
 except Exception:
  raise ValueError(_ERROR) from None
