"""Protected Kraken permission-query adapter. Read-only; cannot place trades.

API secrets are read only from anchored encrypted connection records inside the
TEE. Registry, nonce reservation, exact egress root/disclosure and current route
pins are deployment dependencies. No env/key argument or direct HTTP fallback.
"""
import base64,hashlib,hmac,re
from copy import deepcopy
from ipaddress import ip_network
from urllib.parse import urlencode,quote
from .common import CustodyDenied,digest,snapshot_public_json, snapshot_inspection_json
from .anchored_records import AnchoredPrivateRecordRepository
from .private_records import snapshot_record_scope
from .https_egress import HttpsRoute
ROUTE='kraken-key-permissions'
ORIGIN='https://api.kraken.com'
PATH='/0/private/GetApiKeyInfo'
ALLOWED=frozenset({'query-funds','query-open-trades','query-closed-trades','query-ledger','modify-trades','close-trades','create-ws-token'})
REQUIRED=frozenset({'query-funds','modify-trades','close-trades'})
def trade_only(response):
 try:
  permissions=response['result']['permissions']
  return (response['error']==[] and type(permissions) is list and all(type(p) is str for p in permissions)
   and len(permissions)==len(set(permissions)) and REQUIRED<=set(permissions)<=ALLOWED)
 except Exception:return False

def _ip_networks(values):
 if type(values) is not list or not values:
  raise ValueError()
 networks=set()
 for value in values:
  if type(value) is not str or len(value)>49 or re.fullmatch(r'[0-9A-Fa-f:.]+(?:/[0-9]{1,3})?',value) is None:
   raise ValueError()
  networks.add(ip_network(value,strict=True))
 if len(networks)!=len(values):
  raise ValueError()
 return networks

def require_enrolled_key_info(result, expected):
 """Check decoded key identity and IP policy within the protected transport."""
 try:
  expected=snapshot_public_json(expected)
  if (type(expected) is not dict or set(expected)!={'keySha256','egressNetworks'}
      or type(expected['keySha256']) is not str or re.fullmatch(r'[0-9a-f]{64}',expected['keySha256']) is None
      or type(result) is not dict or any(type(field) is not str for field in result)):
   raise ValueError()
  key=result.get('apiKey')
  if (type(key) is not str or not 1<=len(key)<=256 or re.fullmatch(r'[A-Za-z0-9+/=_-]+',key) is None
      or not hmac.compare_digest(hashlib.sha256(key.encode('ascii')).hexdigest(),expected['keySha256'])
      or _ip_networks(result.get('ipAllowlist'))!=_ip_networks(expected['egressNetworks'])):
   raise ValueError()
 except Exception:
  raise CustodyDenied('KRAKEN_KEY_INFO_BINDING_REQUIRED') from None

def candidate_permission_route(*,peer_ip,certificate_sha256,policy_digest):
 return HttpsRoute(origin=ORIGIN,peer_ip=peer_ip,certificate_sha256=certificate_sha256,policy_digest=policy_digest,
  operations=frozenset({('POST',PATH)}),classifications=frozenset({'private-user'}),
  credential_headers=frozenset({'api-key','api-sign'}),request_encoding='form',response_limit=32768)

def permission_request(request,payload):
 return (type(request) is dict and request.get('protocol')=='imortal-egress-request-v1'
  and request.get('route')==ROUTE and request.get('origin')==ORIGIN and request.get('method')=='POST'
  and request.get('path')==PATH and request.get('classification')=='private-user'
  and type(payload) is dict and set(payload)=={'nonce'} and type(payload['nonce']) is str
  and re.fullmatch(r'[1-9][0-9]{0,19}',payload['nonce']) is not None and request.get('payload_digest')==digest(payload))

class KrakenPermissionCredentials:
 def __init__(self,*,records,registry):
  if not isinstance(records,AnchoredPrivateRecordRepository) or not callable(getattr(registry,'binding_for_egress',None)) or not callable(getattr(registry,'is_current',None)):
   raise CustodyDenied('KRAKEN_PROTECTED_CREDENTIALS_REQUIRED')
  self.records=records;self.registry=registry
 def headers_for(self,request,*,authorize):
  try:
   request = snapshot_public_json(request)
   def current():
    if authorize() is not True or self.registry.is_current(deepcopy(request)) is not True or authorize() is not True:raise ValueError()
   current();binding=self.registry.binding_for_egress(deepcopy(request));current()
   if type(binding) is not dict or set(binding)!={'credential_scope','payload'} or not permission_request(request,binding['payload']):raise ValueError()
   scope=snapshot_record_scope(binding['credential_scope'])
   if scope.purpose!='connection':raise ValueError()
   credential=self.records.read(scope);current()
   if (type(credential) is not dict or set(credential)!={'protocol','api_key','api_secret_b64'}
    or credential['protocol']!='imortal-kraken-api-credential-v1'
    or type(credential['api_key']) is not str or not re.fullmatch(r'[A-Za-z0-9+/=_-]{1,256}',credential['api_key'])
    or type(credential['api_secret_b64']) is not str or len(credential['api_secret_b64'])>512):raise ValueError()
   secret=base64.b64decode(credential['api_secret_b64'],validate=True)
   if not 32<=len(secret)<=256:raise ValueError()
   payload=binding['payload'];body=urlencode(sorted(payload.items()),quote_via=quote)
   message=PATH.encode()+hashlib.sha256((payload['nonce']+body).encode()).digest()
   signature=base64.b64encode(hmac.new(secret,message,hashlib.sha512).digest()).decode();del secret
   current()
   return {'api-key':credential['api_key'],'api-sign':signature}
  except Exception:raise CustodyDenied('KRAKEN_CREDENTIAL_RELEASE_DENIED') from None

class KrakenPermissionHandler:
 def __init__(self,*,registry):
  if not callable(getattr(registry,'prepare_permission_egress',None)):raise CustodyDenied('KRAKEN_PERMISSION_POLICY_REQUIRED')
  self.registry=registry
 def execute(self,request,intent,*,egress,authorize):
  try:
   request, intent = snapshot_public_json([request, intent])
   if request['venue_id']!='kraken' or request['action'] not in ('exchange.permissions','exchange.probe'):raise ValueError()
   if authorize() is not True:raise ValueError()
   # Must reserve a fresh persistent nonce and obtain the independent exact
   # egress root/disclosure receipts for the actual enrolled account/credential.
   bundle = snapshot_public_json(self.registry.prepare_permission_egress(deepcopy(request), deepcopy(intent)))
   if type(bundle) is not dict or set(bundle)!={'request','payload','challenge','root_receipt','disclosure_receipt'} or not permission_request(bundle['request'],bundle['payload']) or bundle['request'].get('subject_digest')!=request['subject_digest']:raise ValueError()
   if authorize() is not True:raise ValueError()
   response = snapshot_inspection_json(egress.execute(**bundle, parent_authorize=authorize))
   if authorize() is not True or type(response) is not dict or response.get('error')!=[] or type(response.get('result')) is not dict:raise ValueError()
   if request['action']=='exchange.probe':return {'authenticated':True,'permissionVerificationRequired':True}
   if not trade_only(response):raise ValueError()
   return {'verified':True}
  except Exception:raise CustodyDenied('KRAKEN_PERMISSION_VERIFICATION_REQUIRED') from None
