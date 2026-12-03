"""Root-authorized encrypted trading intents; no listener or default handlers.

Deployment-owned handlers must independently validate provider permissions,
exact decoded transactions, cumulative budgets, fees and simulation inside the
attested workload. Root/channel attestation and durable authorities are required
composition dependencies, never supplied by browser flags or a model.
"""
from copy import deepcopy
import math
import re
from .common import CustodyDenied,canonical,digest,hex_digest,snapshot_inspection_json,snapshot_public_json
from .operation_authority import UserOperationAuthority
from .anchored_records import AnchoredPrivateRecordRepository
from .private_records import snapshot_record_scope
from .egress import ProtectedEgressBroker
from .platform_dex_bindings import ACTION as PLATFORM_DEX_BINDING, binding_result
from .trading_catalog import VENUES, OPERATIONS
from .trading_subject import snapshot_trading_subject
from .dex_execution_admission import DEX_VENUES
from .journal import AuthorizationJournal

_CEX_BINDING_ACTIONS = frozenset({'exchange.order', 'exchange.cancel', 'exchange.status'})
_RETIREMENT_ACTIONS = _CEX_BINDING_ACTIONS | {'wallet.prepare-swap', 'wallet.swap'}

def public_result(action,venue,value):
 try:
  if action==PLATFORM_DEX_BINDING:return binding_result(value)
  value=snapshot_inspection_json(value)
  if type(value) is not dict or len(canonical(value))>4096:raise ValueError()
  def exact(fields):return set(value)==set(fields)
  def ref(v):return isinstance(v,str) and re.fullmatch(r'[-A-Za-z0-9_:.]{1,160}',v)
  if action=='exchange.probe':ok=exact(('authenticated','permissionVerificationRequired')) and value['authenticated'] is True and value['permissionVerificationRequired'] is True
  elif action=='exchange.permissions':ok=exact(('verified',)) and value['verified'] is True
  elif action in ('exchange.order','exchange.cancel'):ok=exact(('id',)) and ref(value['id'])
  elif action=='exchange.status':ok=exact(('id','symbol','status','filled','remaining')) and ref(value['id']) and ref(value['symbol'].replace('/','-')) and value['status'] in ('open','closed','canceled','expired','rejected') and all(type(value[k]) in (int,float) and math.isfinite(value[k]) and value[k]>=0 for k in ('filled','remaining'))
  elif action=='wallet.prepare-swap':ok=exact(('exchangeId','planRef','planDigest')) and value['exchangeId']==venue and hex_digest(value['planRef']) and hex_digest(value['planDigest'])
  elif action in ('wallet.swap','wallet.send'):ok=exact(('hash',)) and ref(value['hash'])
  elif action in ('wallet.provision','wallet.receive'):ok=exact(('address','networkRef')) and ref(value['address']) and hex_digest(value['networkRef'])
  else:ok=False
  if not ok:raise ValueError()
  return value
 except Exception:raise CustodyDenied('TRADING_PUBLIC_RESULT_REJECTED') from None

class ProtectedTradingOperations:
 def __init__(self,*,authority,records,registry,handlers,egress,clock,attestation,channel_spki_digest,platform,
              agent_retirement=None):
  if (not isinstance(authority,UserOperationAuthority) or not isinstance(records,AnchoredPrivateRecordRepository)
    or not isinstance(egress,ProtectedEgressBroker) or egress.authority is not authority
    or not callable(getattr(registry,'scope_for_intent',None)) or not callable(getattr(registry,'is_current',None))
    or type(handlers) is not dict or not set(handlers)<=VENUES
    or any(not callable(getattr(h,'execute',None)) for h in handlers.values()) or not callable(clock)
    or not callable(getattr(attestation,'verify',None)) or platform not in ('amd-sev-snp','intel-tdx')):
   raise CustodyDenied('PROTECTED_TRADING_COMPOSITION_REQUIRED')
  self.attestation=attestation;self.channel=hex_digest(channel_spki_digest);self.platform=platform
  self._agent_retirement=agent_retirement
  self.authority=authority;self.records=records;self.registry=registry;self.handlers=dict(handlers);self.egress=egress;self.clock=clock;self.last=-1
 def now(self):
  now=self.clock()
  if type(now) is not int or now<0 or now<self.last:raise CustodyDenied('TRUSTED_TRADING_TIME_REQUIRED')
  self.last=now;return now
 @staticmethod
 def describe(*,venue_id,action,subject_digest,intent_ref,intent_digest,command_digest):
  if venue_id not in VENUES or action not in OPERATIONS:raise CustodyDenied('TRADING_OPERATION_UNSUPPORTED')
  return {'protocol':'imortal-protected-trading-v1','venue_id':venue_id,'action':action,'subject_digest':hex_digest(subject_digest),'intent_ref':hex_digest(intent_ref),'intent_digest':hex_digest(intent_digest),'command_digest':hex_digest(command_digest)}
 @staticmethod
 def slot(request):return digest({'protocol':'imortal-trading-once-v1','venue_id':request['venue_id'],'intent_ref':request['intent_ref']})
 def challenge(self,*,request,subject,workload_digest,policy_revision,grant_revision):
  request=self._request(request)
  if request['venue_id'] not in self.handlers:raise CustodyDenied('TRADING_OPERATION_UNSUPPORTED')
  subject=snapshot_trading_subject(subject)
  if digest(subject)!=request['subject_digest']:raise CustodyDenied('TRADING_SUBJECT_REQUIRED')
  return self.authority.issue(subject=subject,operation=OPERATIONS[request['action']],resource_digest=digest(request),workload_digest=workload_digest,policy_revision=policy_revision,grant_revision=grant_revision,execution_slot=self.slot(request))
 def _request(self,request):
  try:
   request=snapshot_public_json(request)
   if type(request) is not dict:raise ValueError()
   expected=self.describe(**{k:request[k] for k in ('venue_id','action','subject_digest','intent_ref','intent_digest','command_digest')})
   if request!=expected:raise ValueError()
   return deepcopy(expected)
  except Exception:raise CustodyDenied('TRADING_REQUEST_REJECTED') from None
 def binding(self,request,challenge):
  return {'protocol':'imortal-trading-attestation-v1','nonce':hex_digest(challenge['nonce']),'policy_digest':self.authority.policy,'workload_digest':hex_digest(challenge['scope']['workload_digest']),'request_digest':digest(request),'channel_spki_digest':self.channel}
 def execute(self,*,request,challenge,root_receipt,vendor_token=None,channel_authorize=None):
  if not callable(channel_authorize):raise CustodyDenied('TRADING_CHANNEL_REQUIRED')
  def channel_current():
   if channel_authorize() is not True:raise CustodyDenied('TRADING_CHANNEL_REQUIRED')
  channel_current()
  request=self._request(request)
  if request['venue_id'] not in self.handlers:raise CustodyDenied('TRADING_OPERATION_UNSUPPORTED')
  try:
   challenge,root_receipt=snapshot_public_json([challenge,root_receipt])
   scope=challenge['scope']
   request_id=challenge['request_id']
   if (scope['operation']!=OPERATIONS[request['action']]
       or digest(snapshot_trading_subject(scope['subject']))!=request['subject_digest']
       or scope.get('resource_digest')!=digest(request)
       or type(request_id) is not str):raise ValueError()
   stored=self.authority.journal.current(hex_digest(request_id))
   if not stored or stored.get('execution_slot')!=self.slot(request):raise ValueError()
  except Exception:raise CustodyDenied('TRADING_ROOT_AUTHORIZATION_REQUIRED') from None
  try:vendor_token=snapshot_public_json(vendor_token)
  except Exception:raise CustodyDenied('TRADING_ATTESTATION_REQUIRED') from None
  binding=self.binding(request,challenge)
  def attested():
   now=self.now()
   try:verified=snapshot_public_json(self.attestation.verify(snapshot_public_json(vendor_token),deepcopy(binding),now=now,issued_at=challenge['issued_at']))
   except Exception:raise CustodyDenied('TRADING_ATTESTATION_REQUIRED') from None
   if type(verified) is not dict or verified.get('platform')!=self.platform or verified.get('binding_digest')!=digest(binding) or type(verified.get('expires_at')) is not int or not now<verified['expires_at']<=challenge['issued_at']+120:raise CustodyDenied('TRADING_ATTESTATION_REQUIRED')
   if self.now()>=verified['expires_at']:raise CustodyDenied('TRADING_ATTESTATION_EXPIRED')
  attested()
  def binding_current():
   if request['venue_id'] in DEX_VENUES or request['action'] not in _CEX_BINDING_ACTIONS:
    return
   try:
    verify=getattr(self.registry,'cex_binding_is_current',None)
    if not callable(verify) or verify(deepcopy(request),deepcopy(scope),self.now()) is not True:
     raise ValueError()
   except Exception:raise CustodyDenied('PROTECTED_CEX_BINDING_REQUIRED') from None
  binding_current()
  retirement=getattr(self,'_agent_retirement',None)
  def grant_current():
   if request['action'] not in _RETIREMENT_ACTIONS:return
   subject=snapshot_trading_subject(scope['subject'])
   if (type(retirement) is not AuthorizationJournal or self._agent_retirement is not retirement
       or retirement.agent_grant_is_retired(account_ref=subject['account_ref'],grant_ref=subject['grant_ref']) is not False):
    raise CustodyDenied('TRADING_GRANT_RETIRED_OR_UNVERIFIED')
  grant_current()
  consumed=self.authority.consume(challenge,root_receipt,resource_digest=digest(request))
  try:
   intent=None
   def fresh():
    if intent is not None and self.now()>=intent['expires_at']:raise CustodyDenied('TRADING_INTENT_EXPIRED')
   def authorize():
    channel_current();fresh();attested();self.authority.revalidate(consumed)
    if self.registry.is_current(deepcopy(request),deepcopy(scope),self.now()) is not True:raise CustodyDenied('TRADING_CURRENT_POLICY_REQUIRED')
    binding_current()
    grant_current()
    self.authority.revalidate(consumed);attested();fresh();channel_current();return True
   authorize();record_scope=snapshot_record_scope(self.registry.scope_for_intent(deepcopy(request),deepcopy(scope)))
   if record_scope.purpose not in ('connection','transaction'):raise ValueError()
   authorize();intent=snapshot_inspection_json(self.records.read(record_scope))
   if (type(intent) is not dict
       or set(intent)!={'protocol','subject_digest','venue_id','action','command_digest','expires_at','parameters'}
       or intent['protocol']!='imortal-trading-intent-v1' or digest(intent)!=request['intent_digest']
       or any(intent[k]!=request[k] for k in ('subject_digest','venue_id','action','command_digest'))
       or type(intent['expires_at']) is not int or type(intent['parameters']) is not dict
       or len(canonical(intent))>16384):raise ValueError()
   def no_secrets(value):
    if isinstance(value,dict):
     for k,v in value.items():
      if k.lower().replace('-','_') in ('private_key','seed','mnemonic','secret','password','api_key','access_token','refresh_token','url','endpoint'):raise ValueError()
      no_secrets(v)
    elif isinstance(value,list):
     for v in value:no_secrets(v)
   no_secrets(intent['parameters']);authorize()
   # Handler must resolve credentials by independently enrolled reference and
   # use exact egress root/disclosure receipts. No raw networking is provided.
   options={'egress':self.egress,'authorize':authorize}
   if request['action']==PLATFORM_DEX_BINDING:options['root_operation']=deepcopy(consumed)
   result=self.handlers[request['venue_id']].execute(deepcopy(request),deepcopy(intent),**options)
   authorize();result=public_result(request['action'],request['venue_id'],result)
   if request['action']==PLATFORM_DEX_BINDING and result['commandDigest']!=request['command_digest']:raise ValueError()
   result_digest=digest(result);self.authority.finish(consumed,result_digest=result_digest)
   # Anchoring can block. Recheck signed-current root, attestation, registry
   # and intent after durable commit, without reviving a consumed operation.
   attested();fresh();self.authority.revalidate_completed(consumed,result_digest=result_digest)
   if self.registry.is_current(deepcopy(request),deepcopy(scope),self.now()) is not True:raise CustodyDenied('TRADING_CURRENT_POLICY_REQUIRED')
   binding_current()
   grant_current()
   self.authority.revalidate_completed(consumed,result_digest=result_digest);attested();fresh();channel_current()
   return {'protocol':'imortal-tee-trading-result-v1','commandDigest':request['command_digest'],'result':result}
  except Exception:
   try:self.authority.finish(consumed)
   except Exception:pass
   raise CustodyDenied('TRADING_OUTCOME_UNCERTAIN_DO_NOT_RETRY') from None
