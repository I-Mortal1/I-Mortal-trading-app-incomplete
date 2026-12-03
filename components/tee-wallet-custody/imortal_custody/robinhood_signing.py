"""Exact-request Robinhood Ed25519 signing inside the attested custody workload.

No listener, default trust, software fallback or API-key enrollment automation.
The independent registry must validate current binding, trade grant, permissions,
order limits and reserved cumulative budget. Vault root must bind its envelope
and message hash to the consumed operation supplied as authorization.
"""
import base64
from copy import deepcopy
import json
import re
from .common import CustodyDenied, canonical, digest, hex_digest,snapshot_public_json
from .treasury_jit import require_accepted_treasury_jit_signing
from .operation_authority import UserOperationAuthority
from .tee_ed25519 import TeeEd25519Vault
from .google_hsm_wrapping import GoogleHsmDekProtector

class RobinhoodDekProtector(GoogleHsmDekProtector):
    storage_key_name = 'robinhood-storage-wrapping'

class RobinhoodEd25519Vault(TeeEd25519Vault):
    scope_protocol = 'imortal-tee-robinhood-key-v1'
    max_message_bytes = 8192

UUID = r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
BASE = '/api/v1/crypto/trading/'

def request_snapshot(request):
    try:
        request=snapshot_public_json(request)
        if (type(request) is not dict or set(request)!={'protocol','binding_ref','timestamp','method','path','body'}
                or request['protocol']!='imortal-robinhood-sign-v1'
                or not hex_digest(request['binding_ref'])
                or type(request['timestamp']) is not int or request['timestamp']<0
                or type(request['body']) is not str or len(request['body'].encode())>4096):raise ValueError()
        method,path,body=request['method'],request['path'],request['body']
        read=method=='GET' and (path==BASE+'accounts/' or re.fullmatch(BASE+'orders/'+UUID+'/',path or ''))
        cancel=method=='POST' and re.fullmatch(BASE+'orders/'+UUID+'/cancel/',path or '')
        place=method=='POST' and path==BASE+'orders/'
        if not (read or cancel or place):raise ValueError()
        if not place and body!='':raise ValueError()
        if place:
            def unique(pairs):
                out={}
                for k,v in pairs:
                    if k in out:raise ValueError()
                    out[k]=v
                return out
            order=json.loads(body,object_pairs_hook=unique)
            if (type(order) is not dict or set(order)!={'client_order_id','side','type','symbol','limit_order_config'}
                    or not re.fullmatch(UUID,order['client_order_id']) or order['side'] not in ('buy','sell')
                    or order['type']!='limit' or not re.fullmatch(r'[A-Z0-9]{1,16}-[A-Z0-9]{1,16}',order['symbol'])):raise ValueError()
            config=order['limit_order_config']
            if type(config) is not dict or set(config)!={'asset_quantity','limit_price','time_in_force'} or config['time_in_force']!='gtc':raise ValueError()
            for k in ('asset_quantity','limit_price'):
                value=config[k]
                if type(value) is not str or not re.fullmatch(r'\d{1,24}(?:\.\d{1,18})?',value) or not any(c in '123456789' for c in value):raise ValueError()
        return request
    except Exception:raise CustodyDenied('ROBINHOOD_REQUEST_DENIED') from None

def operation_name(request):
    return 'exchange.read' if request['method']=='GET' else 'exchange.order'

def execution_slot(request):
    # Stable across new root grants/timestamps; no duplicate order/cancel signing.
    if request['path']==BASE+'orders/':
        identity=json.loads(request['body'])['client_order_id']
    elif request['method']=='POST':identity=request['path']
    else:identity=digest(request)
    return digest({'protocol':'imortal-robinhood-once-v1','binding_ref':request['binding_ref'],'identity':identity})

class ProtectedRobinhoodSigning:
    def __init__(self,*,authority,registry,vault,clock):
        if (not isinstance(authority,UserOperationAuthority) or not isinstance(vault,RobinhoodEd25519Vault)
                or not callable(getattr(registry,'resolve_current',None))
                or not callable(getattr(registry,'authorize_request',None)) or not callable(clock)):
            raise CustodyDenied('ROBINHOOD_TEE_DEPLOYMENT_REQUIRED')
        self.authority=authority;self.registry=registry;self.vault=vault;self.clock=clock;self.last_time=-1
    def _now(self):
        now=self.clock()
        if type(now) is not int or now<self.last_time or now<0:raise CustodyDenied('TRUSTED_ROBINHOOD_TIME_REQUIRED')
        self.last_time=now;return now
    def challenge(self,*,request,subject,workload_digest,policy_revision,grant_revision):
        request=request_snapshot(request)
        return self.authority.issue(subject=subject,operation=operation_name(request),resource_digest=digest(request),
            workload_digest=workload_digest,policy_revision=policy_revision,grant_revision=grant_revision,
            execution_slot=execution_slot(request))
    def sign(self,*,request,challenge,root_receipt):
        require_accepted_treasury_jit_signing()
        request=request_snapshot(request);challenge,root_receipt=snapshot_public_json([challenge,root_receipt])
        stored=self.authority.journal.current(challenge['request_id'])
        if (challenge['scope']['operation']!=operation_name(request) or not stored
                or stored.get('execution_slot')!=execution_slot(request)):
            raise CustodyDenied('ROBINHOOD_ROOT_SCOPE_REQUIRED')
        consumed=self.authority.consume(challenge,root_receipt,resource_digest=digest(request))
        try:
            def current():
                self.authority.revalidate(consumed)
                now=self._now()
                if not 0<=now-request['timestamp']<=30:raise ValueError()
                if self.registry.authorize_request(deepcopy(request),deepcopy(consumed),now) is not True:raise ValueError()
                self.authority.revalidate(consumed)
                if not 0<=self._now()-request['timestamp']<=30:raise ValueError()
            current()
            binding=deepcopy(self.registry.resolve_current(request['binding_ref'],deepcopy(consumed)))
            if (type(binding) is not dict or set(binding)!={'key_ref','public_key','api_key'}
                    or not hex_digest(binding['key_ref']) or not hex_digest(binding['public_key'])
                    or type(binding['api_key']) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{1,256}',binding['api_key'])):raise ValueError()
            message=(binding['api_key']+str(request['timestamp'])+request['path']+request['method']+request['body']).encode()
            current()
            signature=self.vault.sign(binding['key_ref'],message,{'operation':deepcopy(consumed),'request':deepcopy(request),'binding_digest':digest(binding)})
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(binding['public_key'])).verify(signature,message)
            current()
            result={'protocol':'imortal-robinhood-signature-v1','request_digest':digest(request),
                    'signature':base64.b64encode(signature).decode()}
            self.authority.finish(consumed,result_digest=digest(result))
            return result
        except Exception:
            try:self.authority.finish(consumed)
            except Exception:pass
            raise CustodyDenied('ROBINHOOD_SIGNING_UNCERTAIN_DO_NOT_RETRY') from None
