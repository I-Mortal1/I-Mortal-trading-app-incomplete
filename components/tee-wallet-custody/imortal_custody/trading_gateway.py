"""I_Mortal bounded mutually authenticated TLS ingress for root-authorized trading.

No key loading, trust discovery, public bind default, fixture verifier, account
credential endpoint or command-line activation. Protected production composition
must supply real attestation, peer enrollment, current root and provider handlers.
"""
import hashlib
import re
import threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from .common import CustodyDenied,canonical,hex_digest
from .mtls import tls_context
from .trading_operations import ProtectedTradingOperations
from .trading_request_budget import new_trading_budget,require_trading_budget_callback
from .trading_subject import snapshot_trading_subject
from .trading_json import bounded_trading_json as strict_json,MAX_WIRE_BYTES as LIMIT
PATH='/v1/trading/execute'

class TradingGatewayProtocol:
 def __init__(self,*,workflow,peer_authority):
  if not isinstance(workflow,ProtectedTradingOperations) or not callable(getattr(peer_authority,'is_current',None)):
   raise CustodyDenied('TRADING_GATEWAY_COMPOSITION_REQUIRED')
  self.workflow=workflow;self.peers=peer_authority
 def handle(self,wire,peer_certificate_sha256,*,request_current=None):
  budget=None
  try:
   budget=new_trading_budget()
   request_current=require_trading_budget_callback(request_current)
   def current():
    budget.check()
    if request_current is not None and request_current() is not None:raise ValueError()
    budget.check()
   current()
   hex_digest(peer_certificate_sha256)
   if type(wire) is not bytes or not 0<len(wire)<=LIMIT:raise ValueError()
   body=strict_json(wire)
   if type(body) is not dict or set(body)!={'request','challenge','root_receipt','vendor_token'}:raise ValueError()
   # Snapshot subject comes only from the exact root challenge; the root verifier
   # below independently authenticates it. Peer enrollment is not root approval.
   subject=snapshot_trading_subject(body['challenge']['scope']['subject'])
   def channel_current():
    current()
    now=self.workflow.now()
    current()
    if self.peers.is_current(peer_certificate_sha256,dict(subject),now) is not True:
     raise CustodyDenied('TRADING_PEER_ENROLLMENT_REQUIRED')
    current()
    return True
   channel_current()
   result=self.workflow.execute(**body,channel_authorize=channel_current)
   channel_current()
   if len(canonical(result))>16384:raise ValueError()
   current()
   return result
  except Exception:raise CustodyDenied('TRADING_GATEWAY_DENIED_OR_UNCERTAIN') from None
  finally:
   if budget is not None:budget.retire()

def trading_gateway_server(address,*,context,protocol_factory=None,max_connections=8):
 tls_context(context)
 if not callable(protocol_factory) or type(max_connections) is not int or not 1<=max_connections<=32:
  raise CustodyDenied('TRADING_GATEWAY_COMPOSITION_REQUIRED')
 class Server(ThreadingHTTPServer):
  daemon_threads=True
  def handle_error(self,*_):pass
  def process_request(self,request,address):
   if not self.slots.acquire(blocking=False):self.shutdown_request(request);return
   try:super().process_request(request,address)
   except BaseException:self.slots.release();raise
  def process_request_thread(self,request,address):
   secured=None
   try:
    request.settimeout(10);secured=context.wrap_socket(request,server_side=True)
    super().process_request_thread(secured,address)
   except Exception:self.shutdown_request(secured if secured is not None else request)
   finally:self.slots.release()
 class Handler(BaseHTTPRequestHandler):
  protocol_version='HTTP/1.0'
  def log_message(self,*_):pass
  def setup(self):super().setup();self.connection.settimeout(10)
  def do_POST(self):
   try:
    if (self.path!=PATH or self.headers.get('Content-Type')!='application/json'
     or len(self.headers.get_all('Content-Type',[]))!=1
     or len(self.headers.get_all('Content-Length',[]))!=1
     or self.headers.get('Transfer-Encoding') is not None
     or self.headers.get('Content-Encoding') is not None):raise ValueError()
    length=self.headers.get('Content-Length','')
    if not re.fullmatch(r'[1-9][0-9]{0,6}',length) or int(length)>LIMIT:raise ValueError()
    wire=self.rfile.read(int(length))
    if len(wire)!=int(length):raise ValueError()
    peer=self.connection.getpeercert(binary_form=True)
    if not peer:raise ValueError()
    # Request-owned protected context: SQLite journals must be opened and
    # closed on this worker thread. Never disable journal thread safeguards.
    with protocol_factory() as protocol:
     if not isinstance(protocol,TradingGatewayProtocol):raise ValueError()
     result=protocol.handle(wire,hashlib.sha256(peer).hexdigest())
    data=canonical(result)
    self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(data)));self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(data)
   except Exception:
    self.send_response(503);self.send_header('Content-Length','0');self.send_header('Cache-Control','no-store');self.end_headers()
 server=Server(address,Handler);server.slots=threading.BoundedSemaphore(max_connections)
 return server
