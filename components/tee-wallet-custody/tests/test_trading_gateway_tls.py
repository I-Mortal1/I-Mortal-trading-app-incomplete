"""Actual loopback mutual TLS; ephemeral software TLS keys and synthetic root.
No provider/Google requests, production attestation, exchange keys or live orders.
"""
import datetime,hashlib,http.client,ssl,tempfile,threading,unittest,copy
from contextlib import contextmanager
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.trading_gateway import TradingGatewayProtocol
from imortal_custody.egress import ProtectedEgressBroker
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
import test_trading_gateway as fixtures
from imortal_custody.common import CustodyDenied,canonical
from imortal_custody.trading_gateway import trading_gateway_server,PATH,LIMIT
class GatewayTlsTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.tmp=tempfile.TemporaryDirectory();root=Path(cls.tmp.name);now=datetime.datetime.now(datetime.timezone.utc)
  ca_key=ec.generate_private_key(ec.SECP256R1());name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'ephemeral gateway fixture CA')])
  ca=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(ca_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+datetime.timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=True,path_length=0),True).add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),False).add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=None,decipher_only=None),True).sign(ca_key,hashes.SHA256()))
  (root/'ca.pem').write_bytes(ca.public_bytes(serialization.Encoding.PEM));cls.certs={}
  for role in ('server','client'):
   key=ec.generate_private_key(ec.SECP256R1())
   builder=x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,role)])).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+datetime.timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=False,path_length=None),True).add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),False).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if role=='server' else ExtendedKeyUsageOID.CLIENT_AUTH]),False)
   if role=='server':builder=builder.add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]),False)
   cert=builder.sign(ca_key,hashes.SHA256());cls.certs[role]=cert
   (root/(role+'.pem')).write_bytes(cert.public_bytes(serialization.Encoding.PEM));keypath=root/(role+'.key');keypath.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()));keypath.chmod(0o600)
  cls.server_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);cls.server_context.minimum_version=ssl.TLSVersion.TLSv1_3;cls.server_context.verify_mode=ssl.CERT_REQUIRED;cls.server_context.load_verify_locations(str(root/'ca.pem'));cls.server_context.load_cert_chain(str(root/'server.pem'),str(root/'server.key'))
 @classmethod
 def tearDownClass(cls):cls.tmp.cleanup()
 def setUp(self):
  self.f=fixtures.TradingGatewayTests();self.f.setUp();self.f.fingerprint=self.certs['client'].fingerprint(hashes.SHA256()).hex()
  @contextmanager
  def protocol_factory():
   original=self.f.f.workflow
   operations=AuthorizationJournal(original.authority.journal.path,stream=original.authority.journal.stream,anchor=original.authority.journal.anchor)
   records=AuthorizationJournal(original.records.journal.path,stream=original.records.journal.stream,anchor=original.records.journal.anchor)
   try:
    workflow=copy.copy(original);workflow.authority=copy.copy(original.authority);workflow.authority.journal=operations
    workflow.records=copy.copy(original.records);workflow.records.journal=records
    workflow.egress=ProtectedEgressBroker(authority=workflow.authority)
    yield TradingGatewayProtocol(workflow=workflow,peer_authority=self.f.protocol.peers)
   finally:records.close();operations.close()
  self.protocol_factory=protocol_factory
  self.server=trading_gateway_server(('127.0.0.1',0),context=self.server_context,protocol_factory=protocol_factory,max_connections=2);self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
 def tearDown(self):self.server.shutdown();self.server.server_close();self.thread.join(2);self.f.tearDown()
 def connect(self,authenticated=True):
  root=Path(self.tmp.name);context=ssl.create_default_context(cafile=str(root/'ca.pem'));context.minimum_version=ssl.TLSVersion.TLSv1_3
  if authenticated:context.load_cert_chain(str(root/'client.pem'),str(root/'client.key'))
  return http.client.HTTPSConnection('localhost',self.server.server_port,context=context,timeout=3)
 def test_real_mutual_tls_executes_root_authorized_operation_and_rejects_replay(self):
  for expected in (200,503):
   conn=self.connect()
   try:conn.request('POST',PATH,canonical(self.f.body),{'Content-Type':'application/json'});reply=conn.getresponse();self.assertEqual(reply.status,expected);reply.read()
   finally:conn.close()
  self.assertEqual(self.f.f.effects,1)
 def test_anonymous_tls_client_cannot_reach_workflow(self):
  conn=self.connect(False)
  try:
   with self.assertRaises((ssl.SSLError,ConnectionError,http.client.HTTPException)):conn.request('POST',PATH,canonical(self.f.body),{'Content-Type':'application/json'});conn.getresponse()
  finally:conn.close()
  self.assertEqual(self.f.f.effects,0)
 def test_oversized_or_unknown_route_rejected_before_effect(self):
  for path,headers in [(PATH,{'Content-Type':'application/json','Content-Length':str(LIMIT+1)}),('/v1/trading/export',{'Content-Type':'application/json'})]:
   conn=self.connect()
   try:conn.request('POST',path,b'{}',headers);reply=conn.getresponse();self.assertEqual(reply.status,503);reply.read()
   finally:conn.close()
  self.assertEqual(self.f.f.effects,0)
 def test_peer_revocation_is_enforced_even_with_valid_client_certificate(self):
  self.f.peer=False;conn=self.connect()
  try:conn.request('POST',PATH,canonical(self.f.body),{'Content-Type':'application/json'});reply=conn.getresponse();self.assertEqual(reply.status,503);reply.read()
  finally:conn.close()
  self.assertEqual(self.f.f.effects,0)
 def test_insecure_server_context_is_rejected(self):
  with self.assertRaises(CustodyDenied):trading_gateway_server(('127.0.0.1',0),context=ssl._create_unverified_context(),protocol_factory=self.protocol_factory)
