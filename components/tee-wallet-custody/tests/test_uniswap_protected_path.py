"""Integrated protected quote path, simulated TLS; no real provider/TEE access."""
from copy import deepcopy
from email.message import Message
import hashlib
import ssl
import unittest
from unittest.mock import Mock,patch
from imortal_custody.common import canonical,CustodyDenied
from imortal_custody.uniswap_egress import compose_uniswap_quotes,PATH
from imortal_custody.uniswap_quote_rpc import ProtectedUniswapQuoteRpc
from imortal_custody.uniswap_registry import ProtectedQuoteOperationRegistry
import test_uniswap_credentials as credentials
import test_uniswap_egress as quotes
import test_uniswap_registry as registry
from inspection_fixture import connection_inspector

class Tests(unittest.TestCase):
    def setUp(self):
        from test_operation_boundary import OperationTests
        self.operation=OperationTests();self.operation.setUp();self.addCleanup(self.operation.tearDown)
        self.credential=credentials.Tests();self.credential.setUp()
        self.body=quotes.payload();self.bindings=registry.Bindings(self.body)
        self.context=ssl.create_default_context();self.context.minimum_version=ssl.TLSVersion.TLSv1_3
        class Disclosure:
            def verify(self,*args,**kwargs):return True
        def factory(body,authority):
            return compose_uniswap_quotes(payload=body,authority=authority,
                credentials=self.credential.provider,credential_ref='a'*64,
                peer_ip='8.8.8.8',certificate_sha256=hashlib.sha256(b'synthetic cert').hexdigest(),
                policy_digest='b'*64,context=self.context,route_authority=lambda *args:True,
                disclosure=Disclosure(),inspection=connection_inspector(lambda:self.operation.now))
        def commit(*,challenge,root_intent,authorize):
            self.assertIs(authorize(),True)
            self.assertEqual(root_intent,self.operation.authority.root_intent(challenge))
            return self.operation.receipt(challenge)
        self.registry=ProtectedQuoteOperationRegistry(authority=self.operation.authority,
            bindings=self.bindings,broker_factory=factory,root_committer=commit,
            disclosure_issuer=lambda **kwargs: {} if kwargs['authorize']() is True else None)
        self.rpc=ProtectedUniswapQuoteRpc(authenticate_channel=lambda _:deepcopy(self.operation.subject),
                                         registry=self.registry,max_parallel=1)
        self.raw=Mock();self.tls=Mock();self.connection=Mock()
        self.tls.version.return_value='TLSv1.3';self.tls.getpeercert.return_value=b'synthetic cert'
        self.tls.selected_alpn_protocol.return_value='http/1.1'
        self.provider_result=dict(routing='CLASSIC',quote=dict(
            input=dict(token=self.body['tokenIn'],amount=self.body['amount']),
            output=dict(token=self.body['tokenOut'],amount='12345'),quoteId='synthetic-api-only'),
            permitData={'data':'do not return'})
    def call(self):
        wire=canonical(self.provider_result);response=Mock(status=200);response.headers=Message()
        response.headers['Content-Type']='application/json'
        response.headers['Content-Length']=str(len(wire));response.read.return_value=wire
        self.connection.getresponse.return_value=response
        with (patch('imortal_custody.https_egress.socket.socket',return_value=self.raw),
              patch.object(self.context,'wrap_socket',return_value=self.tls),
              patch('imortal_custody.https_egress.http.client.HTTPConnection',return_value=self.connection),
              patch('imortal_custody.https_egress.threading.Timer')):
            return self.rpc.quote('synthetic-verified-channel',self.body)
    def test_full_protected_quote_path_and_fresh_refresh(self):
        for _ in range(2):
            result=self.call()
            self.assertEqual(result['amountOut'],'12345')
            self.assertIs(result['executionAuthorized'],False)
            self.assertNotIn('synthetic-api-only',str(result))
            self.assertNotIn('permitData',result)
        self.assertEqual(self.credential.records.reads,2)
        self.assertEqual(self.connection.request.call_count,2)
        self.assertEqual(self.connection.request.call_args.args[:2],('POST',PATH))
        self.assertEqual(self.connection.request.call_args.kwargs['headers']['x-api-key'],'synthetic-api-only')
    def test_unapproved_tls_peer_cannot_read_credentials_or_transmit(self):
        self.tls.getpeercert.return_value=b'wrong certificate'
        with self.assertRaises(CustodyDenied):self.call()
        self.assertEqual(self.credential.records.reads,0);self.connection.request.assert_not_called()
    def test_revoked_root_cannot_connect_or_read_credentials(self):
        self.operation.current=False
        with self.assertRaises(CustodyDenied):self.call()
        self.raw.connect.assert_not_called();self.assertEqual(self.credential.records.reads,0)
    def test_revoked_credential_cannot_transmit(self):
        self.credential.registry.allowed=False
        with self.assertRaises(CustodyDenied):self.call()
        self.connection.request.assert_not_called();self.assertEqual(self.credential.records.reads,0)
    def test_malformed_upstream_output_never_published(self):
        self.provider_result['quote']['output']['amount']='1e100'
        with self.assertRaisesRegex(CustodyDenied,'PROTECTED_QUOTE_OUTCOME_UNCERTAIN'):self.call()
        self.assertEqual(self.connection.request.call_count,1)
    def test_revoked_session_during_credential_read_prevents_http_write(self):
        original=self.credential.records.read
        def read(scope):
            value=original(scope);self.bindings.allowed=False;return value
        self.credential.records.read=read
        # Reconstruct to pin the reviewed test repository method before planning.
        from imortal_custody.uniswap_credentials import ProtectedUniswapQuoteCredentials
        self.credential.provider=ProtectedUniswapQuoteCredentials(records=self.credential.records,
                                                                 registry=self.credential.registry)
        with self.assertRaises(CustodyDenied):self.call()
        self.connection.request.assert_not_called()

if __name__=='__main__':unittest.main()
