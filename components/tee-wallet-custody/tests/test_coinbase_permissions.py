"""Software fixtures, never hardware/provider acceptance."""
import base64
import json
import hashlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
import unittest
import uuid
from dataclasses import replace
import test_inference_operations as fixtures
from imortal_custody.common import CustodyDenied, digest
from imortal_custody.coinbase_permissions import (
    CoinbasePermissionCredentials, CoinbasePermissionHandler, ProtectedCoinbaseSigner, trade_only,
    candidate_permission_route, ROUTE, ORIGIN, PATH)


class CoinbasePermissionTests(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.InferenceOperationTests(); self.f.setUp()
        self.scope = replace(self.f.scope, record_ref=str(uuid.uuid4()), purpose='connection')
        self.key = 'organizations/fixture-org/apiKeys/fixture-id'
        self.portfolio = {'portfolio_uuid': '11111111-1111-4111-8111-111111111111',
                          'portfolio_type': 'CONSUMER'}
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.key_ref='c'*64
        self.public_der=self.private.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        self.reference={'protocol':'imortal-coinbase-protected-reference-v2','key_name':self.key,'key_ref':self.key_ref,'public_key_sha256':hashlib.sha256(self.public_der).hexdigest()}
        self.signer=ProtectedCoinbaseSigner(key_ref=self.key_ref,key_name=self.key,public_key_der=self.public_der,
            sign_digest=lambda op:self.private.sign(bytes.fromhex(op['signing_input_sha256']),ec.ECDSA(utils.Prehashed(hashes.SHA256()))),current=lambda op:True)
        self.now = self.timestamp = 1700000000000
        self.allowed = True
        self.request = {'protocol': 'imortal-egress-request-v1', 'route': ROUTE, 'origin': ORIGIN,
                        'method': 'GET', 'path': PATH, 'classification': 'private-user',
                        'payload_digest': digest({}), 'subject_digest': 'a'*64, 'policy_digest': 'b'*64}
        outer = self
        class Registry:
            def is_current(_, request): return outer.allowed
            def binding_for_egress(_, request):
                return {'credential_scope': outer.scope, 'payload': {}, 'timestamp_ms': outer.timestamp,'signer_reference':outer.reference}
            def prepare_permission_egress(_, request, intent):
                return {'request': outer.request, 'payload': {}, 'challenge': {},
                        'root_receipt': {}, 'disclosure_receipt': {}}
            def permission_portfolio_for(_, request):
                return outer.portfolio
        self.registry = Registry()
        self.credentials = CoinbasePermissionCredentials(records=self.f.records,
            registry=self.registry, clock_ms=lambda: self.now,signer=self.signer)
        self.f.key_uses = 0

    def tearDown(self): self.f.tearDown()

    def response(self):
        return {'can_view': True, 'can_trade': True, 'can_transfer': False, **self.portfolio}

    def test_jwt_signature_uri_lifetime_and_fresh_nonce(self):
        tokens = [self.credentials.headers_for(self.request, authorize=lambda: True)['authorization'][7:] for _ in range(2)]
        self.assertNotEqual(*tokens)
        for token in tokens:
            head, body, signature = token.split('.')
            decode = lambda part: base64.urlsafe_b64decode(part + '='*(-len(part)%4))
            header, claims, sig = json.loads(decode(head)), json.loads(decode(body)), decode(signature)
            self.assertEqual(header['alg'], 'ES256')
            self.assertEqual(header['kid'], self.key)
            self.assertEqual(claims, {'sub': self.key, 'iss': 'cdp', 'nbf': self.timestamp//1000,
                'exp': self.timestamp//1000 + 120, 'uri': 'GET api.coinbase.com' + PATH})
            self.assertEqual(len(sig), 64)
            der = utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big'))
            self.private.public_key().verify(der, (head + '.' + body).encode(), ec.ECDSA(hashes.SHA256()))
            self.assertNotIn('PRIVATE KEY', token)

    def test_wrong_route_and_nonempty_query_never_read_credentials(self):
        for patch in ({'path': '/v5/order/create'}, {'method': 'POST'},
                      {'origin': 'https://evil.invalid'}, {'payload_digest': digest({'coin': 'BTC'})}):
            with self.assertRaises(CustodyDenied):
                self.credentials.headers_for({**self.request, **patch}, authorize=lambda: True)
        self.assertEqual(self.f.key_uses, 0)

    def test_expired_future_and_boolean_timestamps_rejected_before_unseal(self):
        for value in (self.now - 5000, self.now + 1, True):
            self.timestamp = value
            with self.assertRaises(CustodyDenied):
                self.credentials.headers_for(self.request, authorize=lambda: True)
        self.assertEqual(self.f.key_uses, 0)

    def test_revocation_and_clock_expiry_during_sign_withhold_signature(self):
        for failure in ('revoke','expire'):
            self.allowed=True;self.now=self.timestamp
            def provider(op):
                signature=self.private.sign(bytes.fromhex(op['signing_input_sha256']),ec.ECDSA(utils.Prehashed(hashes.SHA256())))
                if failure=='revoke':self.allowed=False
                else:self.now+=5000
                return signature
            signer=ProtectedCoinbaseSigner(key_ref=self.key_ref,key_name=self.key,public_key_der=self.public_der,sign_digest=provider,current=lambda op:True)
            credentials=CoinbasePermissionCredentials(records=self.f.records,registry=self.registry,clock_ms=lambda:self.now,signer=signer)
            with self.assertRaises(CustodyDenied):credentials.headers_for(self.request,authorize=lambda:True)
        self.assertEqual(self.f.key_uses,0)

    def test_trade_only_rejects_transfer_new_capability_and_derivatives(self):
        self.assertTrue(trade_only(self.response()))
        for patch in ({'can_transfer': True}, {'can_view': 1}, {'can_trade': 'true'},
                      {'can_new_permission': True}, {'portfolio_type': 'INTX'}, {'error': 'failed'}):
            self.assertFalse(trade_only({**self.response(), **patch}))

    def test_legacy_reference_is_rejected_without_reading_any_record(self):
        self.reference={'protocol':'imortal-coinbase-es256-credential-v1','key_name':self.key,'private_key_pem':'synthetic-rejected-legacy-value'}
        self.f.records.read=lambda *_:self.fail('record decryption forbidden')
        with self.assertRaises(CustodyDenied):self.credentials.headers_for(self.request,authorize=lambda:True)
        self.assertEqual(self.f.key_uses,0)

    def test_public_reference_only_never_decrypts_records(self):
        self.f.records.read=lambda *_:self.fail('record decryption forbidden')
        self.assertTrue(self.credentials.headers_for(self.request,authorize=lambda:True)['authorization'].startswith('Bearer '))
        self.assertEqual(self.f.key_uses,0)

    def test_missing_provider_and_reference_substitution_deny(self):
        with self.assertRaises(CustodyDenied):CoinbasePermissionCredentials(records=self.f.records,registry=self.registry,clock_ms=lambda:self.now)
        for field in ('key_ref','public_key_sha256','key_name','protocol'):
            original=self.reference[field];self.reference[field]='wrong-reference'
            with self.subTest(field=field),self.assertRaises(CustodyDenied):self.credentials.headers_for(self.request,authorize=lambda:True)
            self.reference[field]=original

    def test_invalid_provider_signature_and_rebinding_are_denied(self):
        calls=[]
        def provider(op):calls.append(op);return b'invalid-signature'
        signer=ProtectedCoinbaseSigner(key_ref=self.key_ref,key_name=self.key,public_key_der=self.public_der,sign_digest=provider,current=lambda op:True)
        credentials=CoinbasePermissionCredentials(records=self.f.records,registry=self.registry,clock_ms=lambda:self.now,signer=signer)
        with self.assertRaises(CustodyDenied):credentials.headers_for(self.request,authorize=lambda:True)
        self.assertEqual(len(calls),1)
        signer.provider=lambda op:b'other'
        with self.assertRaises(CustodyDenied):credentials.headers_for(self.request,authorize=lambda:True)
        self.assertEqual(len(calls),1)
        with self.assertRaises(CustodyDenied):self.signer.sign(self.reference,b'arbitrary-data',self.request,authorize=lambda:True)

    def test_provider_failure_is_redacted_and_not_retried(self):
        calls=[]
        def provider(op):
            calls.append(op)
            raise RuntimeError('synthetic-provider-private-diagnostic')
        signer=ProtectedCoinbaseSigner(key_ref=self.key_ref,key_name=self.key,public_key_der=self.public_der,sign_digest=provider,current=lambda op:True)
        credentials=CoinbasePermissionCredentials(records=self.f.records,registry=self.registry,clock_ms=lambda:self.now,signer=signer)
        with self.assertRaises(CustodyDenied) as caught:credentials.headers_for(self.request,authorize=lambda:True)
        self.assertNotIn('synthetic-provider-private-diagnostic',str(caught.exception))
        self.assertEqual(len(calls),1)
        self.assertEqual(set(calls[0]),{'protocol','key_ref','key_name','request_digest','signing_input_sha256','issued_at','expires_at'})

    def test_non_p256_public_key_and_revoked_signer_are_denied(self):
        public=ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaises(CustodyDenied):ProtectedCoinbaseSigner(key_ref=self.key_ref,key_name=self.key,public_key_der=public,sign_digest=lambda _:None,current=lambda _:True)
        signer=ProtectedCoinbaseSigner(key_ref=self.key_ref,key_name=self.key,public_key_der=self.public_der,sign_digest=lambda _:self.fail('revoked provider called'),current=lambda _:False)
        credentials=CoinbasePermissionCredentials(records=self.f.records,registry=self.registry,clock_ms=lambda:self.now,signer=signer)
        with self.assertRaises(CustodyDenied):credentials.headers_for(self.request,authorize=lambda:True)

    def test_handler_strips_identity_and_rejects_order_and_wrong_subject(self):
        outer = self
        class Broker:
            def execute(_, **bundle):
                return outer.response()
        handler = CoinbasePermissionHandler(registry=self.registry)
        request = {'venue_id': 'coinbase', 'action': 'exchange.permissions', 'subject_digest': 'a'*64}
        self.assertEqual(handler.execute(request, {}, egress=Broker(), authorize=lambda: True), {'verified': True})
        for patch in ({'action': 'exchange.order'}, {'subject_digest': 'f'*64}):
            with self.assertRaises(CustodyDenied):
                handler.execute({**request, **patch}, {}, egress=Broker(), authorize=lambda: True)
        request['action'] = 'exchange.probe'
        self.assertEqual(handler.execute(request, {}, egress=Broker(), authorize=lambda: True),
                         {'authenticated': True, 'permissionVerificationRequired': True})

    def test_handler_rejects_wrong_portfolio_and_readback_drift(self):
        request = {'venue_id': 'coinbase', 'action': 'exchange.permissions', 'subject_digest': 'a'*64}
        handler = CoinbasePermissionHandler(registry=self.registry)
        original = self.response()
        for change in ({'portfolio_uuid': '22222222-2222-4222-8222-222222222222'},
                       {'portfolio_uuid': None}, {'portfolio_type': 'DEFAULT'},
                       {'portfolio_type': 'INTX'}, {'can_transfer': True}):
            class Broker:
                def execute(_, **bundle):
                    return {**original, **change}
            with self.subTest(change=change), self.assertRaises(CustodyDenied):
                handler.execute(request, {}, egress=Broker(), authorize=lambda: True)

        class DriftingBroker:
            def execute(_, **bundle):
                self.portfolio = {**self.portfolio, 'portfolio_type': 'DEFAULT'}
                return original
        with self.assertRaises(CustodyDenied):
            handler.execute(request, {}, egress=DriftingBroker(), authorize=lambda: True)

    def test_fixed_route_has_no_query_fields_or_order_permission(self):
        route = candidate_permission_route(peer_ip='8.8.8.8', certificate_sha256='a'*64, policy_digest='b'*64)
        self.assertEqual(route.operations, frozenset({('GET', PATH)}))
        self.assertEqual(route.query_fields, frozenset())
        with self.assertRaises(CustodyDenied):
            candidate_permission_route(peer_ip='127.0.0.1', certificate_sha256='a'*64, policy_digest='b'*64)
