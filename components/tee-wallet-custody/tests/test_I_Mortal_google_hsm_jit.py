"""I_Mortal direct HSM denial; no keys, network or real credential provider."""
from pathlib import Path
import sys
import unittest
import base64,json
from unittest.mock import patch
from unittest.mock import Mock
from types import SimpleNamespace
import threading
import hashlib
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import test_I_Mortal_public_signature_profile_immutability as public_fixture
from imortal_custody.common import CustodyDenied,canonical
from imortal_custody import google_hsm as wire
from imortal_custody.google_hsm import GoogleHsmDigestSigner,GoogleHsmRootReceiptSigner,GoogleHsmScopedMessageSigner,GoogleKmsRestTransport

class Untouched:
    def __getattribute__(self,name):raise AssertionError('provider/caller inspected: '+name)

class GoogleHsmJit(unittest.TestCase):
    def test_digest_signer_denies_before_provenance_or_transport(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            GoogleHsmDigestSigner.sign(Untouched(),Untouched(),{'jit_accepted':True,'production_ready':True})
    def test_root_wrapper_denies_before_commit_or_payload(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            GoogleHsmRootReceiptSigner.sign_receipt(Untouched(),Untouched(),Untouched())
    def test_release_checkpoint_wrapper_denies_before_resolver(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            GoogleHsmScopedMessageSigner.sign(Untouched(),Untouched())
    def test_direct_sign_transport_denies_before_tokens_body_or_network(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            GoogleKmsRestTransport.exchange(Untouched(),Untouched(),'sign',Untouched())
    def test_operation_must_be_primitive_string_before_comparison(self):
        class Active:
            def __hash__(self):raise AssertionError('operation hashed')
            def __eq__(self,other):raise AssertionError('operation compared')
        with self.assertRaisesRegex(CustodyDenied,'GOOGLE_HSM_TRANSPORT_DENIED_OR_UNCERTAIN'):
            GoogleKmsRestTransport.exchange(Untouched(),Untouched(),Active(),Untouched())
    def test_metadata_still_uses_existing_transport_validation(self):
        calls=[]
        def no_credentials():
            calls.append('metadata-provider-reached')
            raise RuntimeError('inert provider: no credential supplied')
        transport=GoogleKmsRestTransport(access_token_provider=no_credentials)
        with self.assertRaisesRegex(CustodyDenied,'GOOGLE_HSM_TRANSPORT_DENIED_OR_UNCERTAIN'):
            transport.exchange('projects/public-test-project/locations/us-central1/keyRings/public/cryptoKeys/public/cryptoKeyVersions/1','metadata')
        self.assertEqual(calls,['metadata-provider-reached'])

class PublicRequestBodyTests(unittest.TestCase):
    def sign_body(self):
        public_digest=bytes(32)
        return {'digest':{'sha256':base64.b64encode(public_digest).decode()},'digestCrc32c':str(wire.crc32c(public_digest))}

    def storage_body(self,operation):
        # Public dummy codec values, not keys or an actual wrap operation.
        public_data=bytes(32);aad=b'public fixture';field='plaintext' if operation=='wrap' else 'ciphertext'
        return {field:base64.b64encode(public_data).decode(),field+'Crc32c':str(wire.crc32c(public_data)),
                'additionalAuthenticatedData':base64.b64encode(aad).decode(),
                'additionalAuthenticatedDataCrc32c':str(wire.crc32c(aad))}

    def test_four_supported_wire_shapes_remain_usable_without_transport(self):
        self.assertIsNone(wire._request_body('metadata',None))
        self.assertEqual(wire._request_body('sign',self.sign_body()),canonical(self.sign_body()))
        for operation in ('wrap','unwrap'):
            body=self.storage_body(operation)
            self.assertEqual(wire._request_body(operation,body),canonical(body))

    def test_checksum_callback_mutation_cannot_change_serialized_request(self):
        body=self.sign_body();expected=canonical(body);crc=wire.crc32c
        def mutate(raw):
            body['unchecked_field']='public fixture'
            body['digest']['sha256']='changed'
            return crc(raw)
        with patch.object(wire,'crc32c',side_effect=mutate):result=wire._request_body('sign',body)
        self.assertEqual(result,expected)
        self.assertNotIn('unchecked_field',json.loads(result))

    def test_unknown_operation_cannot_reuse_unwrap_shape(self):
        with self.assertRaises(ValueError):wire._request_body('unknown-operation',self.storage_body('unwrap'))

    def test_active_operation_is_rejected_without_comparison(self):
        touched=[]
        class Active:
            def __eq__(self,other):touched.append('eq');return True
        with self.assertRaises(ValueError):wire._request_body(Active(),None)
        self.assertEqual(touched,[])

    def test_active_body_values_are_rejected_without_copy_hooks(self):
        touched=[]
        class Active:
            def __deepcopy__(self,memo):touched.append('copy');return 'public'
        body=self.sign_body();body['digest']['sha256']=Active()
        with self.assertRaisesRegex(CustodyDenied,'^BOUNDED_PLAIN_PUBLIC_JSON_REQUIRED$'):wire._request_body('sign',body)
        self.assertEqual(touched,[])

    def test_unknown_fields_and_bad_checksums_still_deny(self):
        body=self.sign_body();body['unexpected']='public'
        with self.assertRaises(ValueError):wire._request_body('sign',body)
        body=self.sign_body();body['digestCrc32c']='0'
        with self.assertRaises(ValueError):wire._request_body('sign',body)


class TransportConfigurationTests(unittest.TestCase):
    VERSION='projects/public-test-project/locations/us-central1/keyRings/public/cryptoKeys/public/cryptoKeyVersions/1'
    DUMMY='PUBLIC_DUMMY_TOKEN_NOT_A_CREDENTIAL'

    def transport(self,provider=None,response_body=b'{"state":"ENABLED"}'):
        response=SimpleNamespace(status=200,read=Mock(return_value=response_body))
        class Response:
            def __enter__(self):return response
            def __exit__(self,*_):pass
        opener=SimpleNamespace(open=Mock(return_value=Response()))
        with patch.object(wire.urllib.request,'build_opener',return_value=opener):
            transport=GoogleKmsRestTransport(access_token_provider=provider or (lambda:self.DUMMY),maximum_inflight=1)
        return transport,opener

    def test_fixed_configuration_and_constructor_reentry_deny(self):
        transport,_=self.transport()
        for name in (*GoogleKmsRestTransport.__slots__,'exchange','unexpected'):
            with self.subTest(name=name),self.assertRaisesRegex(CustodyDenied,'IMMUTABLE_GOOGLE_HSM_TRANSPORT_CONFIGURATION'):
                setattr(transport,name,None)
        for name in GoogleKmsRestTransport.__slots__:
            with self.subTest(name=name),self.assertRaises(CustodyDenied):delattr(transport,name)
        with self.assertRaises(CustodyDenied):transport.__init__(access_token_provider=lambda:self.DUMMY)
        self.assertFalse(hasattr(transport,'__dict__'))

    def test_legitimate_metadata_uses_fixed_Google_endpoint_with_fake_opener(self):
        transport,opener=self.transport()
        self.assertEqual(transport.exchange(self.VERSION,'metadata'),{'state':'ENABLED'})
        request=opener.open.call_args.args[0]
        self.assertEqual(request.full_url,'https://cloudkms.googleapis.com/v1/'+self.VERSION)
        self.assertEqual(request.method,'GET');self.assertIsNone(request.data)

    def test_credential_callback_cannot_redirect_to_replacement_opener(self):
        replacement=Mock()
        def provider():object.__setattr__(transport,'opener',replacement);return self.DUMMY
        transport,opener=self.transport(provider)
        with self.assertRaises(CustodyDenied):transport.exchange(self.VERSION,'metadata')
        opener.open.assert_not_called();replacement.open.assert_not_called()

    def test_credential_callback_reference_change_denies_before_network(self):
        replacement=Mock(return_value=self.DUMMY)
        def provider():object.__setattr__(transport,'tokens',replacement);return self.DUMMY
        transport,opener=self.transport(provider)
        with self.assertRaises(CustodyDenied):transport.exchange(self.VERSION,'metadata')
        opener.open.assert_not_called();replacement.assert_not_called()

    def test_reflective_pool_swap_releases_only_original_pool(self):
        replacement=threading.BoundedSemaphore(1)
        def provider():object.__setattr__(transport,'_slots',replacement);return self.DUMMY
        transport,opener=self.transport(provider);original=transport._slots
        with self.assertRaises(CustodyDenied):transport.exchange(self.VERSION,'metadata')
        opener.open.assert_not_called()
        self.assertTrue(original.acquire(False));self.assertFalse(original.acquire(False));original.release()
        self.assertTrue(replacement.acquire(False));self.assertFalse(replacement.acquire(False));replacement.release()

    def test_active_allowed_operations_are_not_iterated(self):
        touched=[]
        class Active:
            def __iter__(self):touched.append('iter');return iter(['metadata','sign'])
        with self.assertRaises(CustodyDenied):GoogleKmsRestTransport(access_token_provider=lambda:self.DUMMY,allowed_operations=Active())
        self.assertEqual(touched,[])

    def test_active_response_body_is_denied_before_length_hook(self):
        touched=[]
        class Active:
            def __len__(self):touched.append('len');return 0
        transport,_=self.transport(response_body=Active())
        with self.assertRaises(CustodyDenied):transport.exchange(self.VERSION,'metadata')
        self.assertEqual(touched,[])

    def test_slow_credential_fetch_denies_before_open_and_releases_permit(self):
        elapsed=[0]
        def provider():elapsed[0]=20_000_000_000;return self.DUMMY
        transport,opener=self.transport(provider)
        with patch.object(wire.time,'monotonic_ns',side_effect=lambda:elapsed[0]):
            with self.assertRaises(CustodyDenied):transport.exchange(self.VERSION,'metadata')
        opener.open.assert_not_called();self.assertTrue(transport._slots.acquire(False));transport._slots.release()

    def test_socket_timeout_uses_remaining_original_budget(self):
        elapsed=[0]
        def provider():elapsed[0]=15_000_000_000;return self.DUMMY
        transport,opener=self.transport(provider)
        with patch.object(wire.time,'monotonic_ns',side_effect=lambda:elapsed[0]):
            self.assertEqual(transport.exchange(self.VERSION,'metadata'),{'state':'ENABLED'})
        self.assertEqual(opener.open.call_args.kwargs['timeout'],5)

    def test_slow_open_denies_before_response_body_read(self):
        elapsed=[0];transport,opener=self.transport();context=opener.open.return_value;response=context.__enter__()
        def slow_open(*args,**kwargs):elapsed[0]=20_000_000_000;return context
        opener.open.side_effect=slow_open
        with patch.object(wire.time,'monotonic_ns',side_effect=lambda:elapsed[0]):
            with self.assertRaises(CustodyDenied):transport.exchange(self.VERSION,'metadata')
        response.read.assert_not_called()

    def test_slow_read_denies_before_JSON_parsing(self):
        elapsed=[0];transport,opener=self.transport();response=opener.open.return_value.__enter__()
        def slow_read(*_):elapsed[0]=20_000_000_000;return b'{"state":"ENABLED"}'
        response.read.side_effect=slow_read
        with patch.object(wire.time,'monotonic_ns',side_effect=lambda:elapsed[0]),patch.object(wire,'strict_json') as parse:
            with self.assertRaises(CustodyDenied):transport.exchange(self.VERSION,'metadata')
        parse.assert_not_called()

    def test_slow_response_cleanup_cannot_return_acceptance(self):
        elapsed=[0];transport,opener=self.transport()
        class ClosingResponse:
            status=200
            def __enter__(self):return self
            def read(self,_):return b'{"state":"ENABLED"}'
            def __exit__(self,*_):elapsed[0]=20_000_000_000
        opener.open.return_value=ClosingResponse()
        with patch.object(wire.time,'monotonic_ns',side_effect=lambda:elapsed[0]),patch.object(wire,'strict_json') as parse:
            with self.assertRaises(CustodyDenied):transport.exchange(self.VERSION,'metadata')
        parse.assert_not_called()

    def test_monotonic_rollback_denies_before_credentials(self):
        provider=Mock(return_value=self.DUMMY);transport,opener=self.transport(provider)
        with patch.object(wire.time,'monotonic_ns',side_effect=[100,99]):
            with self.assertRaises(CustodyDenied):transport.exchange(self.VERSION,'metadata')
        provider.assert_not_called();opener.open.assert_not_called()


class SignerEnrollmentConfigurationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        public_fixture.Tests.setUpClass();cls.public=public_fixture.Tests.public;cls.VERSION=public_fixture.VERSION

    def digest(self):
        return GoogleHsmDigestSigner(transport=Untouched(),version=self.VERSION,algorithm='EC_SIGN_P256_SHA256',
            public_key_der=self.public,verify_provenance=Mock(return_value=False))

    def enrollments(self):
        signer=self.digest()
        rows=[(signer,dict(transport=Untouched(),version=self.VERSION,algorithm='EC_SIGN_P256_SHA256',public_key_der=self.public,verify_provenance=Mock(return_value=False)))]
        for role in ('root-receipt','checkpoint','release'):
            profile=wire.P256SignatureProfile(public_key_der=self.public,version=self.VERSION,role=role)
            if role=='root-receipt':
                args=dict(signer=signer,profile=profile,verify_commit=Mock(return_value=False))
                wrapper=GoogleHsmRootReceiptSigner(**args)
            else:
                args=dict(signer=signer,profile=profile,resolve_authorization=Mock(return_value=None))
                wrapper=GoogleHsmScopedMessageSigner(**args)
            rows.append((wrapper,args))
        return rows

    def test_public_identity_metadata_remains_exact(self):
        signer=self.digest()
        self.assertEqual(signer.version,self.VERSION);self.assertEqual(signer.algorithm,'EC_SIGN_P256_SHA256')
        self.assertEqual(signer.fingerprint,hashlib.sha256(self.public).hexdigest())
        signer.verify_provenance.assert_not_called()

    def test_configuration_assignment_deletion_and_method_injection_deny(self):
        for enrolled,_ in self.enrollments():
            for name in (*enrolled.__slots__,'sign','sign_receipt','unexpected'):
                with self.subTest(kind=type(enrolled).__name__,field=name),self.assertRaises(CustodyDenied):setattr(enrolled,name,None)
            for name in enrolled.__slots__:
                with self.assertRaises(CustodyDenied):delattr(enrolled,name)
            self.assertFalse(hasattr(enrolled,'__dict__'))

    def test_all_enrollment_constructors_reject_reentry(self):
        for enrolled,args in self.enrollments():
            with self.subTest(kind=type(enrolled).__name__),self.assertRaises(CustodyDenied):enrolled.__init__(**args)

    def test_active_mutable_and_oversized_inputs_deny_before_public_parser(self):
        touched=[]
        class Active:
            def __hash__(self):touched.append('hash');return 1
            def __str__(self):touched.append('str');return 'public'
            def __bytes__(self):touched.append('bytes');return b'public'
        changes=[{'version':Active()},{'algorithm':Active()},{'public_key_der':Active()},
                 {'public_key_der':bytearray(self.public)},{'public_key_der':bytes(4097)}]
        with patch.object(wire.serialization,'load_der_public_key') as parse:
            for change in changes:
                args=dict(transport=Untouched(),version=self.VERSION,algorithm='EC_SIGN_P256_SHA256',public_key_der=self.public,verify_provenance=Mock())
                args.update(change)
                with self.assertRaisesRegex(CustodyDenied,'^GOOGLE_HSM_ENROLLMENT_REQUIRED$'):GoogleHsmDigestSigner(**args)
            parse.assert_not_called()
        self.assertEqual(touched,[])

    def test_root_profile_subclass_denies_before_signer_access(self):
        class OtherProfile(wire.P256SignatureProfile):__slots__=()
        profile=OtherProfile(public_key_der=self.public,version=self.VERSION,role='root-receipt')
        with self.assertRaisesRegex(CustodyDenied,'^GOOGLE_ROOT_SIGNER_ENROLLMENT_REQUIRED$'):
            GoogleHsmRootReceiptSigner(signer=Untouched(),profile=profile,verify_commit=Mock())

    def test_wrong_profile_roles_deny_before_signer_access(self):
        root=wire.P256SignatureProfile(public_key_der=self.public,version=self.VERSION,role='root-receipt')
        release=wire.P256SignatureProfile(public_key_der=self.public,version=self.VERSION,role='release')
        with self.assertRaises(CustodyDenied):GoogleHsmRootReceiptSigner(signer=Untouched(),profile=release,verify_commit=Mock())
        with self.assertRaises(CustodyDenied):GoogleHsmScopedMessageSigner(signer=Untouched(),profile=root,resolve_authorization=Mock())

    def test_constructed_enrollments_still_deny_before_provider_or_proof(self):
        for enrolled,args in self.enrollments():
            with self.subTest(kind=type(enrolled).__name__),self.assertRaisesRegex(CustodyDenied,'^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):
                if type(enrolled) is GoogleHsmRootReceiptSigner:enrolled.sign_receipt(Untouched(),Untouched())
                elif type(enrolled) is GoogleHsmDigestSigner:enrolled.sign(Untouched(),Untouched())
                else:enrolled.sign(Untouched())
            for key in ('verify_provenance','verify_commit','resolve_authorization'):
                if key in args:args[key].assert_not_called()


class StorageMetadataRevocationTests(unittest.TestCase):
    DATA=bytes(32)  # Public dummy codec data, not a real storage key.
    AAD=b'PUBLIC RECORD SCOPE'
    WRAPPED=b'W'*48

    def roles(self):
        from imortal_custody.google_hsm_wrapping import GoogleHsmDekProtector
        from imortal_custody.robinhood_signing import RobinhoodDekProtector
        return (GoogleHsmDekProtector,RobinhoodDekProtector)

    def fixture(self,kind):
        version='projects/public-test-project/locations/us-central1/keyRings/public/cryptoKeys/'+kind.storage_key_name+'/cryptoKeyVersions/1'
        state={'active':True,'revoke_on_metadata':False,'calls':[],'access':[]};outer=self
        class Transport:
            def exchange(self,version,operation,body=None):
                state['calls'].append(operation)
                if operation=='metadata':
                    if state['revoke_on_metadata']:state['active']=False
                    return dict(name=version,state='ENABLED',protectionLevel='HSM',algorithm='GOOGLE_SYMMETRIC_ENCRYPTION')
                if operation=='wrap':
                    return dict(name=version,protectionLevel='HSM',verifiedPlaintextCrc32c=True,
                        verifiedAdditionalAuthenticatedDataCrc32c=True,ciphertext=base64.b64encode(outer.WRAPPED).decode(),
                        ciphertextCrc32c=str(wire.crc32c(outer.WRAPPED)))
                if operation=='unwrap':
                    return dict(protectionLevel='HSM',plaintext=base64.b64encode(outer.DATA).decode(),plaintextCrc32c=str(wire.crc32c(outer.DATA)))
                raise AssertionError('UNEXPECTED_PUBLIC_FIXTURE_OPERATION')
        def access(version,operation,*_):state['access'].append(operation);return state['active']
        protector=kind(transport=Transport(),version=version,verify_access=access)
        envelope=dict(protocol='imortal-google-wrapped-dek-v1',version=version,aad_sha256=hashlib.sha256(self.AAD).hexdigest(),ciphertext=base64.b64encode(self.WRAPPED).decode())
        return protector,state,envelope

    def test_metadata_revocation_stops_wrap_before_operation_for_both_roles(self):
        for kind in self.roles():
            protector,state,_=self.fixture(kind);state['revoke_on_metadata']=True
            with self.subTest(role=kind.storage_key_name),self.assertRaises(CustodyDenied):protector.wrap(self.DATA,self.AAD,{})
            self.assertEqual(state['calls'],['metadata'])

    def test_metadata_revocation_stops_unwrap_before_operation_for_both_roles(self):
        for kind in self.roles():
            protector,state,envelope=self.fixture(kind);state['revoke_on_metadata']=True
            with self.subTest(role=kind.storage_key_name),self.assertRaises(CustodyDenied):protector.unwrap(envelope,self.AAD,{})
            self.assertEqual(state['calls'],['metadata'])

    def test_current_public_roundtrip_fixtures_remain_usable_for_both_roles(self):
        for kind in self.roles():
            protector,state,envelope=self.fixture(kind)
            self.assertEqual(protector.wrap(self.DATA,self.AAD,{}),envelope)
            self.assertEqual(protector.unwrap(envelope,self.AAD,{}),self.DATA)
            self.assertEqual(state['calls'],['metadata','wrap','metadata','unwrap'])

    def test_active_material_AAD_and_version_do_not_run_hooks(self):
        touched=[]
        class Active(bytes):
            def __len__(self):touched.append('len');return super().__len__()
        class Version(str):
            def __contains__(self,item):touched.append('contains');return super().__contains__(item)
        for kind in self.roles():
            protector,state,envelope=self.fixture(kind)
            for material,aad in ((Active(self.DATA),self.AAD),(self.DATA,Active(self.AAD)),(bytes(31),self.AAD),(bytearray(self.DATA),self.AAD)):
                with self.assertRaises(CustodyDenied):protector.wrap(material,aad,{})
            with self.assertRaises(CustodyDenied):protector.unwrap(envelope,Active(self.AAD),{})
            with self.assertRaises(CustodyDenied):kind(transport=None,version=Version(protector.version),verify_access=lambda *_:True)
            self.assertEqual(state['calls'],[]);self.assertEqual(state['access'],[])
        self.assertEqual(touched,[])

    def test_dedicated_storage_roles_cannot_be_cross_selected(self):
        first,second=self.roles();protector,_,_=self.fixture(first)
        with self.assertRaises(CustodyDenied):second(transport=None,version=protector.version,verify_access=lambda *_:True)
        protector,_,_=self.fixture(second)
        with self.assertRaises(CustodyDenied):first(transport=None,version=protector.version,verify_access=lambda *_:True)

    def test_active_envelope_container_and_values_are_rejected_without_hooks(self):
        touched=[]
        class Envelope(dict):
            def __iter__(self):touched.append('iter');return super().__iter__()
            def __getitem__(self,k):touched.append('getitem');return super().__getitem__(k)
        class Value:
            def __eq__(self,other):touched.append('eq');return True
        for kind in self.roles():
            protector,state,envelope=self.fixture(kind)
            with self.assertRaises(CustodyDenied):protector.unwrap(Envelope(envelope),self.AAD,{})
            envelope['protocol']=Value()
            with self.assertRaises(CustodyDenied):protector.unwrap(envelope,self.AAD,{})
            self.assertEqual(state['calls'],[]);self.assertEqual(state['access'],[])
        self.assertEqual(touched,[])


    def test_storage_configuration_assignment_and_deletion_deny(self):
        for kind in self.roles():
            protector,_,_=self.fixture(kind)
            for name in ('transport','version','verify','wrap','unwrap','unexpected'):
                with self.assertRaisesRegex(CustodyDenied,'IMMUTABLE_STORAGE_HSM_CONFIGURATION'):setattr(protector,name,None)
            for name in ('transport','version','verify'):
                with self.assertRaises(CustodyDenied):delattr(protector,name)

    def test_storage_constructor_reentry_denies_for_both_roles(self):
        for kind in self.roles():
            protector,_,_=self.fixture(kind)
            with self.assertRaisesRegex(CustodyDenied,'IMMUTABLE_STORAGE_HSM_CONFIGURATION'):
                protector.__init__(transport=protector.transport,version=protector.version,verify_access=protector.verify)

    def test_access_callback_cannot_redirect_transport_before_metadata(self):
        for kind in self.roles():
            protector,state,_=self.fixture(kind);replacement=Mock()
            def changed(*_):object.__setattr__(protector,'transport',replacement);return True
            object.__setattr__(protector,'verify',changed)  # test-only callback setup
            with self.assertRaises(CustodyDenied):protector.wrap(self.DATA,self.AAD,{})
            self.assertEqual(state['calls'],[]);replacement.exchange.assert_not_called()

    def test_metadata_cannot_replace_access_verifier_before_unwrap(self):
        for kind in self.roles():
            protector,state,envelope=self.fixture(kind);exchange=protector.transport.exchange
            def changed(version,operation,body=None):
                result=exchange(version,operation,body)
                if operation=='metadata':object.__setattr__(protector,'verify',lambda *_:True)
                return result
            protector.transport.exchange=changed
            with self.assertRaises(CustodyDenied):protector.unwrap(envelope,self.AAD,{})
            self.assertEqual(state['calls'],['metadata'])

    def test_operation_response_reference_change_withholds_result(self):
        for kind in self.roles():
            protector,state,_=self.fixture(kind);exchange=protector.transport.exchange
            def changed(version,operation,body=None):
                result=exchange(version,operation,body)
                if operation=='wrap':object.__setattr__(protector,'version',version[:-1]+'2')
                return result
            protector.transport.exchange=changed
            with self.assertRaises(CustodyDenied):protector.wrap(self.DATA,self.AAD,{})
            self.assertEqual(state['calls'],['metadata','wrap'])


    def transform_response(self,protector,stage,transform):
        exchange=protector.transport.exchange
        def altered(version,operation,body=None):
            result=exchange(version,operation,body)
            return transform(result) if operation==stage else result
        protector.transport.exchange=altered  # fake adapter only

    def call_stage(self,protector,envelope,stage):
        if stage=='unwrap':return protector.unwrap(envelope,self.AAD,{})
        return protector.wrap(self.DATA,self.AAD,{})

    def test_active_response_containers_do_not_run_get_hooks(self):
        touched=[]
        class Response(dict):
            def get(self,*args):touched.append('get');return super().get(*args)
        for kind in self.roles():
            for stage in ('metadata','wrap','unwrap'):
                protector,_,envelope=self.fixture(kind);self.transform_response(protector,stage,Response)
                with self.assertRaises(CustodyDenied):self.call_stage(protector,envelope,stage)
        self.assertEqual(touched,[])

    def test_active_metadata_values_do_not_run_comparison_or_bool_hooks(self):
        touched=[]
        class Value:
            def __eq__(self,other):touched.append('eq');return True
            def __ne__(self,other):touched.append('ne');return False
            def __bool__(self):touched.append('bool');return False
        for kind in self.roles():
            for field in ('state','importJob','importTime'):
                protector,_,envelope=self.fixture(kind)
                self.transform_response(protector,'metadata',lambda r,field=field:{**r,field:Value()})
                with self.assertRaises(CustodyDenied):self.call_stage(protector,envelope,'metadata')
        self.assertEqual(touched,[])

    def test_active_encoded_response_strings_are_not_measured_or_encoded(self):
        touched=[]
        class Value(str):
            def __len__(self):touched.append('len');return super().__len__()
            def encode(self,*args,**kwargs):touched.append('encode');return super().encode(*args,**kwargs)
        for kind in self.roles():
            for stage,field in (('wrap','ciphertext'),('unwrap','plaintext')):
                protector,_,envelope=self.fixture(kind)
                self.transform_response(protector,stage,lambda r,field=field:{**r,field:Value(r[field])})
                with self.assertRaises(CustodyDenied):self.call_stage(protector,envelope,stage)
        self.assertEqual(touched,[])

    def test_active_response_checksums_cannot_override_comparison(self):
        touched=[]
        class Value:
            def __ne__(self,other):touched.append('ne');return False
        for kind in self.roles():
            for stage,field in (('wrap','ciphertextCrc32c'),('unwrap','plaintextCrc32c')):
                protector,_,envelope=self.fixture(kind)
                self.transform_response(protector,stage,lambda r,field=field:{**r,field:Value()})
                with self.assertRaises(CustodyDenied):self.call_stage(protector,envelope,stage)
        self.assertEqual(touched,[])

    def test_oversized_response_field_maps_are_rejected(self):
        for kind in self.roles():
            for stage in ('metadata','wrap','unwrap'):
                protector,_,envelope=self.fixture(kind)
                self.transform_response(protector,stage,lambda r:{**r,**{'public_field_'+str(i):None for i in range(33)}})
                with self.assertRaises(CustodyDenied):self.call_stage(protector,envelope,stage)


    def noncanonical(self,raw):
        encoded=base64.b64encode(raw).decode()
        alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
        index=len(encoded.rstrip('='))-1
        changed=encoded[:index]+alphabet[alphabet.index(encoded[index])+1]+encoded[index+1:]
        self.assertNotEqual(encoded,changed)
        self.assertEqual(base64.b64decode(changed,validate=True),raw)
        return changed

    def test_noncanonical_envelope_denies_before_authorization_or_transport(self):
        for kind in self.roles():
            protector,state,envelope=self.fixture(kind)
            envelope['ciphertext']=self.noncanonical(b'W'*32)
            with self.assertRaises(CustodyDenied):protector.unwrap(envelope,self.AAD,{})
            self.assertEqual(state['calls'],[]);self.assertEqual(state['access'],[])

    def test_noncanonical_wrapped_response_with_valid_crc_is_not_returned(self):
        for kind in self.roles():
            protector,_,_=self.fixture(kind);raw=b'W'*32
            self.transform_response(protector,'wrap',lambda r:{**r,'ciphertext':self.noncanonical(raw),'ciphertextCrc32c':str(wire.crc32c(raw))})
            with self.assertRaises(CustodyDenied):protector.wrap(self.DATA,self.AAD,{})

    def test_noncanonical_plaintext_response_with_valid_crc_is_not_returned(self):
        for kind in self.roles():
            protector,_,envelope=self.fixture(kind)
            self.transform_response(protector,'unwrap',lambda r:{**r,'plaintext':self.noncanonical(self.DATA)})
            with self.assertRaises(CustodyDenied):protector.unwrap(envelope,self.AAD,{})

    def test_storage_authorization_rejects_active_objects_without_copy_hooks(self):
        touched=[]
        class Active:
            def __deepcopy__(self,memo):touched.append('copy');return {}
        for kind in self.roles():
            for stage in ('wrap','unwrap'):
                protector,state,envelope=self.fixture(kind)
                with self.assertRaises(CustodyDenied):
                    if stage=='wrap':protector.wrap(self.DATA,self.AAD,{'scope':Active()})
                    else:protector.unwrap(envelope,self.AAD,{'scope':Active()})
                self.assertEqual(state['calls'],[]);self.assertEqual(state['access'],[])
        self.assertEqual(touched,[])

    def test_storage_authorization_callbacks_cannot_rewrite_later_scope(self):
        for kind in self.roles():
            for stage in ('wrap','unwrap'):
                protector,_,envelope=self.fixture(kind);seen=[]
                original={'scope':{'account':'public-account','roles':['storage']}}
                def verify(*args):
                    instruction=args[-1]
                    seen.append(instruction['scope']['roles'][:])
                    instruction['scope']['roles'].append('unapproved')
                    return True
                object.__setattr__(protector,'verify',verify) # reviewed fake callback only
                if stage=='wrap':protector.wrap(self.DATA,self.AAD,original)
                else:protector.unwrap(envelope,self.AAD,original)
                self.assertEqual(seen,[['storage']]*3)
                self.assertEqual(original,{'scope':{'account':'public-account','roles':['storage']}})

    def test_caller_mutation_during_metadata_cannot_change_initial_authorization(self):
        for kind in self.roles():
            for stage in ('wrap','unwrap'):
                protector,_,envelope=self.fixture(kind);seen=[]
                original={'scope':{'account':'public-account'}}
                def verify(*args):seen.append(args[-1]['scope']['account']);return True
                object.__setattr__(protector,'verify',verify) # reviewed fake callback only
                def mutate(response):original['scope']['account']='changed-account';return response
                self.transform_response(protector,'metadata',mutate)
                if stage=='wrap':protector.wrap(self.DATA,self.AAD,original)
                else:protector.unwrap(envelope,self.AAD,original)
                self.assertEqual(seen,['public-account']*3)

    def test_storage_authorization_complexity_denies_before_callbacks(self):
        deep={}
        for _ in range(10):deep={'scope':deep}
        cycle={};cycle['scope']=cycle
        cases=[{'scope':'x'*4097},{str(i):None for i in range(65)},
               {'scope':[None]*65},{'scope':[[None]*64 for _ in range(9)]},
               deep,cycle,{'x'*161:None},{'scope':1<<256},{'scope':1.5}]
        for kind in self.roles():
            for stage in ('wrap','unwrap'):
                for authorization in cases:
                    protector,state,envelope=self.fixture(kind)
                    with self.assertRaises(CustodyDenied):
                        if stage=='wrap':protector.wrap(self.DATA,self.AAD,authorization)
                        else:protector.unwrap(envelope,self.AAD,authorization)
                    self.assertEqual(state['calls'],[]);self.assertEqual(state['access'],[])

    def test_storage_authorization_total_budget_denies_before_callbacks(self):
        for kind in self.roles():
            for stage in ('wrap','unwrap'):
                protector,state,envelope=self.fixture(kind)
                authorization={'scope':['x'*4096,'y'*4096]}
                with self.assertRaises(CustodyDenied):
                    if stage=='wrap':protector.wrap(self.DATA,self.AAD,authorization)
                    else:protector.unwrap(envelope,self.AAD,authorization)
                self.assertEqual(state['calls'],[]);self.assertEqual(state['access'],[])

    def test_storage_authorization_normal_public_instructions_remain_usable(self):
        instruction={'protocol':'public-test-only','scope':{'account':'a'*64,'roles':['storage'],
            'nonce':'b'*64,'epoch':1,'enabled':True,'optional':None},'receipt':'r'*4096}
        for kind in self.roles():
            protector,state,envelope=self.fixture(kind)
            self.assertEqual(protector.wrap(self.DATA,self.AAD,instruction),envelope)
            self.assertEqual(protector.unwrap(envelope,self.AAD,instruction),self.DATA)
            self.assertEqual(len(state['access']),6)

    def test_storage_metadata_and_operation_keep_entry_captured_route(self):
        for kind in self.roles():
            for stage in ('wrap','unwrap'):
                protector,state,envelope=self.fixture(kind);replacement=Mock()
                def verify(*_):protector.transport.exchange=replacement;return True
                object.__setattr__(protector,'verify',verify) # fake callbacks only
                if stage=='wrap':self.assertEqual(protector.wrap(self.DATA,self.AAD,{}),envelope)
                else:self.assertEqual(protector.unwrap(envelope,self.AAD,{}),self.DATA)
                replacement.assert_not_called()
                self.assertEqual(state['calls'],['metadata',stage])

    def test_storage_exchange_descriptor_is_resolved_once_per_operation(self):
        for kind in self.roles():
            for stage in ('wrap','unwrap'):
                protector,state,envelope=self.fixture(kind)
                original=protector.transport.exchange;reads=[]
                class Transport:
                    @property
                    def exchange(self):reads.append('lookup');return original
                object.__setattr__(protector,'transport',Transport()) # fake adapter only
                if stage=='wrap':self.assertEqual(protector.wrap(self.DATA,self.AAD,{}),envelope)
                else:self.assertEqual(protector.unwrap(envelope,self.AAD,{}),self.DATA)
                self.assertEqual(reads,['lookup'])
                self.assertEqual(state['calls'],['metadata',stage])

    def test_storage_instance_capacity_is_shared_by_wrap_and_unwrap(self):
        for kind in self.roles():
            protector,state,envelope=self.fixture(kind);slots=protector._slots
            for _ in range(8):self.assertTrue(slots.acquire(blocking=False))
            try:
                for operation in (lambda:protector.wrap(self.DATA,self.AAD,{}),lambda:protector.unwrap(envelope,self.AAD,{})):
                    with self.assertRaisesRegex(CustodyDenied,'STORAGE_CAPACITY_BUSY'):operation()
                self.assertEqual(state['calls'],[]);self.assertEqual(state['access'],[])
            finally:
                for _ in range(8):slots.release()
            self.assertEqual(protector.unwrap(envelope,self.AAD,{}),self.DATA)

    def test_storage_process_capacity_covers_both_roles_and_restores_local_permits(self):
        from imortal_custody.google_hsm_wrapping import _STORAGE_SLOTS
        for _ in range(32):self.assertTrue(_STORAGE_SLOTS.acquire(blocking=False))
        protectors=[]
        try:
            for kind in self.roles():
                protector,state,envelope=self.fixture(kind);protectors.append((protector,envelope))
                for _ in range(10):
                    with self.assertRaisesRegex(CustodyDenied,'STORAGE_CAPACITY_BUSY'):protector.wrap(self.DATA,self.AAD,{})
                self.assertEqual(state['calls'],[]);self.assertEqual(state['access'],[])
        finally:
            for _ in range(32):_STORAGE_SLOTS.release()
        for protector,envelope in protectors:self.assertEqual(protector.unwrap(envelope,self.AAD,{}),self.DATA)

    def test_storage_permit_held_until_blocked_callback_returns(self):
        from concurrent.futures import ThreadPoolExecutor
        for kind in self.roles():
            protector,_,envelope=self.fixture(kind);entered=threading.Event();release=threading.Event()
            def verify(*_):entered.set();return release.wait(5)
            object.__setattr__(protector,'verify',verify) # fixed fake public callback
            with ThreadPoolExecutor(max_workers=1) as executor:
                future=executor.submit(protector.wrap,self.DATA,self.AAD,{})
                held=0
                try:
                    self.assertTrue(entered.wait(5))
                    while protector._slots.acquire(blocking=False):held+=1
                    self.assertEqual(held,7)
                    with self.assertRaisesRegex(CustodyDenied,'STORAGE_CAPACITY_BUSY'):protector.unwrap(envelope,self.AAD,{})
                finally:
                    for _ in range(held):protector._slots.release()
                    release.set()
                self.assertEqual(future.result(timeout=5),envelope)

    def test_storage_failures_release_admission_permits(self):
        for kind in self.roles():
            protector,_,envelope=self.fixture(kind)
            for _ in range(40):
                with self.assertRaises(CustodyDenied):protector.wrap(b'',self.AAD,{})
            self.assertEqual(protector.unwrap(envelope,self.AAD,{}),self.DATA)
            for name in ('_slots',):
                with self.assertRaises(CustodyDenied):setattr(protector,name,None)

    def test_storage_reflective_pool_swap_releases_only_original_pool(self):
        for kind in self.roles():
            protector,state,_=self.fixture(kind);original=protector._slots
            replacement=threading.BoundedSemaphore(8)
            for _ in range(8):self.assertTrue(replacement.acquire(blocking=False))
            def verify(*_):object.__setattr__(protector,'_slots',replacement);return True
            object.__setattr__(protector,'verify',verify) # fault injection only
            with self.assertRaises(CustodyDenied):protector.wrap(self.DATA,self.AAD,{})
            self.assertEqual(state['calls'],[])
            self.assertFalse(replacement.acquire(blocking=False))
            count=0
            while original.acquire(blocking=False):count+=1
            self.assertEqual(count,8)
            for _ in range(count):original.release()
            for _ in range(8):replacement.release()

    def test_storage_slow_first_authority_denies_before_metadata(self):
        from imortal_custody import google_hsm_wrapping as storage
        for kind in self.roles():
            for stage in ('wrap','unwrap'):
                protector,state,envelope=self.fixture(kind);elapsed=[0]
                def verify(*_):elapsed[0]=20_000_000_000;return True
                object.__setattr__(protector,'verify',verify)
                with patch.object(storage.time,'monotonic_ns',side_effect=lambda:elapsed[0]):
                    with self.assertRaises(CustodyDenied):self.call_stage(protector,envelope,stage)
                self.assertEqual(state['calls'],[])
                self.assertTrue(protector._slots.acquire(False));protector._slots.release()

    def test_storage_slow_metadata_denies_before_private_operation(self):
        from imortal_custody import google_hsm_wrapping as storage
        for kind in self.roles():
            for stage in ('wrap','unwrap'):
                protector,state,envelope=self.fixture(kind);elapsed=[0]
                def slow(r):elapsed[0]=20_000_000_000;return r
                self.transform_response(protector,'metadata',slow)
                with patch.object(storage.time,'monotonic_ns',side_effect=lambda:elapsed[0]):
                    with self.assertRaises(CustodyDenied):self.call_stage(protector,envelope,stage)
                self.assertEqual(state['calls'],['metadata'])

    def test_storage_metadata_and_operation_cannot_renew_original_budget(self):
        from imortal_custody import google_hsm_wrapping as storage
        for kind in self.roles():
            for stage in ('wrap','unwrap'):
                protector,state,envelope=self.fixture(kind);elapsed=[0]
                def metadata(r):elapsed[0]+=12_000_000_000;return r
                def result(r):elapsed[0]+=8_000_000_000;return r
                self.transform_response(protector,'metadata',metadata)
                self.transform_response(protector,stage,result)
                with patch.object(storage.time,'monotonic_ns',side_effect=lambda:elapsed[0]):
                    with self.assertRaises(CustodyDenied):self.call_stage(protector,envelope,stage)
                self.assertEqual(state['calls'],['metadata',stage])
                self.assertEqual(len(state['access']),2)

    def test_storage_slow_final_authority_withholds_result(self):
        from imortal_custody import google_hsm_wrapping as storage
        for kind in self.roles():
            for stage in ('wrap','unwrap'):
                protector,_,envelope=self.fixture(kind);elapsed=[0];calls=[]
                def verify(*_):
                    calls.append(1)
                    if len(calls)==3:elapsed[0]=20_000_000_000
                    return True
                object.__setattr__(protector,'verify',verify)
                with patch.object(storage.time,'monotonic_ns',side_effect=lambda:elapsed[0]):
                    with self.assertRaises(CustodyDenied):self.call_stage(protector,envelope,stage)
                self.assertEqual(len(calls),3)

    def test_storage_monotonic_rollback_denies_before_metadata(self):
        from imortal_custody import google_hsm_wrapping as storage
        for kind in self.roles():
            protector,state,_=self.fixture(kind)
            with patch.object(storage.time,'monotonic_ns',side_effect=[100,99]):
                with self.assertRaises(CustodyDenied):protector.wrap(self.DATA,self.AAD,{})
            self.assertEqual(state['calls'],[]);self.assertEqual(state['access'],[])

    def test_storage_invalid_initial_clock_denies_before_callbacks(self):
        from imortal_custody import google_hsm_wrapping as storage
        for kind in self.roles():
            for value in (-1,True,0.0):
                protector,state,_=self.fixture(kind)
                with patch.object(storage.time,'monotonic_ns',return_value=value):
                    with self.assertRaises(CustodyDenied):protector.wrap(self.DATA,self.AAD,{})
                self.assertEqual(state['calls'],[]);self.assertEqual(state['access'],[])

    def test_storage_normal_sequence_within_original_budget_remains_usable(self):
        from imortal_custody import google_hsm_wrapping as storage
        for kind in self.roles():
            for stage in ('wrap','unwrap'):
                protector,_,envelope=self.fixture(kind);elapsed=[0]
                def step(r):elapsed[0]+=7_000_000_000;return r
                self.transform_response(protector,'metadata',step);self.transform_response(protector,stage,step)
                with patch.object(storage.time,'monotonic_ns',side_effect=lambda:elapsed[0]):
                    self.assertEqual(self.call_stage(protector,envelope,stage),envelope if stage=='wrap' else self.DATA)

    def test_storage_caller_cannot_supply_deadline_callback(self):
        for kind in self.roles():
            protector,state,envelope=self.fixture(kind);override=Mock()
            for operation in (lambda:protector.wrap(self.DATA,self.AAD,{},_deadline=override),
                              lambda:protector.unwrap(envelope,self.AAD,{},_deadline=override)):
                with self.assertRaises(CustodyDenied):operation()
            override.assert_not_called()
            self.assertEqual(state['calls'],[]);self.assertEqual(state['access'],[])

if __name__=='__main__':unittest.main(verbosity=2)
