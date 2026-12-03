"""I_Mortal public metadata contract tests; no native/filesystem/key authority."""
import ast
from dataclasses import FrozenInstanceError
import json
from pathlib import Path
import unittest
import public_request as m

def request(platform='windows'):
    return dict(protocol=m.PROTOCOL,platform=platform,account_ref='1'*64,device_ref='2'*64,
        profile_digest='3'*64,database_ref='4'*64,session_ref='5'*64,role='main',access='read-write',epoch='1',nonce='6'*64)
def wire(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()

class Tests(unittest.TestCase):
    def deny(self,raw):
        with self.assertRaisesRegex(m.DatabaseRequestDenied,'^I_Mortal_DATABASE_OPEN_REQUEST_DENIED$'):m.review_open_request(raw)
    def test_same_canonical_contract_for_all_five_targets(self):
        for platform in sorted(m.PLATFORMS):
            value=request(platform);result=m.review_open_request(wire(value))
            self.assertEqual(dict(result.fields),value);self.assertEqual(result.kind,'untrusted-database-open-request')
            self.assertFalse(hasattr(result,'execute'));self.assertFalse(hasattr(result,'admitted'))
    def test_exact_scope_matches_all_five_without_creating_authority(self):
        for platform in m.PLATFORMS:
            raw=wire(request(platform));result=m.review_exact_open_request(raw,raw)
            self.assertEqual(dict(result.fields),request(platform))
            self.assertEqual(result.kind,'untrusted-database-open-request');self.assertFalse(hasattr(result,'admitted'))
    def test_each_otherwise_valid_scope_field_mismatch_is_denied(self):
        alternatives={name:'7'*64 for name in m.DIGESTS}
        alternatives.update(role='wal',access='read-only',epoch='2')
        for platform in m.PLATFORMS:
            alternatives['platform']=next(p for p in m.PLATFORMS if p!=platform)
            expected=request(platform)
            for field,value in alternatives.items():
                actual={**expected,field:value}
                m.review_open_request(wire(actual)) # Both records are valid grammar.
                with self.subTest(platform=platform,field=field),self.assertRaisesRegex(m.DatabaseRequestDenied,'^I_Mortal_DATABASE_OPEN_REQUEST_DENIED$'):
                    m.review_exact_open_request(wire(actual),wire(expected))
    def test_expected_wire_is_independently_validated(self):
        actual=wire(request())
        for expected in (b'',actual+b'\n',wire({**request(),'epoch':'0'}),wire({**request(),'unexpected':'PUBLIC TEST'})):
            with self.assertRaises(m.DatabaseRequestDenied):m.review_exact_open_request(actual,expected)
    def test_review_objects_cannot_replace_expected_wire(self):
        raw=wire(request());review=m.review_open_request(raw)
        with self.assertRaises(m.DatabaseRequestDenied):m.review_exact_open_request(raw,review)
    def test_active_expected_bytes_do_not_run_hooks(self):
        touched=[]
        class Active(bytes):
            def __len__(self):touched.append('len');return super().__len__()
        with self.assertRaises(m.DatabaseRequestDenied):m.review_exact_open_request(wire(request()),Active(wire(request())))
        self.assertEqual(touched,[])
    def test_all_fixed_roles_and_access_modes_are_metadata_only(self):
        for platform in m.PLATFORMS:
            for role in m.ROLES:
                for access in m.ACCESS:self.assertEqual(dict(m.review_open_request(wire({**request(platform),'role':role,'access':access})).fields)['role'],role)
    def test_browser_and_unknown_targets_are_not_native_database_requests(self):
        for platform in ('browser','web','WINDOWS','unknown'):self.deny(wire(request(platform)))
    def test_no_path_sql_command_credential_or_raw_handle_fields(self):
        for platform in m.PLATFORMS:
            for field in ('path','sql','command','environment','api_key','private_key','handle','fd','url'):
                self.deny(wire({**request(platform),field:'PUBLIC NEGATIVE TEST ONLY'}))
    def test_missing_fields_are_denied(self):
        for field in m.FIELDS:
            value=request();del value[field];self.deny(wire(value))
    def test_duplicate_fields_are_denied_even_when_values_match(self):
        raw=wire(request());self.deny(b'{"epoch":"1",'+raw[1:])
    def test_noncanonical_encoding_is_denied(self):
        value=request();raw=wire(value)
        for bad in (b' '+raw,raw+b'\n',json.dumps(value,indent=2).encode(),raw.replace(b'"epoch"',b'"epoc\\u0068"')):self.deny(bad)
    def test_digest_and_nonce_fields_require_exact_nonzero_lowercase(self):
        for field in m.DIGESTS:
            for value in ('0'*64,'A'*64,'a'*63,'a'*65,'../public'):
                self.deny(wire({**request(),field:value}))
    def test_epoch_is_bounded_uint64_decimal_string(self):
        self.assertEqual(dict(m.review_open_request(wire({**request(),'epoch':'18446744073709551615'})).fields)['epoch'],'18446744073709551615')
        for epoch in ('0','01','-1','+1','1.0','18446744073709551616','9'*21,1,True):self.deny(wire({**request(),'epoch':epoch}))
    def test_nested_and_nonstring_values_are_denied(self):
        for value in ({'path':'PUBLIC'},['PUBLIC'],None,True,1,1.5):self.deny(wire({**request(),'access':value}))
    def test_unknown_roles_access_and_protocol_are_denied(self):
        for field,value in (('role','arbitrary-file'),('access','admin'),('protocol','unknown')):self.deny(wire({**request(),field:value}))
    def test_wire_bounds_and_invalid_json_are_denied(self):
        for raw in (b'',b'x'*2049,b'{',b'[]',b'\xff',b'{"epoch":NaN}'):self.deny(raw)
    def test_active_byte_subclass_is_denied_before_hooks(self):
        touched=[]
        class Active(bytes):
            def __len__(self):touched.append('len');return super().__len__()
        self.deny(Active(wire(request())));self.assertEqual(touched,[])
    def test_review_is_detached_and_normally_immutable(self):
        original=request();review=m.review_open_request(wire(original));original['role']='arbitrary'
        self.assertEqual(dict(review.fields)['role'],'main')
        with self.assertRaises(FrozenInstanceError):review.fields=()
        self.assertFalse(hasattr(review,'__dict__'))
    def test_repr_does_not_echo_account_or_nonce(self):
        review=m.review_open_request(wire(request()));self.assertNotIn('1'*64,repr(review));self.assertNotIn('6'*64,repr(review))
    def test_reference_has_no_filesystem_process_or_dynamic_execution_imports(self):
        tree=ast.parse(Path(m.__file__).read_bytes())
        imports={n.names[0].name for n in ast.walk(tree) if isinstance(n,ast.Import)}
        self.assertEqual(imports,{'json','re'})
        self.assertEqual({n.module for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)},{'dataclasses'})
        self.assertFalse(any(isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id in {'open','eval','exec','__import__'} for n in ast.walk(tree)))

if __name__=='__main__':unittest.main(verbosity=2)
