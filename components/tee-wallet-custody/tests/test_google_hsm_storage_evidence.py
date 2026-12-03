"""Imported public HSM evidence only; never current trust or signing approval."""
from datetime import datetime,timezone
import gzip
import io
from pathlib import Path
import unittest
import zipfile
from imortal_custody.common import CustodyDenied
from imortal_custody.google_hsm_evidence import inspect_archive,inspect_storage_archive,STORAGE_ROLES

BASE=Path(__file__).resolve().parent
BUNDLE=(BASE/'fixtures/google-hsm-storage-evidence.zip').read_bytes()
TRUST=BASE.parents[2]/'deployment/google-hsm/trust'
ROOT=(TRUST/'google-hawksbill-root-v1.pem').read_bytes()
NOW=datetime(2026,10,17,tzinfo=timezone.utc)


def modify(transform):
    out=io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(BUNDLE)) as source,zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as target:
        transform(source,target)
    return out.getvalue()


class StorageEvidenceTests(unittest.TestCase):
    def inspect(self,raw=BUNDLE,**kwargs):
        return inspect_storage_archive(raw,owner_root_pem=ROOT,now=NOW,**kwargs)

    def test_real_signed_resource_and_aes_attributes_without_fabricated_metadata(self):
        result=self.inspect()
        self.assertEqual({key['role'] for key in result['keys']},STORAGE_ROLES)
        for key in result['keys']:
            self.assertTrue(key['key_version_binding_verified'])
            self.assertTrue(key['generated_sensitive_never_extractable_attributes_verified'])
            self.assertTrue(key['owner_chain_signature_and_certificate_time_verified'])
            self.assertFalse(key['metadata_consistency_checked'])
            self.assertFalse(key['current_kms_state_independently_queried'])
            self.assertFalse(key['manufacturer_chain_independently_verified'])
        for field in ('production_ready','live_signing_enabled','hardware_acceptance_complete',
                      'certificate_revocation_verified','approved_workload_access_verified'):
            self.assertFalse(result[field])

    def test_storage_profile_does_not_implicitly_select_or_accept_other_role_sets(self):
        with self.assertRaises(CustodyDenied):inspect_archive(BUNDLE,owner_root_pem=ROOT,now=NOW)
        original=(BASE/'fixtures/google-hsm-public-evidence.zip').read_bytes()
        with self.assertRaises(CustodyDenied):self.inspect(original)
        with self.assertRaises(CustodyDenied):inspect_archive(original,owner_root_pem=ROOT,now=NOW,roles=frozenset({'attacker-key'}))

    def test_swapped_signed_storage_objects_cannot_impersonate_each_other(self):
        def swap(source,target):
            for name in source.namelist():
                other=name.replace('solana-storage-wrapping','TEMP').replace('robinhood-storage-wrapping','solana-storage-wrapping').replace('TEMP','robinhood-storage-wrapping')
                target.writestr(name,source.read(other))
        with self.assertRaises(CustodyDenied):self.inspect(modify(swap))

    def test_signature_tampering_rejected(self):
        def tamper(source,target):
            for name in source.namelist():
                data=source.read(name)
                if name.endswith('.attestation'):
                    raw=bytearray(gzip.decompress(data));raw[-1]^=1;data=gzip.compress(raw)
                target.writestr(name,data)
        with self.assertRaises(CustodyDenied):self.inspect(modify(tamper))

    def test_zip_duplicates_paths_missing_or_oversized_entries_rejected(self):
        for mode in ('duplicate','path','missing','oversize'):
            def mutate(source,target):
                names=source.namelist()
                for name in names:
                    if mode=='missing' and name==names[0]:continue
                    target.writestr(name,b'x'*262145 if mode=='oversize' and name==names[0] else source.read(name))
                if mode=='duplicate':target.writestr(names[0],source.read(names[0]))
                if mode=='path':target.writestr('../unexpected',b'bad')
            with self.subTest(mode=mode),self.assertRaises(CustodyDenied):self.inspect(modify(mutate))

    def test_decompression_bomb_rejected_before_attribute_parsing(self):
        def bomb(source,target):
            for name in source.namelist():
                target.writestr(name,gzip.compress(b'x'*65537) if name.endswith('.attestation') else source.read(name))
        with self.assertRaises(CustodyDenied):self.inspect(modify(bomb))

    def test_expired_manufacturer_candidate_is_still_rejected(self):
        candidate=(TRUST/'marvell-liquidsecurity-root.expired-candidate.pem').read_bytes()
        with self.assertRaises(CustodyDenied):self.inspect(manufacturer_root_pem=candidate)

    def test_wrong_owner_root_and_outside_certificate_lifetimes_rejected(self):
        with self.assertRaises(CustodyDenied):inspect_storage_archive(BUNDLE,owner_root_pem=ROOT+b' ',now=NOW)
        for now in (datetime(2017,1,1,tzinfo=timezone.utc),datetime(2036,1,1,tzinfo=timezone.utc)):
            with self.assertRaises(CustodyDenied):inspect_storage_archive(BUNDLE,owner_root_pem=ROOT,now=now)
