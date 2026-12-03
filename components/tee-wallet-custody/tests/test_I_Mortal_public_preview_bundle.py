"""I_Mortal public bundle decoding tests; no files/archives/keys/providers."""
from pathlib import Path
import sys,json,hashlib,unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'components/public-ui-preview'))
from preview_bundle import decode_public_bundle,HEADER,MAGIC
from preview_manifest import PROTOCOL,MAX_MANIFEST

def manifest(data=b'<p>I_Mortal</p>'):return json.dumps({'protocol':PROTOCOL,'assets':[{'name':'index.html','size':len(data),'sha256':hashlib.sha256(data).hexdigest()}]}).encode()
def fixture(data=b'<p>I_Mortal</p>',metadata=None):
    meta=manifest(data) if metadata is None else metadata
    return HEADER.pack(MAGIC,len(meta))+meta+data
class PublicBundleTests(unittest.TestCase):
    def reject(self,value):
        with self.assertRaisesRegex(ValueError,'^PUBLIC_PREVIEW_BUNDLE_INVALID$'):decode_public_bundle(value)
    def test_valid_bundle_prepares_read_only_adapter(self):
        adapter=decode_public_bundle(fixture());self.assertEqual(adapter.respond('GET','/').body,b'<p>I_Mortal</p>');self.assertEqual(adapter.respond('HEAD','/').body,b'');self.assertEqual(adapter.respond('POST','/auth/login').status,405)
    def test_header_magic_and_manifest_length_limits(self):
        for value in [b'',b'x'*HEADER.size,HEADER.pack(b'x'*16,1)+b'x',HEADER.pack(MAGIC,0)+b'x',HEADER.pack(MAGIC,MAX_MANIFEST+1)+b'x',HEADER.pack(MAGIC,100)+b'x']:self.reject(value)
    def test_payload_truncation_and_trailing_bytes_denied_before_adapter(self):
        for value in [fixture()[:-1],fixture()+b'public-extra']:
            with patch('preview_bundle.PublicPreviewAdapter') as adapter:
                self.reject(value);adapter.assert_not_called()
    def test_altered_bytes_fail_hash_without_reflection(self):
        value=fixture()[:-1]+b'X'
        try:decode_public_bundle(value)
        except ValueError as error:
            self.assertEqual(str(error),'PUBLIC_PREVIEW_BUNDLE_INVALID');self.assertTrue(error.__suppress_context__)
        else:self.fail('altered bytes accepted')
    def test_unapproved_schema_and_duplicate_names_rejected(self):
        meta=json.loads(manifest());meta['production_ready']=True
        self.reject(fixture(metadata=json.dumps(meta).encode()))
        meta.pop('production_ready');meta['assets'].append(dict(meta['assets'][0]));self.reject(fixture(metadata=json.dumps(meta).encode()))
    def test_archive_input_never_reaches_manifest_parser(self):
        with patch('preview_bundle.parse_public_manifest') as parser:
            self.reject(b'PK'+b'public compressed archive fixture');parser.assert_not_called()
    def test_active_and_mutable_input_types_rejected_without_callbacks(self):
        class Active:
            def __len__(self):raise AssertionError('active input')
            def __bytes__(self):raise AssertionError('active input')
        for value in [Active(),bytearray(fixture()),memoryview(fixture()),None,True]:self.reject(value)
if __name__=='__main__':unittest.main(verbosity=2)
