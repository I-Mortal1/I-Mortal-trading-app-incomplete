"""I_Mortal in-memory public asset HTTP responses; no listener/files/credentials."""
from pathlib import Path
import sys,hashlib,unittest
from dataclasses import FrozenInstanceError
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'components/public-ui-preview'))
from preview_adapter import PublicPreviewAdapter

def row(name,data):return (name,len(data),hashlib.sha256(data).hexdigest(),data)
class PublicPreviewAdapterTests(unittest.TestCase):
    def setUp(self):self.pack=(row('index.html',b'<p>I_Mortal public preview</p>'),row('css/app.css',b'body{}'));self.adapter=PublicPreviewAdapter(self.pack)
    def test_exact_pinned_public_bytes_and_security_headers(self):
        reply=self.adapter.respond('GET','/');self.assertEqual(reply.status,200);self.assertEqual(reply.body,self.pack[0][3])
        headers=dict(reply.headers);self.assertEqual(headers['Cache-Control'],'no-store');self.assertEqual(headers['X-Content-Type-Options'],'nosniff');self.assertIn("form-action 'none'",headers['Content-Security-Policy'])
    def test_head_omits_body_and_preserves_representation_length(self):
        get=self.adapter.respond('GET','/css/app.css');head=self.adapter.respond('HEAD','/css/app.css?v=1')
        self.assertEqual(head.body,b'');self.assertEqual(head.headers,get.headers);self.assertEqual(dict(head.headers)['Content-Length'],'6')
    def test_tampered_digest_size_and_type_rejected(self):
        good=self.pack[0]
        for pack in [((good[0],good[1],'0'*64,good[3]),),((good[0],good[1]+1,good[2],good[3]),),((good[0],True,good[2],good[3]),),((good[0],good[1],good[2],bytearray(good[3])),)]:
            with self.subTest(pack_type=type(pack).__name__),self.assertRaises(ValueError):PublicPreviewAdapter(pack)
    def test_duplicates_hidden_and_private_suffix_rejected(self):
        for pack in [(self.pack[0],self.pack[0]),(row('.env',b'public fixture'),),(row('private.pem',b'public fixture'),),(row('../index.html',b'x'),)]:
            with self.assertRaises(ValueError):PublicPreviewAdapter(pack)
    def test_service_denial_never_reflects_query_or_body(self):
        reply=self.adapter.respond('GET','/auth/login?request_canary=not_a_secret')
        self.assertEqual(reply.status,503);self.assertEqual(reply.body,b'{"code":"PUBLIC_PREVIEW_SERVICE_UNAVAILABLE"}')
        self.assertNotIn('request_canary',repr(reply));self.assertNotIn('not_a_secret',repr(reply))
    def test_unknown_traversal_and_write_requests_have_no_fallback(self):
        self.assertEqual(self.adapter.respond('GET','/missing.json').status,404)
        self.assertEqual(self.adapter.respond('GET','/%2e%2e/index.html').status,400)
        reply=self.adapter.respond('POST','/index.html');self.assertEqual(reply.status,405);self.assertEqual(dict(reply.headers)['Allow'],'GET, HEAD')
    def test_pack_bounds_and_no_mutable_pack_acceptance(self):
        for pack in [(),list(self.pack),(self.pack[0],)*4097]:
            with self.assertRaises(ValueError):PublicPreviewAdapter(pack)
    def test_adapter_and_reply_do_not_offer_mutable_output_buffers(self):
        with self.assertRaises(FrozenInstanceError):self.adapter._assets={}
        reply=self.adapter.respond('GET','/');self.assertIs(type(reply.body),bytes);self.assertIs(type(reply.headers),tuple)
        with self.assertRaises(FrozenInstanceError):reply.body=b'changed'
if __name__=='__main__':unittest.main(verbosity=2)
