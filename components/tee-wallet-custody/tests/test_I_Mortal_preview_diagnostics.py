"""I_Mortal diagnostic redaction tests with public canaries only."""
from pathlib import Path
import sys,hashlib,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'components/public-ui-preview'))
from preview_adapter import PublicPreviewAdapter
class PreviewDiagnostics(unittest.TestCase):
    def adapter(self):
        value=b'PUBLIC_DIAGNOSTIC_CANARY';return PublicPreviewAdapter((('index.html',len(value),hashlib.sha256(value).hexdigest(),value),))
    def test_asset_pack_repr_has_no_content(self):self.assertNotIn('PUBLIC_DIAGNOSTIC_CANARY',repr(self.adapter()))
    def test_response_repr_has_no_content_or_headers(self):
        value=repr(self.adapter().respond('GET','/'));self.assertNotIn('PUBLIC_DIAGNOSTIC_CANARY',value);self.assertNotIn('Content-Security-Policy',value)
if __name__=='__main__':unittest.main(verbosity=2)
