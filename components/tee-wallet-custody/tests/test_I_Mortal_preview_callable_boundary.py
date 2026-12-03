"""I_Mortal imported callable fixtures are parsed, never invoked."""
from pathlib import Path
import sys,unittest
ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'deployment/production-completion'))
from audit_public_preview_capabilities import review_source
class CallableBoundaryTests(unittest.TestCase):
    def check(self,source):return review_source('preview_policy',source.encode())['errors']
    def test_from_import_alias_escape_rejected(self):
        for source in ['from json import loads; parser=loads','from urllib.parse import urlsplit as parse; external(parse)']:
            self.assertTrue(self.check(source))
    def test_module_attribute_callable_escape_rejected(self):
        for source in ['import json; parser=json.loads','import hashlib; tools=[hashlib.sha256]','import re; external(re.fullmatch)']:
            self.assertTrue(self.check(source))
    def test_import_rebinding_and_deletion_rejected(self):
        for source in ['import json; json=provider','from json import loads; loads=provider','import json; del json']:
            self.assertTrue(self.check(source))
    def test_exact_direct_calls_remain_allowed(self):
        for source in ['from json import loads as parse; data=parse(b"{}")','import json as codec; data=codec.loads(b"{}")']:
            self.assertFalse(self.check(source))
    def test_only_named_keyword_clock_default_allowed(self):
        self.assertFalse(self.check('import time\ndef task(*, clock=time.monotonic): pass'))
        for source in ['import time; callback=time.monotonic','import time\ndef task(*, execute=time.monotonic): pass','import time\ndef task(clock=time.monotonic): pass']:
            self.assertTrue(self.check(source))
    def test_unreviewed_clock_reference_from_import_rejected(self):
        self.assertTrue(self.check('from time import monotonic\ndef task(*, clock=monotonic): pass'))
if __name__=='__main__':unittest.main(verbosity=2)
