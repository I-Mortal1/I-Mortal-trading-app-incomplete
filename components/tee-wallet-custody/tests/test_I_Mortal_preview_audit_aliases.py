"""I_Mortal alias fixtures are parsed only; no dangerous capability is invoked."""
from pathlib import Path
import sys,unittest
ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'deployment/production-completion'))
from audit_public_preview_capabilities import review_source
class AuditAliasTests(unittest.TestCase):
    def check(self,source):return review_source('preview_policy',source.encode())['errors']
    def test_builtin_aliases_rejected(self):
        for source in ['reader = open','runner = eval','lookup = getattr','tools = (exec, globals)']:
            self.assertTrue(self.check(source))
    def test_module_assignment_and_container_escape_rejected(self):
        for source in ['import json; codec=json','import json; tools=[json]','import json; tools={"codec":json}']:
            self.assertTrue(self.check(source))
    def test_module_argument_and_return_escape_rejected(self):
        for source in ['import json; external(json)','import json\ndef leak(): return json']:
            self.assertTrue(self.check(source))
    def test_later_import_and_renamed_import_escape_rejected(self):
        for source in ['codec=json; import json','import json as codec; alias=codec']:
            self.assertTrue(self.check(source))
    def test_reviewed_direct_module_use_remains_allowed(self):
        self.assertFalse(self.check('import json as codec; result=codec.loads(b"{}")'))
if __name__=='__main__':unittest.main(verbosity=2)
