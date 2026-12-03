"""I_Mortal preview import graph fixtures; parsed only."""
from pathlib import Path
import sys,unittest
ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'deployment/production-completion'))
from audit_public_preview_capabilities import review_source,PREVIEW_IMPORTS,MODULES
class ImportGraphTests(unittest.TestCase):
    def check(self,module,source):return review_source(module,source.encode())['errors']
    def test_reviewed_symbol_edges_allowed(self):
        for module,edges in PREVIEW_IMPORTS.items():
            for target,symbols in edges.items():
                for symbol in symbols:self.assertFalse(self.check(module,f'from {target} import {symbol}'))
    def test_unreviewed_symbols_rejected(self):
        self.assertTrue(self.check('preview_adapter','from preview_policy import arbitrary_provider'))
    def test_self_and_reverse_edges_rejected(self):
        self.assertTrue(self.check('preview_policy','from preview_policy import PublicPreviewPolicy'))
        self.assertTrue(self.check('preview_policy','from preview_transport import PublicPreviewTransport'))
    def test_bare_preview_modules_rejected(self):
        for target in MODULES:self.assertTrue(self.check('preview_policy',f'import {target} as runtime'))
    def test_reviewed_graph_is_acyclic_and_covers_modules(self):
        self.assertEqual(set(PREVIEW_IMPORTS),set(MODULES))
        def walk(module,active):
            self.assertNotIn(module,active)
            for target in PREVIEW_IMPORTS[module]:walk(target,active|{module})
        for module in MODULES:walk(module,set())
if __name__=='__main__':unittest.main(verbosity=2)
