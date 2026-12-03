"""I_Mortal review packager SOURCE checks; never execute builder dependencies."""
import ast,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
class ReviewPackagerImports(unittest.TestCase):
    def trees(self):
        for name in ['package-mail-guest-review.py','package-account-access-guest-review.py']:
            yield ast.parse((ROOT/'scripts'/name).read_text(encoding='utf-8'))
    def test_no_top_level_dynamic_dependency_loading(self):
        for tree in self.trees():
            for node in tree.body:
                if isinstance(node,(ast.FunctionDef,ast.ClassDef)):continue
                for call in ast.walk(node):
                    if isinstance(call,ast.Call):
                        name=ast.unparse(call.func)
                        self.assertNotIn(name,{'load','importlib.util.spec_from_file_location','importlib.util.module_from_spec','SPEC.loader.exec_module','spec.loader.exec_module'})
    def test_packaging_retains_operation_local_dependency_loading(self):
        for tree in self.trees():
            function=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='package')
            calls=[ast.unparse(n.func) for n in ast.walk(function) if isinstance(n,ast.Call)]
            self.assertTrue(any(n.endswith('loader.exec_module') for n in calls))
    def test_no_global_image_dependency_or_old_base_image(self):
        for tree in self.trees():
            for node in tree.body:
                if isinstance(node,ast.Assign):
                    self.assertFalse(any(isinstance(n,ast.Name) and n.id in {'image','base','SPEC'} for n in node.targets))
            self.assertNotIn('base.image',ast.unparse(tree))
if __name__=='__main__':unittest.main(verbosity=2)
