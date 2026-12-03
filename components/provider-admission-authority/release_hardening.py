"""Closed-scope release transform; never edits original or third-party source."""
import ast

MODULES=frozenset(('provider_authority','provider_challenges','provider_pairs'))
PRIVATE_NAMES={name:'_r'+str(index).zfill(2) for index,name in enumerate(
    ('_binding','_key','_journal_binding','_bind','_decode','_id','_now','_admit','_state','_tls','_deadline','_serve','_enrollment','_local_aliases','_pin','_capsule'),1)}

class HardeningDenied(ValueError):
    pass

def harden_source(source,module):
    if module not in MODULES or type(source) is not str:
        raise HardeningDenied('CLOSED_RELEASE_PROFILE_REQUIRED')
    tree=ast.parse(source)
    class StripDocs(ast.NodeTransformer):
        def block(self,node):
            self.generic_visit(node)
            if node.body and isinstance(node.body[0],ast.Expr) and isinstance(node.body[0].value,ast.Constant) and type(node.body[0].value.value) is str:
                node.body.pop(0)
            if not node.body:node.body=[ast.Pass()]
            return node
        visit_Module=block
        visit_FunctionDef=block
        visit_AsyncFunctionDef=block
        def visit_ClassDef(self,node):
            node=self.block(node)
            # Dataclasses can synthesize signature docstrings after decoration.
            clear=ast.Assign(targets=[ast.Attribute(value=ast.Name(id=node.name,ctx=ast.Load()),attr='__doc__',ctx=ast.Store())],value=ast.Constant(None))
            return [node,clear]
    tree=StripDocs().visit(tree)
    for node in ast.walk(tree):
        values=[]
        if isinstance(node,ast.Name):values=[node.id]
        elif isinstance(node,ast.Attribute):values=[node.attr]
        elif isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):values=[node.name]
        elif isinstance(node,ast.arg):values=[node.arg]
        elif isinstance(node,ast.alias):values=[node.name,node.asname]
        if any(value in PRIVATE_NAMES.values() for value in values):
            raise HardeningDenied('OPAQUE_NAME_COLLISION')
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)) and node.name.startswith('_') and not node.name.endswith('__') and node.name not in PRIVATE_NAMES:
            raise HardeningDenied('UNREVIEWED_PRIVATE_CALLABLE')
        if isinstance(node,ast.Constant) and type(node.value) is str and node.value in set(PRIVATE_NAMES)|set(PRIVATE_NAMES.values()):
            raise HardeningDenied('DYNAMIC_OR_COLLIDING_HELPER_REFERENCE')
    class Rename(ast.NodeTransformer):
        def visit_Name(self,node):node.id=PRIVATE_NAMES.get(node.id,node.id);return node
        def visit_Attribute(self,node):
            if node.attr in PRIVATE_NAMES:
                if not isinstance(node.value,ast.Name) or node.value.id!='self':
                    raise HardeningDenied('UNREVIEWED_EXTERNAL_PRIVATE_ATTRIBUTE')
                node.attr=PRIVATE_NAMES[node.attr]
            return self.generic_visit(node)
        def visit_FunctionDef(self,node):node.name=PRIVATE_NAMES.get(node.name,node.name);return self.generic_visit(node)
        visit_AsyncFunctionDef=visit_FunctionDef
        def visit_ImportFrom(self,node):
            for alias in node.names:
                if alias.name=='*':raise HardeningDenied('WILDCARD_IMPORT_DENIED')
                if alias.name in PRIVATE_NAMES:
                    if node.module not in MODULES:raise HardeningDenied('EXTERNAL_PRIVATE_IMPORT_DENIED')
                    alias.name=PRIVATE_NAMES[alias.name]
                if alias.asname in PRIVATE_NAMES:alias.asname=PRIVATE_NAMES[alias.asname]
            return node
        def visit_Import(self,node):
            if any(alias.asname in PRIVATE_NAMES for alias in node.names):
                raise HardeningDenied('UNREVIEWED_MODULE_ALIAS')
            return node
    tree=Rename().visit(tree);ast.fix_missing_locations(tree)
    return ast.unparse(tree)+'\n'
