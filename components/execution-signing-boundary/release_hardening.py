"""Closed private-helper transform for this module's separate release candidate."""
import ast
PRIVATE_NAMES={'_role':'_k01','_check':'_k02','_public':'_k03','_signature':'_k04','_budget':'_k05','_fresh':'_k06','_lookup':'_k07','_peer':'_k08','_remaining':'_k09','_public_execution_record':'_k10','_scope_budget':'_k11'}
def harden(source):
    tree=ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)) and node.name.startswith('_') and not node.name.endswith('__') and node.name not in PRIVATE_NAMES:raise ValueError('UNREVIEWED_PRIVATE_HELPER')
        if isinstance(node,ast.Name) and node.id in PRIVATE_NAMES.values():raise ValueError('NAME_COLLISION')
        if isinstance(node,ast.Constant) and type(node.value) is str and node.value in set(PRIVATE_NAMES)|set(PRIVATE_NAMES.values()):raise ValueError('DYNAMIC_HELPER_REFERENCE')
    class Transform(ast.NodeTransformer):
        def visit_ImportFrom(self,node):
            if node.module in ('signed_claims','guarded_hsm','signed_registry','public_verification'):
                for alias in node.names:alias.name=PRIVATE_NAMES.get(alias.name,alias.name)
            return node
        def visit_Name(self,node):node.id=PRIVATE_NAMES.get(node.id,node.id);return node
        def block(self,node):
            self.generic_visit(node)
            if node.body and isinstance(node.body[0],ast.Expr) and isinstance(node.body[0].value,ast.Constant) and type(node.body[0].value.value) is str:node.body.pop(0)
            if not node.body:node.body=[ast.Pass()]
            return node
        visit_Module=block
        def visit_FunctionDef(self,node):node=self.block(node);node.name=PRIVATE_NAMES.get(node.name,node.name);return node
        def visit_ClassDef(self,node):
            node=self.block(node)
            return [node,ast.Assign(targets=[ast.Attribute(value=ast.Name(id=node.name,ctx=ast.Load()),attr='__doc__',ctx=ast.Store())],value=ast.Constant(None))]
    return ast.unparse(ast.fix_missing_locations(Transform().visit(tree)))+'\n'
