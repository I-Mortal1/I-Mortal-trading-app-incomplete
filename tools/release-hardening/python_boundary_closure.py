"""I_Mortal fixed public broker dependency review; never imports candidate code."""
import ast,hashlib,stat
from pathlib import Path

ROOTS=('market_dispatch','supervisor_pipe_binding','supervisor_market_gate')
MODULES=tuple(sorted(ROOTS+('market_request','market_page_registry','market_admission','supervisor_child_lifecycle')))
STDLIB={'asyncio','dataclasses','fcntl','hashlib','inspect','json','math','os','re','secrets','select','stat','sys','time'}

def inspect(source):
    source=Path(source)
    if not source.is_absolute()or source.resolve()!=source:
        raise ValueError('I_Mortal_CANONICAL_BOUNDARY_SOURCE_REQUIRED')
    graph={};pins={};stdlib=set()
    for name in MODULES:
        path=source/(name+'.py');info=path.lstat()
        if path.resolve()!=path or not stat.S_ISREG(info.st_mode)or info.st_nlink!=1 or not 1<=info.st_size<=131072:
            raise ValueError('I_Mortal_BOUNDED_PUBLIC_MODULE_REQUIRED')
        raw=path.read_bytes()
        if len(raw)!=info.st_size:raise ValueError('I_Mortal_SOURCE_CHANGED')
        tree=ast.parse(raw);imports=set()
        for node in ast.walk(tree):
            if isinstance(node,ast.Import):imports.update(item.name for item in node.names)
            elif isinstance(node,ast.ImportFrom):
                if node.level or not node.module:raise ValueError('I_Mortal_RELATIVE_IMPORT_REVIEW_REQUIRED')
                imports.add(node.module)
            elif isinstance(node,ast.Call)and isinstance(node.func,ast.Name)and node.func.id in ('eval','exec','compile','__import__'):
                raise ValueError('I_Mortal_DYNAMIC_CODE_REVIEW_REQUIRED')
        local=set()
        for imported in imports:
            if imported in MODULES:local.add(imported)
            elif imported.split('.')[0]in STDLIB:stdlib.add(imported)
            else:raise ValueError('I_Mortal_DEPENDENCY_REVIEW_REQUIRED')
        graph[name]=sorted(local);pins[name+'.py']=hashlib.sha256(raw).hexdigest()
    reached=set();pending=list(ROOTS)
    while pending:
        name=pending.pop()
        if name not in reached:reached.add(name);pending.extend(graph[name])
    if reached!=set(MODULES):raise ValueError('I_Mortal_EXACT_BOUNDARY_CLOSURE_REQUIRED')
    for name,pin in pins.items():
        if hashlib.sha256((source/name).read_bytes()).hexdigest()!=pin:raise ValueError('I_Mortal_SOURCE_CHANGED')
    return dict(title='I_Mortal static first-party boundary closure',modules=list(MODULES),
        imports=graph,source_sha256=pins,stdlib_imports=sorted(stdlib),
        candidate_code_imported=False,native_dependency_closure_accepted=False,production_ready=False)
