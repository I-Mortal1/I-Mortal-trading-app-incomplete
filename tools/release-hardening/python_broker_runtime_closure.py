"""I_Mortal fixed public broker dependency review; never imports candidate code."""
import ast,hashlib,stat
from pathlib import Path

ROOTS=('market_dispatch','supervisor_pipe_binding','supervisor_market_gate','market_registry_transport','market_journal_backend','market_journal_channel','public_destination','supervisor_event_loop')
MODULES=tuple(sorted(ROOTS+('market_request','market_page_registry','market_admission','supervisor_child_lifecycle','market_journal_receiver','market_catalog_capture','market_catalog_review','market_command_mapping','market_database_mapping','supervisor_request_endpoint','market_request_frame')))
STDLIB={'asyncio','dataclasses','errno','fcntl','hashlib','inspect','ipaddress','json','math','os','re','secrets','select','stat','sys','threading','time'}

PROCESS_APIS=frozenset({'system','popen','fork','forkpty','posix_spawn','posix_spawnp','startfile','startfile2','execl','execle','execlp','execlpe','execv','execve','execvp','execvpe','spawnl','spawnle','spawnlp','spawnlpe','spawnv','spawnve','spawnvp','spawnvpe'})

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
        os_aliases={item.asname or item.name for node in ast.walk(tree) if isinstance(node,ast.Import) for item in node.names if item.name=='os'}
        for node in ast.walk(tree):
            if isinstance(node,ast.ImportFrom) and node.module=='os':
                if any(item.name=='*' or item.name in PROCESS_APIS for item in node.names):
                    raise ValueError('I_Mortal_PROCESS_CAPABILITY_FORBIDDEN')
            if isinstance(node,ast.Attribute) and isinstance(node.value,ast.Name) and node.value.id in os_aliases:
                if node.attr in PROCESS_APIS or node.attr=='__dict__':
                    raise ValueError('I_Mortal_PROCESS_CAPABILITY_FORBIDDEN')
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id in ('getattr','setattr','delattr','vars'):
                if node.args and isinstance(node.args[0],ast.Name) and node.args[0].id in os_aliases:
                    raise ValueError('I_Mortal_REFLECTIVE_OS_CAPABILITY_FORBIDDEN')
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
    return dict(title='I_Mortal static broker-runtime first-party closure',modules=list(MODULES),
        imports=graph,source_sha256=pins,stdlib_imports=sorted(stdlib),
        candidate_code_imported=False,native_dependency_closure_accepted=False,production_ready=False)

