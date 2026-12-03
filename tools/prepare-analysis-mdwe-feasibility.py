"""I_Mortal operator-only MDWE experiment preparation; never a model tool.

Creates fresh diagnostic copies. Does not change admitted runtime source or gates.
"""
from pathlib import Path
import ast

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'artifacts/I_Mortal-analysis-mdwe-feasibility-20261104-review'
OUT.mkdir(exist_ok=False)
source = (ROOT / 'tools/verify-analysis-symbol-offset.py').read_text()
anchor = "            node_meta=manifest['files']['roots/node/lib/x86_64-linux-gnu/libnode.so.127']"
assert source.count(anchor) == 1
injection = '''            # Operator-only experiment: alter a private source copy, never runtime source.
            diagnostic=(base/'direct_node_entry.c').read_text()
            point='    void *symbol=dlsym(library,"_ZN4node5StartEiPPc");'
            replacement='    if(prctl(PR_SET_MDWE,PR_MDWE_REFUSE_EXEC_GAIN,0L,0L,0L)!=0 || prctl(PR_GET_MDWE,0L,0L,0L,0L)!=PR_MDWE_REFUSE_EXEC_GAIN)return 128;\\n'+point
            if diagnostic.count(point)!=1:raise ValueError('EXACT_MDWE_EXPERIMENT_POINT_REQUIRED')
            diagnostic=diagnostic.replace(point,replacement)
            (base/'direct_node_entry.c').write_text(diagnostic)
            (out/'diagnostic-mdwe-entry.c').write_text(diagnostic)
'''
source = source.replace(anchor, injection + anchor)
source = source.replace("title='I_Mortal sealed Node export and executable offset binding diagnostic'",
                        "title='I_Mortal MDWE compatibility experiment',mdwe_experiment_only=True,mdwe_candidate_source_shipped=False")
ast.parse(source)
target = ROOT / 'tools/verify-analysis-mdwe-feasibility.py'
with target.open('x', encoding='utf-8', newline='\n') as stream:
    stream.write(source)
print('I_Mortal operator-only MDWE experiment prepared; production DENY.')
