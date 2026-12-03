"""I_Mortal supervisor pipe source checks only; no native compile or spawn."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PATH = ROOT / 'components/analysis-worker-containment/supervisor_pipe_candidate.h'


class SupervisorPipeCandidateTests(unittest.TestCase):
    def source(self): return PATH.read_text(encoding='utf-8')

    def test_fixed_nonblocking_close_on_exec_pipe_creation(self):
        source = self.source()
        self.assertIn('pipe2(ends,O_CLOEXEC|O_NONBLOCK)', source)
        self.assertIn('state->child[i]=ends[i==0?0:1]', source)
        self.assertIn('state->parent[i]=ends[i==0?1:0]', source)
        self.assertIn('metadata.st_dev!=other.st_dev || metadata.st_ino!=other.st_ino', source)

    def test_once_only_nonroot_role_creation(self):
        source = self.source()
        for marker in ['if(!state || state->used)return 0;', 'state->used=1;', 'getuid()==0',
                       'getuid()!=geteuid()', 'getgid()!=getegid()']:
            self.assertIn(marker, source)
        self.assertNotIn('state->used=0', source)

    def test_metadata_recorded_from_created_child_end_not_wire(self):
        source = self.source()
        self.assertIn('fstat(state->child[i],&metadata)', source)
        self.assertIn('(struct imortal_pipe_identity){metadata.st_dev,metadata.st_ino,metadata.st_uid}', source)
        self.assertIn('state->expected[j].inode==metadata.st_ino', source)

    def test_child_maps_exact_stdio_and_requires_final_inventory(self):
        source = self.source()
        self.assertIn('dup2(state->child[i],i)!=i', source)
        self.assertIn('imortal_pipe_inventory_candidate(state->expected)', source)
        self.assertIn('int child_closed=close(child),parent_closed=close(parent);', source)
        self.assertLess(source.index('if(child_closed || parent_closed)'), source.index('imortal_pipe_inventory_candidate(state->expected)'))

    def test_parent_child_preparation_mutually_exclusive(self):
        source = self.source()
        self.assertIn('state->child_prepared || state->parent_prepared', source)
        self.assertIn('state->parent_prepared || state->child_prepared', source)
        self.assertIn('int child=state->child[i];state->child[i]=-1;', source)

    def test_no_content_network_environment_or_spawn_operations(self):
        source = re.sub(r'/\*.*?\*/', '', self.source(), flags=re.S)
        for name in ['read', 'write', 'socket', 'connect', 'execve', 'fork', 'clone',
                     'system', 'popen', 'getenv', 'fopen']:
            self.assertIsNone(re.search(r'\b'+name+r'\s*\(', source))
        for name in ['direct_node_entry.c', 'sealed_entry_bridge.c']:
            self.assertNotIn('supervisor_pipe_candidate.h',
                             (ROOT/'components/analysis-worker-containment'/name).read_text(encoding='utf-8'))


if __name__ == '__main__': unittest.main(verbosity=2)
