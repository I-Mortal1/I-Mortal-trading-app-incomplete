"""I_Mortal source-driven symbolic BPF checks; no native compile/syscalls."""
import re,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
class SandboxDebugPolicyTests(unittest.TestCase):
    def source(self):return (ROOT/'components/analysis-worker-containment/analysis_syscalls.c').read_text(encoding='utf-8')
    def instructions(self):
        source=self.source().split('/* I_Mortal debug policy block BEGIN */',1)[1].split('/* I_Mortal debug policy block END */',1)[0]
        result=[]
        for line in source.splitlines():
            line=line.strip()
            if not line:continue
            jump=re.fullmatch(r'BPF_JUMP\(BPF_JMP\|BPF_JEQ\|BPF_K,([A-Z_a-z0-9]+),([0-9]+),([0-9]+)\),',line)
            if jump:result.append(('jump',jump[1],int(jump[2]),int(jump[3])));continue
            if line=='BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),':result.append(('option',));continue
            if line=='BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),':result.append(('syscall',));continue
            if line=='BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),':result.append(('deny',));continue
            self.fail('Unreviewed BPF block instruction')
        self.assertEqual(len(result),6);return result
    def decide(self,syscall,option):
        instructions=self.instructions();pc=0;accumulator=syscall
        for _ in range(12):
            if pc==len(instructions):return 'continue',accumulator
            self.assertTrue(0<=pc<len(instructions));instruction=instructions[pc]
            if instruction[0]=='deny':return 'deny',accumulator
            if instruction[0]=='jump':pc+=1+(instruction[2] if accumulator==instruction[1] else instruction[3]);continue
            accumulator=option if instruction[0]=='option' else syscall;pc+=1
        self.fail('Nonterminating diagnostic BPF block')
    def test_dumpability_changes_denied(self):self.assertEqual(self.decide('SYS_prctl','PR_SET_DUMPABLE')[0],'deny')
    def test_external_tracer_opt_in_denied(self):self.assertEqual(self.decide('SYS_prctl','PR_SET_PTRACER')[0],'deny')
    def test_required_read_only_status_checks_continue_with_syscall_restored(self):
        for option in ['PR_GET_DUMPABLE','PR_GET_SECCOMP','PR_GET_NO_NEW_PRIVS']:self.assertEqual(self.decide('SYS_prctl',option),('continue','SYS_prctl'))
    def test_other_syscalls_preserve_existing_policy_input(self):
        for syscall in ['SYS_clone','SYS_socket','SYS_execve','SYS_read']:self.assertEqual(self.decide(syscall,'PR_SET_DUMPABLE'),('continue',syscall))
    def test_architecture_and_initial_hardening_not_removed(self):
        source=self.source();self.assertIn('AUDIT_ARCH_X86_64',source);self.assertIn('0x40000000U',source)
        self.assertLess(source.index('prctl(PR_SET_DUMPABLE,0'),source.index('syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER'))
if __name__=='__main__':unittest.main(verbosity=2)
