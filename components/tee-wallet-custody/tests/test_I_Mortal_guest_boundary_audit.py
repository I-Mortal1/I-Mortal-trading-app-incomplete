"""I_Mortal guest-audit public fixtures; never log into or inspect a real guest."""
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest

ROOT=Path(__file__).resolve().parents[3]
spec=importlib.util.spec_from_file_location('I_Mortal_guest_boundary_audit',ROOT/'scripts/I_Mortal-inspect-guest-boundary.py')
audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)


class GuestBoundaryAuditTests(unittest.TestCase):
    def test_underscore_project_and_authority_role_names_are_discovered(self):
        names=['I_Mortal-runtime.service','native-admission.service','durable-checkpoint.service',
               'record-key-release.service','root-authorization.service','release-approval.service',
               'current-trust.service','emergency-revocation.service']
        self.assertEqual(audit.discover('\n'.join(n+' disabled' for n in names)),sorted(names))
    def test_expanded_names_keep_canonical_bounds_and_no_other_worker_claim(self):
        with self.assertRaises(ValueError):audit.discover('../I_Mortal-runtime.service enabled')
        with self.assertRaises(ValueError):audit.discover('\n'.join('checkpoint-'+str(n)+'.service enabled' for n in range(33)))
        self.assertEqual(audit.discover('unrelated.service enabled'),[])
    def runner(self, *, fail=False, bad_state=False, zero=False, no_units=False):
        self.calls=[]
        def run(args, **kwargs):
            self.calls.append(args)
            self.assertFalse(kwargs['shell']);self.assertEqual(kwargs['env'],{'PATH':'/usr/bin:/bin','LANG':'C','SYSTEMD_COLORS':'0'})
            self.assertEqual(args[0],'systemctl');self.assertIn('--no-pager',args)
            if fail:return subprocess.CompletedProcess(args,1,b'',b'SYNTHETIC_PRIVATE_DETAIL')
            if no_units:text='unrelated.service enabled\n'
            elif args[1]=='list-unit-files':text='imortal-fixture.service disabled\nunrelated.service enabled\n'
            elif args[1]=='list-units':text='imortal-transient.service loaded active running public fixture\n'
            else:
                self.assertEqual(args[1],'show')
                text='ActiveState=inactive\nSubState=dead\nLoadState=loaded\nMainPID='+('0' if zero else '123')+'\n'
                if bad_state:text+='Environment=SYNTHETIC_PRIVATE_DETAIL\n'
            return subprocess.CompletedProcess(args,0,text.encode(),b'')
        return run

    def test_named_discovery_is_bounded_and_not_a_worker_approval(self):
        self.assertEqual(audit.discover('imortal-fixture.service enabled\nunrelated.service enabled\n'),['imortal-fixture.service'])
        with self.assertRaises(ValueError):audit.discover('--imortal.service enabled\n')
        with self.assertRaises(ValueError):audit.discover('\n'.join('imortal-'+str(n)+'.service enabled' for n in range(33)))
        with self.assertRaises(ValueError):audit.discover('x'*1048577)

    def test_discovery_covers_installed_and_transient_services_without_mutation(self):
        inspected=[]
        result=audit.collect(run=self.runner(),inspect=lambda pid:inspected.append(pid) or {'available':True,'observed_process_is_approved_worker':False})
        self.assertTrue(result['unit_discovery_available']);self.assertEqual(len(result['services']),2)
        self.assertEqual(inspected,[123,123]);self.assertFalse(result['production_ready'])
        self.assertFalse(result['guest_configuration_modified']);self.assertFalse(result['private_contents_read'])
        self.assertEqual({args[1] for args in self.calls},{'list-unit-files','list-units','show'})

    def test_failed_discovery_is_unknown_and_does_not_emit_raw_error(self):
        result=audit.collect(run=self.runner(fail=True),inspect=lambda _:self.fail('no process inspect'))
        self.assertFalse(result['unit_discovery_available']);self.assertIn('error',result)
        self.assertNotIn('SYNTHETIC_PRIVATE_DETAIL',json.dumps(result))

    def test_unexpected_show_fields_are_rejected_without_content_publication(self):
        result=audit.collect(run=self.runner(bad_state=True),inspect=lambda _:self.fail('no process inspect'))
        self.assertTrue(all(not row['available'] for row in result['services']))
        self.assertNotIn('SYNTHETIC_PRIVATE_DETAIL',json.dumps(result))

    def test_zero_main_pid_does_not_inspect_an_operator_process(self):
        result=audit.collect(run=self.runner(zero=True),inspect=lambda _:self.fail('no process inspect'))
        self.assertTrue(all(row['process']['no_main_process'] for row in result['services']))

    def test_no_matching_unit_is_not_proof_of_no_workers(self):
        result=audit.collect(run=self.runner(no_units=True),inspect=lambda _:self.fail('no process inspect'))
        self.assertTrue(result['unit_discovery_available']);self.assertEqual(result['services'],[])
        self.assertFalse(result['unit_discovery_proves_no_other_workers']);self.assertFalse(result['production_ready'])

    def test_invalid_pid_is_denied_before_proc_lookup(self):
        for pid in [0,-1,True,'123',2147483648]:
            result=audit.process_metadata(pid)
            self.assertFalse(result['available']);self.assertFalse(result['private_contents_read'])


if __name__=='__main__':unittest.main(verbosity=2)
