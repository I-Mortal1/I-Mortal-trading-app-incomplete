"""I_Mortal portable resource policy checks; never create a service."""
import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location('resource_policy',Path(__file__).with_name('resource_policy.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
UNIT='I_Mortal-analysis-fixture-'+'a'*32+'.service'


class Tests(unittest.TestCase):
    def properties(self):
        return dict(arg.removeprefix('--property=').split('=',1) for arg in m.run_prefix(UNIT,1000,1000) if arg.startswith('--property='))

    def test_root_and_boolean_worker_ids_denied(self):
        for uid,gid in [(0,1000),(1000,0),(True,1000),(1000,False),(-1,1000),(2**31,1000)]:
            with self.assertRaises(ValueError):m.run_prefix(UNIT,uid,gid)

    def test_only_disposable_unit_names_accepted(self):
        for unit in ['ssh.service','I_Mortal.service',UNIT+' --property=User=0','../'+UNIT,UNIT.replace('a'*32,'A'*32),None]:
            with self.assertRaises(ValueError):m.run_prefix(unit,1000,1000)

    def test_all_group_retirement_is_mandatory(self):
        p=self.properties();self.assertEqual(p['KillMode'],'control-group');self.assertEqual(p['SendSIGKILL'],'yes');self.assertEqual(p['TimeoutStopSec'],'2')

    def test_memory_and_swap_limits_are_bounded(self):
        p=self.properties();self.assertEqual(p['MemoryMax'],'268435456');self.assertEqual(p['MemorySwapMax'],'0');self.assertEqual(p['OOMPolicy'],'kill')

    def test_cpu_task_and_file_limits_present(self):
        p=self.properties();self.assertEqual(p['CPUQuota'],'50%');self.assertEqual(p['TasksMax'],'128');self.assertEqual(p['LimitNOFILE'],'256')

    def test_no_cgroup_delegation_or_privilege_grant(self):
        p=self.properties();self.assertEqual(p['Delegate'],'no');self.assertEqual(p['ProtectControlGroups'],'yes');self.assertEqual(p['NoNewPrivileges'],'yes');self.assertEqual(p['CapabilityBoundingSet'],'');self.assertEqual(p['AmbientCapabilities'],'')

    def test_no_restart_core_dump_or_unlimited_lifetime(self):
        p=self.properties();self.assertEqual(p['Restart'],'no');self.assertEqual(p['LimitCORE'],'0');self.assertEqual(p['RuntimeMaxSec'],'60')

    def test_network_namespace_and_cgroup_address_denial_are_requested(self):
        p=self.properties();self.assertEqual(p['PrivateNetwork'],'yes');self.assertEqual(p['IPAddressDeny'],'any')

    def test_policy_cannot_be_modified_by_caller(self):
        with self.assertRaises(TypeError):m.LIMITS['tasks']=99999


if __name__=='__main__':unittest.main()
