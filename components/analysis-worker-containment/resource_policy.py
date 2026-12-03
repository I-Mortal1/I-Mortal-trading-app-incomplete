"""I_Mortal disposable resource-test policy; never an app/model execution tool.

Privileged operator creates only fresh, fenced transient fixture units. Workers
run as a non-root UID with no cgroup delegation. This is not production admission.
"""
import re
from types import MappingProxyType

LIMITS = MappingProxyType(dict(memory_bytes=268435456, tasks=128, cpu_percent=50,
                              file_descriptors=256, runtime_seconds=60, stop_seconds=2))
UNIT = re.compile(r'I_Mortal-analysis-fixture-[a-f0-9]{32}\.service\Z')


def validate_unit(unit):
    if type(unit) is not str or not UNIT.fullmatch(unit):
        raise ValueError('FRESH_FENCED_FIXTURE_UNIT_REQUIRED')
    return unit


def run_prefix(unit, uid, gid):
    validate_unit(unit)
    if any(type(value) is not int or not 1 <= value < 2**31 for value in (uid, gid)):
        raise ValueError('NONROOT_FIXTURE_IDENTITY_REQUIRED')
    properties = dict(User=str(uid), Group=str(gid), NoNewPrivileges='yes',
                      CapabilityBoundingSet='', AmbientCapabilities='',
                      MemoryMax=str(LIMITS['memory_bytes']), MemorySwapMax='0',
                      TasksMax=str(LIMITS['tasks']), CPUQuota=str(LIMITS['cpu_percent'])+'%',
                      LimitNOFILE=str(LIMITS['file_descriptors']), LimitCORE='0',
                      RuntimeMaxSec=str(LIMITS['runtime_seconds']),
                      TimeoutStopSec=str(LIMITS['stop_seconds']), KillMode='control-group',
                      SendSIGKILL='yes', OOMPolicy='kill', Delegate='no', Restart='no',
                      ProtectControlGroups='yes', RestrictSUIDSGID='yes', UMask='0077',
                      PrivateNetwork='yes', IPAddressDeny='any')
    return ['/usr/bin/systemd-run', '--quiet', '--wait', '--pipe', '--service-type=exec',
            '--unit='+unit, *['--property='+name+'='+value for name, value in properties.items()]]
