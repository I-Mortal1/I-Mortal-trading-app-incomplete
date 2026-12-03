"""I_Mortal trusted operator-only guest metadata audit; NOT an app/model tool.

No installation, sudo, shell, environment/command-line/log/credential content,
FD targets, signing or service changes. Observations NEVER establish acceptance.
"""
import itertools
import json
import os
from pathlib import Path
import re
import subprocess
import time

_UNIT = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.@:\\-]{0,190}\.service')
_KEYWORDS = ('imortal', 'i-mortal', 'i_mortal', 'custody', 'trustbroker', 'guardian',
             'analysis-worker', 'native-admission', 'checkpoint', 'record-key',
             'root-authorization', 'root-authority', 'release-approval', 'current-trust', 'revocation')


def discover(data):
    if type(data) is not str or len(data.encode('utf-8')) > 1048576:
        raise ValueError('PUBLIC_UNIT_INVENTORY_UNAVAILABLE')
    result = set()
    for line in data.splitlines():
        fields = line.split()
        if not fields:
            continue
        name = fields[0]
        if not any(word in name.lower() for word in _KEYWORDS):
            continue
        if _UNIT.fullmatch(name) is None:
            raise ValueError('PUBLIC_UNIT_INVENTORY_UNAVAILABLE')
        result.add(name)
        if len(result) > 32:
            raise ValueError('PUBLIC_UNIT_INVENTORY_LIMIT')
    return sorted(result)


def process_metadata(pid):
    result = {'available': False, 'observed_process_is_approved_worker': False,
              'private_contents_read': False, 'fd_targets_inspected': False}
    try:
        if type(pid) is not int or not 1 <= pid <= 2147483647:
            raise ValueError()
        root = Path('/proc') / str(pid)
        before = root.stat()
        with (root/'status').open('r', encoding='ascii', errors='strict') as stream:
            text = stream.read(65537)
        if len(text) > 65536:
            raise ValueError()
        values = {}
        for line in text.splitlines():
            key, separator, value = line.partition(':')
            if separator and key in {'Uid', 'Gid', 'NoNewPrivs', 'Seccomp', 'Seccomp_filters', 'Threads', 'TracerPid', 'CapEff'}:
                if key in values:
                    raise ValueError()
                values[key] = value.strip()
        ids = values['Uid'].split()
        if len(ids) != 4 or any(not re.fullmatch(r'[0-9]{1,10}', value) for value in ids):
            raise ValueError()
        def number(key):
            value = values.get(key)
            return int(value) if type(value) is str and re.fullmatch(r'[0-9]{1,10}', value) else None
        caps = values.get('CapEff')
        result.update(available=True, nonroot_effective_uid=int(ids[1]) != 0,
                      real_effective_uid_match=ids[0] == ids[1], no_new_privileges=number('NoNewPrivs'),
                      seccomp_mode=number('Seccomp'), seccomp_filter_count=number('Seccomp_filters'),
                      thread_count=number('Threads'), tracer_absent=number('TracerPid') == 0 if number('TracerPid') is not None else None,
                      effective_capabilities_zero=int(caps, 16) == 0 if type(caps) is str and re.fullmatch(r'[a-fA-F0-9]{1,16}', caps) else None)
        try:
            own, init = (root/'ns/net').stat(), Path('/proc/1/ns/net').stat()
            result['netns_differs_from_guest_init'] = (own.st_dev, own.st_ino) != (init.st_dev, init.st_ino)
        except OSError:
            result['netns_differs_from_guest_init'] = None
        try:
            entries = list(itertools.islice((root/'fd').iterdir(), 257))
            result['fd_count'] = len(entries) if len(entries) <= 256 else None
            result['fd_inventory_complete'] = len(entries) <= 256
        except OSError:
            result['fd_count'], result['fd_inventory_complete'] = None, False
        after = root.stat()
        if (before.st_ino, before.st_uid, before.st_ctime_ns) != (after.st_ino, after.st_uid, after.st_ctime_ns):
            raise ValueError()
    except (OSError, ValueError, KeyError, UnicodeError):
        return {'available': False, 'error': 'PUBLIC_PROCESS_METADATA_UNAVAILABLE',
                'observed_process_is_approved_worker': False, 'private_contents_read': False,
                'fd_targets_inspected': False}
    return result


def collect(run=subprocess.run, inspect=process_metadata):
    deadline = time.monotonic() + 20
    report = {'title': 'I_Mortal guest service metadata; not runtime acceptance',
              'unit_discovery_available': False, 'unit_discovery_proves_no_other_workers': False,
              'services': [], 'units_not_inspected': 0, 'guest_configuration_modified': False,
              'private_contents_read': False, 'production_ready': False, 'live_signing_enabled': False}
    def query(arguments):
        remaining = deadline-time.monotonic()
        if remaining <= 0:
            raise ValueError()
        result = run(['systemctl', *arguments, '--no-pager', '--no-legend'], shell=False,
                     env={'PATH': '/usr/bin:/bin', 'LANG': 'C', 'SYSTEMD_COLORS': '0'},
                     stdin=subprocess.DEVNULL, capture_output=True, timeout=min(5, remaining))
        if result.returncode or len(result.stdout) > 1048576:
            raise ValueError()
        return result.stdout.decode('utf-8', 'strict')
    try:
        names = set(discover(query(['list-unit-files', '--type=service'])))
        names.update(discover(query(['list-units', '--all', '--type=service', '--plain'])))
        if len(names) > 32:
            raise ValueError()
        report['unit_discovery_available'] = True
    except (OSError, ValueError, subprocess.SubprocessError, UnicodeError):
        report['error'] = 'PUBLIC_UNIT_INVENTORY_UNAVAILABLE'
        return report
    for name in sorted(names):
        if time.monotonic() >= deadline:
            report['units_not_inspected'] += 1
            continue
        row = {'unit': name, 'available': False, 'approved_worker_identity_verified': False}
        try:
            text = query(['show', name, '--property=ActiveState,SubState,LoadState,MainPID'])
            values = {}
            for line in text.splitlines():
                key, separator, value = line.partition('=')
                if not separator or key not in {'ActiveState', 'SubState', 'LoadState', 'MainPID'} or key in values:
                    raise ValueError()
                values[key] = value
            if set(values) != {'ActiveState', 'SubState', 'LoadState', 'MainPID'}:
                raise ValueError()
            if any(re.fullmatch(r'[a-z-]{1,40}', values[key]) is None for key in ('ActiveState', 'SubState', 'LoadState')):
                raise ValueError()
            if re.fullmatch(r'[0-9]{1,10}', values['MainPID']) is None:
                raise ValueError()
            pid = int(values['MainPID'])
            if pid > 2147483647:
                raise ValueError()
            row.update(available=True, active=values['ActiveState'], substate=values['SubState'],
                       load=values['LoadState'], main_pid=pid,
                       process=inspect(pid) if pid else {'available': False, 'no_main_process': True})
        except (OSError, ValueError, subprocess.SubprocessError, UnicodeError):
            row['error'] = 'PUBLIC_UNIT_STATE_UNAVAILABLE'
        report['services'].append(row)
    return report


if __name__ == '__main__':
    if os.name != 'posix' or not Path('/proc/1').is_dir() or os.geteuid() == 0:
        raise SystemExit('NONROOT_LINUX_GUEST_SESSION_REQUIRED')
    print(json.dumps(collect(), indent=2))
