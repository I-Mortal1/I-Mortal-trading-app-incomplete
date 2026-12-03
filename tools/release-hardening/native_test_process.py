"""Private-permission synthetic .NET test launch; no production activation."""
import os
import subprocess

SUITES=frozenset(('IMortal.NativeSessionStorage.Tests',
                 'IMortal.NativeDeviceSession.Tests','IMortal.AccountAuthentication.Tests'))


def run_suite(candidate,suite,log,*,run=subprocess.run):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    if os.name!='posix':raise ValueError('LINUX_SYNTHETIC_TEST_HOST_REQUIRED')
    if suite not in SUITES:raise ValueError('REVIEWED_SYNTHETIC_SUITE_REQUIRED')
    # Apply in the child, without changing process-global umask in a parallel
    # operator runner. Candidate closure must be verified by the caller first.
    return run(['dotnet',str(candidate/(suite+'.dll'))],cwd=candidate,
               stdout=log,stderr=subprocess.STDOUT,check=False,timeout=180,umask=0o077)
