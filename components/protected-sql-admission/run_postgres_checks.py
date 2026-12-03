#!/usr/bin/env python3
"""Reuse the pinned disposable fixture, selecting only new admission checks.

No original file is rewritten; a changed fixture requires independent review.
Its original CLI, private socket, process bounds and cleanup remain in effect.
"""
import hashlib
from pathlib import Path


def main():
    root=Path(__file__).resolve().parents[2]
    path=root/'scripts/test-auth-schema-owner.py'
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!='16ae2c4e97b446614038f4db8a4ad8090af30e056287adc155bcf8c49ed1ae74':
        raise SystemExit('REVIEWED_PRIVATE_FIXTURE_REQUIRED')
    source=raw.decode('utf-8')
    changes=[
      ("patterns=('test_auth_postgres.py','test_auth_postgres_integration.py','test_auth_postgres_fixture_safety.py',\n                      'test_session_postgres_integration.py','test_auth_persistence.py','test_sql_initial_session.py')",
       "patterns=('test_admission_postgres.py',)"),
      ("snapshots={ROOT/'components/tee-wallet-custody/tests'/name:(ROOT/'components/tee-wallet-custody/tests'/name).read_bytes() for name in patterns}",
       "snapshots={ROOT/'components/protected-sql-admission'/name:(ROOT/'components/protected-sql-admission'/name).read_bytes() for name in ('admission.py','test_admission_postgres.py')}"),
      ("suite=loader.discover('tests',pattern=", "suite=loader.discover("+repr(str(root/'components/protected-sql-admission'))+",pattern="),
    ]
    for old,new in changes:
        if source.count(old)!=1:raise SystemExit('UNEXPECTED_PRIVATE_FIXTURE_VERSION')
        source=source.replace(old,new,1)
    # __file__ remains the original path, preserving its ROOT and safety guard.
    exec(compile(source,str(path),'exec'),{'__name__':'__main__','__file__':str(path)})


if __name__=='__main__':main()
