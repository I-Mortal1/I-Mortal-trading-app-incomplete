#!/usr/bin/env python3
"""Private disposable PostgreSQL transaction checks; never connects to Cloud SQL."""
import concurrent.futures
import ctypes.util
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
PG=Path('/tmp/imortal-postgres-tools/root')
BIN=PG/'usr/lib/postgresql/18/bin'

def main():
    report=Path(sys.argv[1]).absolute()
    if report.exists() or report.resolve()!=report or not report.is_relative_to(ROOT/'artifacts'):
        raise SystemExit('FRESH_WORKSPACE_ARTIFACT_REPORT_REQUIRED')
    migration=ROOT/'deployment/registration-core/native-challenges/001-challenges.sql'
    raw=migration.read_bytes();script=Path(__file__).read_bytes()
    work=Path(tempfile.mkdtemp(prefix='imortal-native-challenge-sql-',dir='/tmp'));socket=work/'socket';socket.mkdir(mode=0o700)
    cluster=work/'cluster';started=False;checks=[]
    env=dict(PATH='/usr/bin:/bin',LANG='C',LD_LIBRARY_PATH=str(PG/'usr/lib/x86_64-linux-gnu'))
    def run(command,**kw):return subprocess.run(list(map(str,command)),env=env,check=True,timeout=60,**kw)
    def passed(name):checks.append(name)
    try:
        with (work/'setup.log').open('w') as log:
            run([BIN/'initdb','-D',cluster,'-L',PG/'usr/share/postgresql/18','--auth-local=trust','--auth-host=reject','--no-locale','--encoding=UTF8','--wal-segsize=1','-U','fixture_admin'],stdout=log,stderr=log)
            started=True
            run([BIN/'pg_ctl','-D',cluster,'-l',work/'postgres.log','-o',f"-k {socket} -c listen_addresses='' -c unix_socket_permissions=0700 -p 55457",'-w','start'],stdout=log,stderr=log)
        original=ctypes.util.find_library
        ctypes.util.find_library=lambda name:str(PG/'usr/lib/x86_64-linux-gnu/libpq.so.5') if name=='pq' else original(name)
        sys.path.extend(['/tmp/imortal-auth-adapter-venv/lib/python3.13/site-packages','/usr/lib/python3/dist-packages'])
        os.environ['PSYCOPG_IMPL']='python'
        import psycopg
        def connect(user='fixture_app'):
            return psycopg.connect(host=str(socket),port=55457,user=user,dbname='postgres',autocommit=True,connect_timeout=5,
                options='-c statement_timeout=5000 -c lock_timeout=4000 -c idle_in_transaction_session_timeout=5000')
        with connect('fixture_admin') as admin:
            try:admin.execute(raw.decode())
            except psycopg.Error:admin.execute('ROLLBACK')
            else:raise AssertionError('admin migration accepted')
            assert admin.execute("SELECT to_regnamespace('imortal_native_challenges')").fetchone()[0] is None;passed('admin-owner-rejected-atomically')
            admin.execute('CREATE ROLE fixture_owner NOLOGIN; CREATE ROLE fixture_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION; CREATE ROLE fixture_outsider LOGIN; GRANT CREATE ON DATABASE postgres TO fixture_owner;')
            admin.execute('SET ROLE fixture_owner');admin.execute(raw.decode());admin.execute('RESET ROLE')
            admin.execute('GRANT USAGE ON SCHEMA imortal_native_challenges TO fixture_app; GRANT EXECUTE ON FUNCTION imortal_native_challenges.reserve(text,bytea,bytea,bigint,bytea),imortal_native_challenges.consume(text),imortal_native_challenges.abandon(text) TO fixture_app;')
            passed('dedicated-owner-migration-and-runtime-grants')
            def reset(cap=500):
                admin.execute('TRUNCATE imortal_native_challenges.pending');admin.execute('UPDATE imortal_native_challenges.limits SET maximum_pending=%s',(cap,))
            def now():return admin.execute('SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint').fetchone()[0]
            def reserve(identity=None,account=None,credential=None,expires=None,blob=None):
                with connect() as c:return c.execute('SELECT imortal_native_challenges.reserve(%s,%s,%s,%s,%s)',
                    (identity or secrets.token_urlsafe(32),account or b'a'*32,credential or b'b'*32,expires or now()+59000,blob or secrets.token_bytes(64))).fetchone()[0]
            def consume(identity):
                with connect() as c:return c.execute('SELECT imortal_native_challenges.consume(%s)',(identity,)).fetchone()[0]
            reset();expiry=now()+59000
            with connect() as c:
                c.execute('BEGIN ISOLATION LEVEL REPEATABLE READ')
                assert c.execute('SELECT imortal_native_challenges.reserve(%s,%s,%s,%s,%s)',(secrets.token_urlsafe(32),b'a'*32,b'b'*32,expiry,b'c'*64)).fetchone()[0] is False
                c.execute('ROLLBACK')
            passed('unsupported-isolation-refused-before-admission')
            def concurrent_reserve(_):
                with connect() as c:return c.execute('SELECT imortal_native_challenges.reserve(%s,%s,%s,%s,%s)',(secrets.token_urlsafe(32),b'a'*32,b'b'*32,expiry,b'c'*64)).fetchone()[0]
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:results=list(pool.map(concurrent_reserve,range(10)))
            assert results.count(True)==3 and admin.execute('SELECT count(*) FROM imortal_native_challenges.pending').fetchone()[0]==3;passed('ten-concurrent-reservations-enforce-three-credential-slots')
            identity=admin.execute('SELECT challenge_id FROM imortal_native_challenges.pending LIMIT 1').fetchone()[0]
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:results=list(pool.map(consume,[identity]*10))
            assert sum(x is not None for x in results)==1;passed('ten-concurrent-completions-exactly-one-row')
            reset();identity=secrets.token_urlsafe(32);blob=secrets.token_bytes(64)
            assert reserve(identity,blob=blob) and not reserve(identity,blob=b'z'*64) and bytes(consume(identity))==blob;passed('duplicate-cannot-replace-original-record')
            reset()
            accepted=[reserve(credential=bytes([i])*32) for i in range(15)]
            assert accepted.count(True)==12;passed('account-limit-survives-credential-rotation')
            reset(4)
            accepted=[reserve(account=bytes([i])*32,credential=bytes([i])*32) for i in range(8)]
            assert accepted.count(True)==4;passed('global-limit-across-accounts')
            reset();identity=secrets.token_urlsafe(32);assert reserve(identity)
            admin.execute('UPDATE imortal_native_challenges.pending SET expires_ms=1')
            assert reserve() and consume(identity) is None;passed('expired-reservations-reclaimed')
            reset();identity=secrets.token_urlsafe(32);assert reserve(identity)
            with connect() as c:assert c.execute('SELECT imortal_native_challenges.abandon(%s)',(identity,)).fetchone()[0]
            assert consume(identity) is None;passed('abandon-removes-reservation')
            for name,query in [('table-read-denied','SELECT * FROM imortal_native_challenges.pending'),('limits-change-denied','UPDATE imortal_native_challenges.limits SET maximum_pending=1000'),('direct-insert-denied',"INSERT INTO imortal_native_challenges.pending VALUES('bad',NULL,NULL,1,NULL)")]:
                with connect() as c:
                    try:c.execute(query)
                    except psycopg.errors.InsufficientPrivilege:passed(name)
                    else:raise AssertionError('runtime privilege bypass')
            with connect('fixture_outsider') as c:
                try:c.execute('SELECT imortal_native_challenges.consume(%s)',(secrets.token_urlsafe(32),))
                except psycopg.errors.InsufficientPrivilege:passed('public-execute-denied')
                else:raise AssertionError('public execute allowed')
            with connect() as c:
                for bad in (None,b'',b'x'*31,b'x'*33):
                    assert c.execute('SELECT imortal_native_challenges.reserve(%s,%s,%s,%s,%s)',(secrets.token_urlsafe(32),bad,b'b'*32,now()+59000,b'c'*64)).fetchone()[0] is False
                passed('invalid-opaque-account-tags-denied')
            reset(); consumed_id=secrets.token_urlsafe(32); live_id=secrets.token_urlsafe(32); durable_blob=secrets.token_bytes(64)
            assert reserve(consumed_id) and consume(consumed_id) is not None
            assert reserve(live_id,blob=durable_blob)
        with (work/'restart.log').open('w') as log:
            run([BIN/'pg_ctl','-D',cluster,'-m','fast','-w','restart'],stdout=log,stderr=log)
        assert consume(consumed_id) is None and bytes(consume(live_id))==durable_blob
        passed('restart-preserves-consumption-and-unconsumed-record')
        assert migration.read_bytes()==raw and Path(__file__).read_bytes()==script
    finally:
        stopped=False
        if started:
            result=subprocess.run([str(BIN/'pg_ctl'),'-D',str(cluster),'-m','fast','-w','stop'],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
            stopped=result.returncode==0
            if not stopped:raise RuntimeError('FIXTURE_STOP_UNCERTAIN; private files retained')
        if not started or stopped:shutil.rmtree(work)
    value=dict(scope='actual-disposable-postgres-challenge-transactions-only',checks_passed=len(checks),checks=checks,
        migration_sha256=hashlib.sha256(raw).hexdigest(),fixture_sha256=hashlib.sha256(script).hexdigest(),fixture_stopped=True,fixture_removed=True,
        production_ready=False,live_signing_enabled=False,cloud_resources_modified=False)
    with report.open('x') as f:json.dump(value,f,indent=2)
    print(json.dumps({'checks_passed':len(checks),'fixture_stopped':True,'production_ready':False}))

if __name__=='__main__':main()
