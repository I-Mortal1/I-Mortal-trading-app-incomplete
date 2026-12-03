#!/usr/bin/env python3
"""Execute the exact Cloud SQL bootstrap on a disposable private local database."""
import ctypes.util,hashlib,importlib.util,json,os,shutil,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];PG=Path('/tmp/imortal-postgres-tools/root');BIN=PG/'usr/lib/postgresql/18/bin'
def main():
    report=Path(sys.argv[1]).resolve()
    if report.exists() or not report.is_relative_to(ROOT/'artifacts'):raise ValueError('fresh artifact required')
    source=ROOT/'deployment/registration-core/native-challenges/cloud-migration.py';spec=importlib.util.spec_from_file_location('native_cloud_migration',source);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    payload=m.render();work=Path(tempfile.mkdtemp(prefix='imortal-cloud-schema-test-',dir='/tmp'));socket=work/'socket';socket.mkdir(mode=0o700);cluster=work/'cluster';started=False
    env=dict(PATH='/usr/bin:/bin',LANG='C',LD_LIBRARY_PATH=str(PG/'usr/lib/x86_64-linux-gnu'))
    def run(cmd,**kw):return subprocess.run(list(map(str,cmd)),env=env,check=True,timeout=60,**kw)
    try:
        with (work/'setup.log').open('w') as log:
            run([BIN/'initdb','-D',cluster,'-L',PG/'usr/share/postgresql/18','--auth-local=trust','--auth-host=reject','--no-locale','--encoding=UTF8','--wal-segsize=1','-U','fixture_admin'],stdout=log,stderr=log);started=True
            run([BIN/'pg_ctl','-D',cluster,'-l',work/'server.log','-o',f"-k {socket} -c listen_addresses='' -c unix_socket_permissions=0700 -p 55458",'-w','start'],stdout=log,stderr=log)
        original=ctypes.util.find_library;ctypes.util.find_library=lambda n:str(PG/'usr/lib/x86_64-linux-gnu/libpq.so.5') if n=='pq' else original(n)
        sys.path.extend(['/tmp/imortal-auth-adapter-venv/lib/python3.13/site-packages','/usr/lib/python3/dist-packages']);os.environ['PSYCOPG_IMPL']='python';import psycopg
        settings=dict(host=str(socket),port=55458,user='fixture_admin',dbname='postgres',autocommit=True,connect_timeout=5)
        with psycopg.connect(**settings) as c:
            c.execute('CREATE ROLE postgres LOGIN CREATEROLE CREATEDB NOSUPERUSER NOBYPASSRLS')
            c.execute('CREATE DATABASE imortal_native_auth OWNER postgres')
        settings['dbname']=m.DATABASE
        with psycopg.connect(**settings) as c:
            c.execute('SET ROLE postgres');c.execute(payload)
            row=c.execute(m.CATALOG).fetchone()[0];m.verify_catalog(row)
            try:c.execute(payload)
            except psycopg.Error:c.execute('ROLLBACK')
            else:raise AssertionError('collision was adopted')
            assert c.execute('SELECT count(*) FROM imortal_native_challenges.pending').fetchone()[0]==0
            c.execute('SET ROLE '+m.RUNTIME)
            try:c.execute('SELECT * FROM imortal_native_challenges.pending')
            except psycopg.errors.InsufficientPrivilege:pass
            else:raise AssertionError('runtime table access')
    finally:
        if started:
            r=subprocess.run([str(BIN/'pg_ctl'),'-D',str(cluster),'-m','fast','-w','stop'],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
            if r.returncode:raise RuntimeError('fixture stop uncertain')
        shutil.rmtree(work)
    row=dict(scope='exact-cloud-bootstrap-local-software-check',checks_passed=3,sql_sha256=hashlib.sha256(payload.encode()).hexdigest(),script_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),fixture_removed=True,production_ready=False)
    with report.open('x') as f:json.dump(row,f,indent=2)
    print(json.dumps(row))
if __name__=='__main__':main()
