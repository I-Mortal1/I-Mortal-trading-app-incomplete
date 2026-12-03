"""Unsafe fixture settings must fail before any SQL connection is attempted."""
import os
from pathlib import Path
import tempfile
from types import ModuleType
import unittest
from unittest.mock import Mock, patch
import test_auth_postgres_integration as integration

class Tests(unittest.TestCase):
    def test_remote_override_and_missing_ack_denied_before_connect(self):
        cases=[{}, {'IMORTAL_DISPOSABLE_DATABASE':'yes','PGHOST':'remote.invalid'},
               {'IMORTAL_DISPOSABLE_DATABASE':'yes','PGHOST':'/tmp','PGHOSTADDR':'127.0.0.1'},
               {'IMORTAL_DISPOSABLE_DATABASE':'yes','PGSERVICE':'unexpected'}]
        for values in cases:
            # Guard rejection precedes the optional driver import. Do not make
            # this offline safety check depend on an installed database client.
            driver=ModuleType('psycopg');driver.connect=Mock()
            with self.subTest(values=values),patch.dict(os.environ,values,clear=True),patch.dict('sys.modules',{'psycopg':driver}):
                with self.assertRaises((ValueError,OSError)):integration.Integration.setUpClass()
                driver.connect.assert_not_called()

    def test_private_socket_options_are_explicit(self):
        import socket
        with tempfile.TemporaryDirectory(prefix='imortal-adapter-guard-',dir='/tmp') as name:
            path=Path(name);path.chmod(0o700)
            with socket.socket(socket.AF_UNIX) as endpoint:
                endpoint.bind(str(path/'.s.PGSQL.55441'))
                values=dict(IMORTAL_DISPOSABLE_DATABASE='yes',PGHOST=name,PGPORT='55441',PGUSER='fixture',PGDATABASE='fixture')
                result=integration.fixture_connection_options(values)
                self.assertEqual(result,dict(host=name,port=55441,user='fixture',dbname='fixture',passfile='/dev/null',connect_timeout=5,options='',autocommit=True))

if __name__=='__main__':unittest.main()
