"""Pinned public-data encoder. No shell and no private key/credential input."""
import hashlib
import subprocess
from pathlib import Path
from .common import CustodyDenied,canonical,strict_json

class PinnedPermitEncoder:
    def __init__(self,*,node_path,node_sha256,script_path,script_sha256,timeout_seconds=10):
        if type(timeout_seconds)is not int or not 1<=timeout_seconds<=30:
            raise CustodyDenied('INVALID_ENCODER_TIMEOUT')
        self.timeout=timeout_seconds
        self.node=self._pin(node_path,node_sha256)
        self.script=self._pin(script_path,script_sha256)
        self.node_hash=node_sha256;self.script_hash=script_sha256

    @staticmethod
    def _pin(path,expected):
        p=Path(path)
        if not p.is_absolute() or p.resolve()!=p or not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest()!=expected:
            raise CustodyDenied('UNVERIFIED_PERMIT_ENCODER')
        return str(p)

    def _run(self,payload):
        self._pin(self.node,self.node_hash);self._pin(self.script,self.script_hash)
        try:
            result=subprocess.run([self.node,self.script],input=canonical(payload),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=self.timeout,check=True,env={'PATH':'/usr/bin:/bin','LANG':'C'},close_fds=True)
            if len(result.stdout)>300000:
                raise CustodyDenied('INVALID_ENCODER_OUTPUT')
            return strict_json(result.stdout)
        except Exception:
            raise CustodyDenied('PERMIT_ENCODING_FAILED') from None

    def digest(self,permit):
        result=self._run({'operation':'digest','permit':permit})
        try:
            value=bytes.fromhex(result['digest'].removeprefix('0x'))
            if len(value)!=32:raise ValueError()
            return value
        except Exception:
            raise CustodyDenied('INVALID_ENCODER_OUTPUT') from None

    def encode_execution(self,permit,signature_rs,public_key):
        # Public SEC1 point and signature only. Returned call is unsigned and
        # must still pass the native exact-envelope/RPC/broadcast policy.
        return self._run({'operation':'encode','permit':permit,'signature':'0x'+signature_rs.hex(),'public_key':'0x'+public_key.hex()})
