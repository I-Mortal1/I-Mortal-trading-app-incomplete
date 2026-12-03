"""I_Mortal public V2 wire syntax only; never enrollment, JIT or authority.

Does not reinterpret authentication-key-record-v1 or accept hardware assertions.
No device/private keys, signing, provider, filesystem or network interface.
"""
import base64
from dataclasses import dataclass
import hashlib
import json
import re
from types import MappingProxyType
from typing import Mapping

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from .common import CustodyDenied

_FIELDS=('account','authentication_fingerprint','authority_epoch','device',
         'key_version','original_fingerprint','protocol','public_spki','role','scope','tenant')
_PREFIX=bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d03010703420004')


@dataclass(frozen=True, slots=True)
class UnverifiedAuthenticationEnrollmentCandidate:
    record: Mapping[str,str]
    kind: str = 'unverified-authentication-enrollment-candidate'


def parse_authentication_enrollment_candidate(wire):
    """Bounded canonical bytes to detached PUBLIC metadata; not a trust decision."""
    try:
        if type(wire) is not bytes or not 1<=len(wire)<=4096:raise ValueError()
        value=json.loads(wire.decode('utf-8','strict'))
        if (type(value) is not dict or set(value)!=set(_FIELDS)
            or any(type(value[k]) is not str for k in _FIELDS)
            or json.dumps(value,sort_keys=True,separators=(',',':')).encode()!=wire):raise ValueError()
        if value['protocol']!='imortal-authentication-enrollment-v2' or value['role']!='account_authentication':raise ValueError()
        for name in ('tenant','account','device','key_version'):
            if re.fullmatch(r'[A-Za-z0-9_-]{1,64}',value[name]) is None:raise ValueError()
        epoch=value['authority_epoch']
        if re.fullmatch(r'[1-9][0-9]{0,15}',epoch) is None or int(epoch)>9007199254740991:raise ValueError()
        for name in ('original_fingerprint','authentication_fingerprint'):
            if re.fullmatch(r'[a-f0-9]{64}',value[name]) is None:raise ValueError()
        if value['original_fingerprint'] in ('0' * 64, value['authentication_fingerprint']):raise ValueError()
        scope='treasury/{tenant}/{account}/account_authentication/{device}/{key_version}'.format(**value)
        if value['scope']!=scope:raise ValueError()
        encoded=value['public_spki']
        if re.fullmatch(r'[A-Za-z0-9_-]{122}',encoded) is None:raise ValueError()
        spki=base64.b64decode(encoded+'==',altchars=b'-_',validate=True)
        if (len(spki)!=91 or not spki.startswith(_PREFIX)
            or base64.urlsafe_b64encode(spki).rstrip(b'=').decode()!=encoded
            or hashlib.sha256(spki).hexdigest()!=value['authentication_fingerprint']):raise ValueError()
        key=serialization.load_der_public_key(spki)
        if (not isinstance(key,ec.EllipticCurvePublicKey) or not isinstance(key.curve,ec.SECP256R1)
            or key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=spki):raise ValueError()
        return UnverifiedAuthenticationEnrollmentCandidate(MappingProxyType(value))
    except Exception:
        raise CustodyDenied('AUTHENTICATION_ENROLLMENT_INVALID') from None
