"""Narrow explicit email syntax profile and ephemeral email/code input handles."""
import re
import unicodedata
import idna
from .common import CustodyDenied
from .password_inputs import ProtectedPasswordInputs

LOCAL = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*\Z")


def normalize_email(value):
    # Initial reviewed profile: ASCII dot-atom local part + strict IDNA2008 DNS
    # domain. Quoted local parts, SMTPUTF8 and address literals are unsupported.
    try:
        if type(value) is not str or len(value) > 1024 or any(unicodedata.category(c).startswith('C') for c in value):
            raise ValueError()
        value = value.strip()
        if value.count('@') != 1 or any(c.isspace() for c in value): raise ValueError()
        local, domain = value.split('@')
        if not LOCAL.fullmatch(local) or len(local.encode('ascii')) > 64 or domain.endswith('.'):
            raise ValueError()
        domain = idna.encode(unicodedata.normalize('NFC',domain.lower()), uts46=False, std3_rules=True).decode('ascii')
        if len(domain) > 253 or '.' not in domain: raise ValueError()
        result = local + '@' + domain
        if len(result.encode('ascii')) > 254: raise ValueError()
        return result
    except Exception:
        raise CustodyDenied('INVALID_EMAIL_IDENTITY') from None


class ProtectedEmailInputs(ProtectedPasswordInputs):
    @staticmethod
    def _validate_payload(action, payload):
        if type(action) is not str or type(payload) is not dict or any(type(key) is not str for key in payload):
            raise CustodyDenied('INVALID_EMAIL_INPUT')
        keys = {'email'} if action == 'register' else {'code'} if action == 'verify' else set()
        if action not in {'register', 'resend', 'verify'} or type(payload) is not dict or set(payload) != keys:
            raise CustodyDenied('INVALID_EMAIL_INPUT')
        if action == 'register' and (type(payload['email']) not in (bytes, bytearray) or not 1 <= len(payload['email']) <= 2048):
            raise CustodyDenied('INVALID_EMAIL_INPUT')
        if action == 'verify' and (type(payload['code']) not in (bytes, bytearray) or len(payload['code']) > 128):
            raise CustodyDenied('INVALID_EMAIL_INPUT')
