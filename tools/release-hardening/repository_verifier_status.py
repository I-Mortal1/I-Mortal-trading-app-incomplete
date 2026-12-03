"""I_Mortal unselected public gpgv status decoding, never trust or permission.

Narrow single-signature OpenPGP-v4 profile only. Fabricated caller bytes can
produce the same observation; admitted verifier ownership and complete capture
must independently establish origin. No signature verification or trust lookup.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import re


@dataclass(frozen=True)
class UntrustedSignatureStatement:
    signing_fingerprint: str
    primary_fingerprint: str
    created_at: int
    expires_at: int
    public_key_algorithm: int
    hash_algorithm: int
    signature_class: str
    transcript_sha256: str


def _deny():
    raise ValueError('REPOSITORY_STATUS_DECODE_DENIED')


def _fingerprint(value):
    if re.fullmatch(r'(?:[0-9A-F]{40}|[0-9A-F]{64})', value) is None:
        _deny()
    return value


def _integer(value, maximum):
    if re.fullmatch(r'0|[1-9][0-9]{0,11}', value) is None or int(value) > maximum:
        _deny()
    return int(value)


def decode_untrusted_signature_statement(raw):
    """Decode a bounded complete transcript; do not accept its claims as proof.

    Unknown/mixed/failure/expiry/revocation statuses and multiple signatures
    deny this narrow profile. Other verifier versions and multiple signatures
    need independent compatibility review; there is no permissive fallback.
    SIG_ID is neither a unique replay authority nor a trusted freshness source.
    """
    if type(raw) is not bytes or not 1 <= len(raw) <= 32768 or not raw.endswith(b'\n'):
        _deny()
    try:
        text = raw.decode('ascii', 'strict')
        if any(ord(c) < 32 and c != '\n' or ord(c) == 127 for c in text):
            _deny()
        lines = text.splitlines()
        if not 3 <= len(lines) <= 64 or any(not 1 <= len(line) <= 2048 for line in lines):
            _deny()
        values = {}
        considered = []
        positions = {}
        for index, line in enumerate(lines):
            if not line.startswith('[GNUPG:] '):
                _deny()
            name, space, body = line[9:].partition(' ')
            if name == 'KEY_CONSIDERED':
                parts = body.split(' ')
                if not space or len(parts) != 2 or parts[1] not in ('0', '1', '2', '3') or len(considered) >= 8:
                    _deny()
                considered.append(_fingerprint(parts[0]))
                continue
            if name not in ('NEWSIG', 'GOODSIG', 'VALIDSIG', 'SIG_ID', 'PLAINTEXT') or name in values:
                _deny()
            values[name] = body
            positions[name] = index
        if (not {'NEWSIG', 'GOODSIG', 'VALIDSIG'} <= values.keys()
                or not (positions['NEWSIG'] == 0
                        or positions['NEWSIG'] == 1 and positions.get('PLAINTEXT') == 0)
                or values['NEWSIG']
                or positions['GOODSIG'] >= positions['VALIDSIG']):
            _deny()
        fields = values['VALIDSIG'].split(' ')
        if len(fields) != 10 or fields[4:6] != ['4', '0'] or fields[8] not in ('00', '01'):
            _deny()
        signing, primary = _fingerprint(fields[0]), _fingerprint(fields[9])
        created = _integer(fields[2], 253402300799)
        expires = _integer(fields[3], 253402300799)
        if expires and expires <= created:
            _deny()
        if datetime.fromtimestamp(created, timezone.utc).strftime('%Y-%m-%d') != fields[1]:
            _deny()
        public_algorithm, hash_algorithm = _integer(fields[6], 255), _integer(fields[7], 255)
        if public_algorithm == 0 or hash_algorithm == 0:
            _deny()
        keyid, separator, identity = values['GOODSIG'].partition(' ')
        if (not separator or not identity or re.fullmatch(r'(?:[0-9A-F]{16}|[0-9A-F]{40}|[0-9A-F]{64})', keyid) is None
                or not signing.endswith(keyid) or any(fpr not in (signing, primary) for fpr in considered)):
            _deny()
        if 'SIG_ID' in values:
            sig_id = values['SIG_ID'].split(' ')
            if (len(sig_id) != 3 or re.fullmatch(r'[A-Za-z0-9+/=]{1,128}', sig_id[0]) is None
                    or sig_id[1] != fields[1] or sig_id[2] != fields[2]):
                _deny()
        if 'PLAINTEXT' in values:
            plain = values['PLAINTEXT'].split(' ', 2)
            if (len(plain) < 2 or re.fullmatch(r'[0-9A-Fa-f]{2}', plain[0]) is None):
                _deny()
            _integer(plain[1], 253402300799)
        return UntrustedSignatureStatement(signing, primary, created, expires,
                                           public_algorithm, hash_algorithm, fields[8],
                                           hashlib.sha256(raw).hexdigest())
    except (ValueError, TypeError, UnicodeError, OverflowError, OSError):
        _deny()
