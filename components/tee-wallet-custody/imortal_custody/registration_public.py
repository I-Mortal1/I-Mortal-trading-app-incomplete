"""Bounded public registration evidence only; no key-material transport.

Defense in depth, not a detector for arbitrary steganographic/encoded secrets.
Each real platform adapter must additionally enforce its exact evidence schema.
"""
import re
from .common import CustodyDenied, canonical

_FORBIDDEN = frozenset({
    'privatekey','ownerprivatekey','walletprivatekey','encryptedprivatekey',
    'encryptedownerkey','encryptedwalletkey','encryptedkey','wrappedkey',
    'wrappedprivatekey','sealedkey','sealedprivatekey','keyblob','privatekeyblob',
    'encryptedkeyblob','wrappedkeyblob','keymaterial','privatekeymaterial',
    'keyciphertext','keybackup','keyexport','secretkey','signingkey','signingsecret',
    'seed','encryptedseed','wrappedseed','seedphrase','recoveryphrase','mnemonic',
    'password','newpassword','apisecret','apikey','refreshtoken','accesstoken',
    'sessiontoken','bearertoken','kek','dek','pkcs8','pfx','p12','jwk','d','dp','dq','qi',
})
_PRIVATE_POLICY_SUFFIX = re.compile(
    r'(?:policy|policies|policybundle|policyrules|policydecisiontrace|policycontent|'
    r'policycontents|policybody|policydocument|policyartifact|policyfile|policysource|'
    r'policyconfig|policysnapshot)$')


def public_registration_evidence(value):
    """Validate before deepcopy/provider calls; do not return input in errors."""
    remaining=[2048]
    def check(item,depth):
        remaining[0]-=1
        if remaining[0]<0 or depth>12:raise ValueError()
        if type(item) is dict:
            if len(item)>128:raise ValueError()
            for key,child in item.items():
                if type(key) is not str or not 1<=len(key)<=128 or not key.isascii():raise ValueError()
                normalized=re.sub('[^a-z0-9]','',key.lower())
                if _PRIVATE_POLICY_SUFFIX.search(normalized):raise ValueError()
                if ('key' in normalized and any(role in normalized for role in ('device','owner','registration'))
                        and any(kind in normalized for kind in ('encrypted','wrapped','sealed','blob','backup','ciphertext','share','export'))):
                    raise ValueError()
                if normalized in _FORBIDDEN or any(word in normalized for word in
                        ('privatekey','keyblob','keymaterial','encryptedkey','wrappedkey','seedphrase','mnemonic')):
                    raise ValueError()
                check(child,depth+1)
        elif type(item) is list:
            if len(item)>256:raise ValueError()
            for child in item:check(child,depth+1)
        elif type(item) is str:
            if len(item)>32768 or any(marker in item.upper() for marker in
                    ('PRIVATE KEY-----','BEGIN ENCRYPTED PRIVATE KEY','BEGIN PGP PRIVATE KEY','BEGIN OPENSSH PRIVATE KEY')):
                raise ValueError()
        elif item is None or type(item) is bool:pass
        elif type(item) is int:
            if not -(2**63)<=item<2**64:raise ValueError()
        else:raise ValueError()
    try:
        if type(value) is not dict:raise ValueError()
        check(value,0)
        if len(canonical(value))>32768:raise ValueError()
    except Exception:
        raise CustodyDenied('PUBLIC_REGISTRATION_EVIDENCE_REQUIRED') from None
