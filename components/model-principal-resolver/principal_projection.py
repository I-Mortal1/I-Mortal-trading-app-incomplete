"""Trusted host projection preparation; no key bytes, transport or enrollment.

The sign_receipt port is an independently enrolled protected signer for this
projection role. Native verification and current directory approval remain
mandatory; returning these public bytes cannot admit a caller on its own.
"""
import hashlib
import re
import uuid
from imortal_custody.common import CustodyDenied
from imortal_model_principal import ProtectedModelPrincipalResolver

DOMAIN=b'I-MORTAL:MODEL-PRINCIPAL:V1\0'


def projection_challenge(native_claim, public_identity):
    if type(native_claim) is not bytes or len(native_claim)!=352:raise ValueError()
    if type(public_identity) is not bytes or len(public_identity)!=1112:raise ValueError()
    return dict(action=2,engine_binding=native_claim[80:112],nonce=native_claim[16:48],
        request_digest=hashlib.sha256(DOMAIN+native_claim+public_identity).digest(),
        started_at=int.from_bytes(native_claim[:8],'big'))


def issue_projection(*, native_claim, resolver, sign_receipt, authorize, clock):
    try:
        if (type(resolver) is not ProtectedModelPrincipalResolver or type(native_claim) is not bytes
                or len(native_claim)!=352 or not all(callable(v) for v in (sign_receipt,authorize,clock))):raise ValueError()
        started=int.from_bytes(native_claim[:8],'big'); message_started=int.from_bytes(native_claim[8:16],'big')
        if (max(started,message_started)>(2**53-1)//1000-15 or native_claim[16:48]==native_claim[256:288]
                or native_claim[288:320]==native_claim[320:352]
                or any(not any(native_claim[a:b]) for a,b in [(16,48),(48,80),(80,112),(112,144),
                   (144,176),(176,208),(208,240),(240,256),(256,288),(288,320),(320,352)])):raise ValueError()
        observed=-1
        def current():
            nonlocal observed
            if authorize() is not True:raise ValueError()
            now=clock()
            if type(now) is not int or not max(started,message_started,observed)<=now<min(started+15,message_started+15):raise ValueError()
            observed=now;return True
        current()
        claim=dict(protocol='imortal-model-principal-claim-v1',account_digest=native_claim[144:176].hex(),
            session_digest=native_claim[176:208].hex(),frame_sha256=native_claim[208:240].hex(),
            request_id=str(uuid.UUID(bytes=native_claim[240:256])))
        identity=resolver.resolve(claim,authorize=current);current()
        issued=observed;expires=min(started+15,message_started+15)
        public=bytearray(1112);public[:8]=b'IMLR0001';public[8:12]=(3).to_bytes(4,'big');public[12:16]=(1).to_bytes(4,'big');public[16:20]=(1).to_bytes(4,'big')
        public[24:32]=(expires*1000).to_bytes(8,'big');public[32:64]=native_claim[208:240];public[64:80]=native_claim[240:256]
        for i,k in enumerate(('accountId','agentId','ownerDeviceId','sessionId')):
            value=identity[k]
            if type(value) is not str or not re.fullmatch(r'[-A-Za-z0-9_:.]{1,160}',value):raise ValueError()
            raw=value.encode('ascii');offset=80+i*258;public[offset:offset+2]=len(raw).to_bytes(2,'big');public[offset+2:offset+2+len(raw)]=raw
        public=bytes(public);challenge=projection_challenge(native_claim,public)
        # Port returns ONLY a fixed native registry receipt, never a key or a
        # signing handle. Exact challenge/time fields are checked before export.
        receipt=sign_receipt(dict(challenge),issued,expires,current)
        if type(receipt) is not bytes or len(receipt)!=184:raise ValueError()
        expected=(2).to_bytes(4,'big')+(1).to_bytes(4,'big')+challenge['engine_binding']+challenge['nonce']+challenge['request_digest']+issued.to_bytes(8,'big')+expires.to_bytes(8,'big')
        if receipt[:120]!=expected or not any(receipt[120:]):raise ValueError()
        current()
        if resolver.resolve(claim,authorize=current)!=identity:raise ValueError()
        current();return public+receipt
    except Exception:raise CustodyDenied('MODEL_PRINCIPAL_PROJECTION_DENIED') from None
