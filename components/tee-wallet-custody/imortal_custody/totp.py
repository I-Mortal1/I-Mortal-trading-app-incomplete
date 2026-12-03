"""RFC 6238/4226 verification primitive for protected authentication composition.

Not enabled in the development login/UI. Factor enrollment, encrypted secret
storage, current root/device identity and recovery must be composed separately.
The MAC provider holds a dedicated TOTP secret, never a wallet signing key.
"""
import hmac
from .common import CustodyDenied,hex_digest,digest

class TotpVerifier:
    def __init__(self,*,mac_provider=None,attempt_authority=None,replay_guard=None,clock=None,digits=6):
        if type(digits)is not int or digits not in (6,8):raise CustodyDenied('INVALID_TOTP_PROFILE')
        self.mac=mac_provider;self.attempts=attempt_authority;self.replay=replay_guard;self.clock=clock;self.digits=digits
    def verify(self,factor_ref,code):
        try:
            hex_digest(factor_ref)
            if any(x is None for x in (self.mac,self.attempts,self.replay,self.clock)):raise ValueError()
            now=self.clock()
            if type(now)is not int or not 0<=now<2**63:raise ValueError()
            # Durable attempt reservation is mandatory BEFORE secret operations,
            # even for invalid codes. Provider must enforce per-factor AND global
            # limits, revocation and trusted-time rollback checks atomically.
            if self.attempts.reserve(factor_ref,now) is not True:raise ValueError()
            if not isinstance(code,str) or len(code)!=self.digits or not code.isascii() or not code.isdecimal():raise ValueError()
            matches=[]
            for counter in range(max(0,now//30-1),now//30+2):
                value=self.mac.hmac_sha1(factor_ref,counter.to_bytes(8,'big'))
                if not isinstance(value,bytes) or len(value)!=20:raise ValueError()
                offset=value[-1]&15
                number=(int.from_bytes(value[offset:offset+4],'big')&0x7fffffff)%(10**self.digits)
                if hmac.compare_digest(str(number).zfill(self.digits),code):matches.append(counter)
            after=self.clock()
            if type(after)is not int or not now<=after<=now+5 or not matches or abs(max(matches)-after//30)>1 or self.attempts.is_current(factor_ref,after)is not True:raise ValueError()
            if self.replay.consume(factor_ref,max(matches),after) is not True:raise ValueError()
            final=self.clock()
            if type(final)is not int or not after<=final<=now+5 or self.attempts.is_current(factor_ref,final)is not True:raise ValueError()
            return True
        except Exception:raise CustodyDenied('SECOND_FACTOR_DENIED_OR_UNCERTAIN') from None

class JournalTotpReplayGuard:
    """Dedicated independently anchored journal; uncertain counters stay burned."""
    def __init__(self,journal):self.journal=journal
    def consume(self,factor_ref,counter,now):
        try:
            request=digest({'protocol':'imortal-totp-consumption-v1','factor_ref':hex_digest(factor_ref),'counter':counter})
            row=self.journal.issue(request,now=now,ttl=30)
            self.journal.consume(row['request_id'],request,now=now)
            self.journal.finish(row['request_id'],signature_digest=request)
            return True
        except Exception:raise CustodyDenied('SECOND_FACTOR_REPLAY_OR_UNCERTAIN') from None

class JournalTotpAttemptAuthority:
    """Local policy limiter; current factor enrollment/revocation stays separate.

    Compose it WITH the authoritative factor/session policy, not instead of it.
    Use a dedicated independently anchored authentication journal.
    """
    def __init__(self,*,journal,is_current):self.journal=journal;self.current=is_current
    def is_current(self,factor_ref,now):return self.current(factor_ref,now) is True
    def reserve(self,factor_ref,now):
        if not self.is_current(factor_ref,now):raise CustodyDenied('SECOND_FACTOR_NOT_CURRENT')
        return self.journal.reserve_authentication_attempt(factor_ref,now=now)
