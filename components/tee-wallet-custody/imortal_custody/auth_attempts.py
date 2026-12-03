"""Bounded anchored abuse accounting; not an ingress/IP limiter or HA backend."""
from .common import CustodyDenied, digest, hex_digest, snapshot_public_json
from types import MethodType


class ProtectedAuthAttempts:
    def __init__(self, *, journal, namespace, actions, window_seconds,
                 account_limit, device_limit, clock):
        if (type(namespace) is not str or namespace not in {'password', 'email'} or type(actions) is not frozenset
                or not actions or any(type(a) is not str or not a or len(a)>32 for a in actions)
                or any(type(v) is not int for v in (window_seconds,account_limit,device_limit))
                or not 1<=window_seconds<=86400 or not 1<=device_limit<=account_limit<=1000 or not callable(clock)):
            raise CustodyDenied('INVALID_AUTH_ATTEMPT_POLICY')
        self.journal,self.clock=journal,clock
        self.namespace,self.actions=namespace,actions
        self.window,self.account_limit,self.device_limit=window_seconds,account_limit,device_limit
        self.policy=digest({'protocol':'imortal-auth-attempt-policy-v1','namespace':namespace,
            'actions':sorted(actions),'window':window_seconds,'account_limit':account_limit,'device_limit':device_limit})
        self._pins=(journal,clock,namespace,actions,window_seconds,account_limit,device_limit,self.policy)
        self._methods=(getattr(journal,'_append',None),getattr(journal,'current',None))
        if not all(callable(method)for method in self._methods):raise CustodyDenied('INVALID_AUTH_ATTEMPT_POLICY')

    def reserve(self, *, subject, action, intent_ref, now, authorize):
        # Called only after exact root consumption, before expensive/secret work.
        # One namespace aggregates every configured action, not a fresh budget per action.
        try:
            expected=None
            pins=self._pins
            methods=self._methods
            def profile():
                if (type(pins)is not tuple or len(pins)!=8 or self._pins is not pins
                    or any(a is not b for a,b in zip((self.journal,self.clock,self.namespace,self.actions,
                        self.window,self.account_limit,self.device_limit,self.policy),pins))):raise ValueError()
                def same(actual,pinned):
                    return actual is pinned or (type(actual)is MethodType and type(pinned)is MethodType
                        and actual.__self__ is pinned.__self__ and actual.__func__ is pinned.__func__)
                if (type(methods)is not tuple or len(methods)!=2 or self._methods is not methods
                    or not all(same(a,b)for a,b in zip((self.journal._append,self.journal.current),methods))):raise ValueError()
            profile();journal,clock=pins[:2]
            append,read=methods
            subject,action,intent_ref=snapshot_public_json([subject,action,intent_ref])
            if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:
                raise ValueError()
            for value in subject.values():hex_digest(value)
            hex_digest(intent_ref)
            if type(action) is not str or action not in self.actions or type(now) is not int or not 0<=now<2**63-self.window:
                raise ValueError()
            def current():
                nonlocal now
                profile()
                acknowledgement=authorize()
                profile()
                if acknowledgement is not None and type(acknowledgement)is not int:raise ValueError()
                value=clock()
                profile()
                if type(value) is not int or not now<=value<2**63-self.window:raise ValueError()
                now=value
            current()
            slot=digest({'protocol':'imortal-auth-attempt-account-v1','namespace':self.namespace,
                         'account_ref':subject['account_ref']})
            def make(state):
                nonlocal expected
                state=snapshot_public_json(state)
                if type(state)is not dict:raise ValueError()
                current()
                # Dedicated policy epoch; changing limits requires reviewed migration,
                # never a silent reset. A stream-wide watermark prevents time rollback.
                for row_slot,row in state.items():
                    if (type(row)is not dict or set(row)!={'request_id','state','policy_digest','updated_at','entries'}
                        or row['state']!='auth-attempts' or row['policy_digest']!=self.policy
                        or type(row['updated_at'])is not int or not 0<=row['updated_at']<=now
                        or row_slot!=row['request_id'] or type(row['entries'])is not list
                        or not 1<=len(row['entries'])<=self.account_limit):raise ValueError()
                    hex_digest(row_slot)
                    seen=set();previous_at=0
                    for entry in row['entries']:
                        if (type(entry)is not dict or set(entry)!={'at','device_ref','intent_ref'}
                            or type(entry['at'])is not int or not previous_at<=entry['at']<=row['updated_at']):raise ValueError()
                        hex_digest(entry['device_ref']);hex_digest(entry['intent_ref'])
                        if entry['intent_ref']in seen:raise ValueError()
                        seen.add(entry['intent_ref']);previous_at=entry['at']
                old=state.get(slot)
                entries=old['entries'] if old else []
                if any(e['intent_ref']==intent_ref for e in entries):raise ValueError()
                active=[e for e in entries if e['at']>now-self.window]
                if (len(active)>=self.account_limit
                        or sum(e['device_ref']==subject['device_ref'] for e in active)>=self.device_limit):
                    raise CustodyDenied('AUTH_ATTEMPT_LIMIT_REACHED')
                active.append({'at':now,'device_ref':subject['device_ref'],'intent_ref':intent_ref})
                current()
                row={'request_id':slot,'state':'auth-attempts','policy_digest':self.policy,
                        'updated_at':now,'entries':active}
                expected=snapshot_public_json(row)
                return row
            event=snapshot_public_json(append(make))
            current()
            if expected is None or event!=expected:raise ValueError()
            if snapshot_public_json(read(slot))!=expected:raise ValueError()
            current()
            return True
        except Exception:
            raise CustodyDenied('AUTH_ATTEMPT_DENIED_OR_UNCERTAIN') from None
