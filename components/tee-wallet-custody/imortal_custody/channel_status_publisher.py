"""Root-authorized, two-phase status publication. No operator endpoint/bootstrap."""
from copy import deepcopy
import math
import threading
import time
from .common import CustodyDenied,digest,hex_digest
from .journal import AuthorizationJournal,GENESIS
from .registration_tee import RegistrationTeeAuthority
from .channel_status_service import _binding,status_slot
from .channel_status_provenance import ChannelStatusProofIndex


def describe_publication(*,binding,state,expected_revision,previous_digest,expires_at,
                         intent_ref,operator_digest,root_policy):
    try:
        binding=_binding(binding)
        if (type(state) is not str or state not in ('release-approved','release-revoked')
                or type(expected_revision) is not int or not 0<=expected_revision<2**63-1
                or type(expires_at) is not int or not 0<expires_at<2**63):raise ValueError()
        for value in (previous_digest,intent_ref,operator_digest,root_policy):
            if type(value) is not str:raise ValueError()
            hex_digest(value)
        return dict(protocol='imortal-channel-status-publication-v1',binding=binding,state=state,
            expected_revision=expected_revision,revision=expected_revision+1,previous_digest=previous_digest,
            expires_at=expires_at,intent_ref=intent_ref,operator_digest=operator_digest,root_policy=root_policy)
    except Exception:raise CustodyDenied('EXACT_CHANNEL_STATUS_PUBLICATION_REQUIRED') from None


def _revision(state):
    revision=0;seen=set()
    for slot,event in state.items():
        fields={'request_id','state','binding','revision','expires_at'}
        if (type(event) is not dict or type(event.get('state')) is not str
                or event['state'] not in ('release-approved','release-revoked','release-pending')
                or set(event)!=(fields|{'publication_digest'} if event['state']=='release-pending' else fields)
                or type(event.get('revision')) is not int or not 1<=event['revision']<2**63
                or type(event.get('expires_at')) is not int or not 0<event['expires_at']<2**63
                or type(event.get('request_id')) is not str or event['request_id']!=slot
                or slot!=status_slot(event['binding'])):raise ValueError()
        if event['revision'] in seen:raise ValueError()
        seen.add(event['revision'])
        if event['state']=='release-pending':hex_digest(event['publication_digest'])
        revision=max(revision,event['revision'])
    return revision


class ChannelStatusPublisher:
    def __init__(self,*,authority,journal,operator_digest,proofs):
        try:
            if (type(authority) is not RegistrationTeeAuthority or authority._operation is not None
                    or type(journal) is not AuthorizationJournal or journal is authority.journal
                    or journal.stream==authority.journal.stream
                    or journal.path.resolve()==authority.journal.path.resolve()
                    or type(operator_digest) is not str or type(proofs) is not ChannelStatusProofIndex
                    or proofs.authority is not authority._authority or proofs.status is not journal
                    or proofs.actor!=operator_digest or proofs.workload!=authority._verifier.image):raise ValueError()
            self.authority,self.journal,self.actor=authority,journal,hex_digest(operator_digest)
            self.proofs=proofs
            self._thread=threading.get_ident();self._attempted=False;self._monotonic=time.monotonic
            self._objects=(authority,journal,authority.journal,journal.anchor,self._monotonic,proofs)
            self._methods=(authority.consume,authority.revalidate,authority.finish,
                authority.revalidate_completed,authority._assert_profile,journal._append,journal.current,proofs.record)
            self._pin=(self.actor,authority.policy,journal.path.resolve(),journal.stream,
                       authority.journal.path.resolve(),authority.journal.stream)
            self._check()
        except Exception:raise CustodyDenied('ROOT_AUTHORIZED_STATUS_PUBLISHER_REQUIRED') from None

    def _check(self):
        a,j=self.authority,self.journal
        if (threading.get_ident()!=self._thread
                or any(x is not y for x,y in zip((a,j,a.journal,j.anchor,self._monotonic,self.proofs),self._objects))
                or (a.consume,a.revalidate,a.finish,a.revalidate_completed,a._assert_profile,j._append,j.current,self.proofs.record)!=self._methods
                or (self.actor,a.policy,j.path.resolve(),j.stream,a.journal.path.resolve(),a.journal.stream)!=self._pin):raise ValueError()
        a._assert_profile()
        self.proofs._check()

    def publish(self,*,plan,challenge,root_receipt):
        operation=None;completion=None
        try:
            self._check()
            if self._attempted:raise ValueError()
            self._attempted=True
            fields={'protocol','binding','state','expected_revision','revision','previous_digest',
                    'expires_at','intent_ref','operator_digest','root_policy'}
            if (type(plan) is not dict or any(type(k) is not str for k in plan) or set(plan)!=fields
                    or any(type(plan[k]) is not str for k in fields-{'binding','expected_revision','revision','expires_at'})
                    or type(plan['revision']) is not int):raise ValueError()
            exact=describe_publication(binding=plan['binding'],state=plan['state'],
                expected_revision=plan['expected_revision'],previous_digest=plan['previous_digest'],
                expires_at=plan['expires_at'],intent_ref=plan['intent_ref'],
                operator_digest=self.actor,root_policy=self.authority.policy)
            if plan!=exact:raise ValueError()
            # The root channel is trusted controller input, never browser state.
            challenge=deepcopy(challenge)
            if (challenge['scope']['operation']!='record.write'
                    or digest(challenge['scope']['subject'])!=self.actor):raise ValueError()
            started=self._monotonic()
            operation=self.authority.consume(challenge,deepcopy(root_receipt),resource_digest=digest(exact))
            maximum=min(operation['expires_at'],operation['root_receipt']['payload']['expires_at'])
            if exact['expires_at']>maximum:raise ValueError()
            slot=status_slot(exact['binding'])
            final=dict(request_id=slot,state=exact['state'],binding=exact['binding'],
                       revision=exact['revision'],expires_at=exact['expires_at'])
            pending={**final,'state':'release-pending','publication_digest':digest(exact)}
            def budget():
                self._check();tick=self._monotonic();now=self.authority._now()
                if (type(tick) is not float or not math.isfinite(tick) or not 0<=tick-started<10
                        or not now<exact['expires_at']):raise ValueError()
            def current():
                budget()
                if completion is None:
                    if self.authority.revalidate(operation) is not True:raise ValueError()
                elif self.authority.revalidate_completed(operation,result_digest=completion) is not True:raise ValueError()
                budget()
            current()
            def stage(state):
                current()
                previous=state.get(slot)
                if (_revision(state)!=exact['expected_revision']
                        or (digest(previous) if previous is not None else GENESIS)!=exact['previous_digest']):raise ValueError()
                return deepcopy(pending)
            self.journal._append(stage);current()
            if self.journal.current(slot)!=pending:raise ValueError()
            self.authority.finish(operation,result_digest=digest(final))
            completion=digest(final);current()
            self.proofs.record(plan=exact,record=final,operation=operation);current()
            def activate(state):
                current();_revision(state)
                if state.get(slot)!=pending:raise ValueError()
                return deepcopy(final)
            self.journal._append(activate);current()
            if self.journal.current(slot)!=final:raise ValueError()
            current()
            return dict(protocol='imortal-channel-status-published-v1',publication_digest=digest(exact),
                        record_digest=completion,slot=slot,revision=final['revision'],state=final['state'])
        except Exception:
            if operation is not None and completion is None:
                try:self.authority.finish(operation)
                except Exception:pass
            raise CustodyDenied('CHANNEL_STATUS_PUBLICATION_DENIED_OR_UNCERTAIN') from None
