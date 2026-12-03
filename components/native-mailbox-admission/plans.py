"""I_Mortal native plan-claim candidate; no SSL compatibility or issuer."""
from copy import deepcopy
from imortal_custody.common import CustodyDenied,digest,hex_digest
from imortal_custody.mailbox_plans import ProtectedMailboxOperatorPlans
from imortal_custody.native_tls_handoff import NativeTlsHandoff
from imortal_custody.titan_admission import ProtectedTitanMailboxAdmission
from imortal_custody.titan_authority import ProtectedTitanRootAuthorization
from .admission import SignedNativeMailboxAdmission


def _scope_matches(event,scope):
    """Public metadata comparison only; never an approval or root claim."""
    return (scope['plan_digest']==digest(event['plan'])
        and scope['root_request_digest']==digest(event['challenge'])
        and scope['operator_digest']==digest(event['challenge']['scope']['subject'])
        and scope['purpose']=='verification-mailbox' and scope['action']=='enroll')


class ProtectedNativeMailboxOperatorPlans(ProtectedMailboxOperatorPlans):
    # Publishing retains the existing anchored, independently signed plan checks.
    # Inherited SSL claim is deliberately replaced, never relaxed.
    def _connection(self,connection):
        raise CustodyDenied('NATIVE_MAILBOX_SIGNED_ADMISSION_REQUIRED')

    def claim(self,*,connection,binding,authority,admission,native_admission=None):
        root=None
        try:
            self._profile()
            if (type(connection) is not NativeTlsHandoff
                    or type(native_admission) is not SignedNativeMailboxAdmission
                    or type(binding) is not dict or any(type(k) is not str for k in binding)
                    or set(binding)!=set(self.binding)|{'nonce'}
                    or any(type(v) is not str for v in binding.values())
                    or {k:binding[k] for k in self.binding}!=self.binding):raise ValueError()
            hex_digest(binding['nonce'])
            if (type(admission) is not ProtectedTitanMailboxAdmission or admission.root is not self.root
                    or any(j.stream==self.journal.stream or j.path.resolve()==self.journal.path.resolve()
                           for j in (admission.records.journal,admission.registry,admission.journal))):raise ValueError()
            methods=(connection.channel_info,connection.read_owned,connection.write_owned,connection.close)
            native_methods=(native_admission.authorize_current,native_admission._profile)
            SignedNativeMailboxAdmission._profile(native_admission)
            info=NativeTlsHandoff.channel_info(connection)
            scope=deepcopy(native_admission.scope)
            def current():
                self._profile()
                if ((connection.channel_info,connection.read_owned,connection.write_owned,connection.close)!=methods
                        or (native_admission.authorize_current,native_admission._profile)!=native_methods
                        or native_admission.scope!=scope
                        or NativeTlsHandoff.channel_info(connection)!=info
                        or info['spki_digest']!=self.binding['channel_spki_digest']
                        or SignedNativeMailboxAdmission.authorize_current(native_admission,channel=connection) is not True
                        or NativeTlsHandoff.channel_info(connection)!=info):raise ValueError()
            current();peer=hex_digest(info['peer_digest'])
            def make(state):
                self._state(state);current();now=self._now()
                candidates=[e for e in state.values() if e['state']=='operator-mail-plan-pending'
                    and e['peer']==peer and now<e['challenge']['expires_at'] and _scope_matches(e,scope)]
                if len(candidates)!=1:raise ValueError()
                event=candidates[0]
                self._issued(authority=authority,plan=event['plan'],challenge=event['challenge'],
                             root_receipt=event['root_receipt'],peer=peer)
                current()
                return {**deepcopy(event),'state':'operator-mail-plan-claimed','claimed_at':self._now()}
            claimed=self.journal._append(make)  # Durable burn before root consumption.
            current()
            root=ProtectedTitanRootAuthorization(authority=authority,actors=deepcopy(self.actors),actor_policy=self.actor_policy,
                plan=deepcopy(claimed['plan']),challenge=deepcopy(claimed['challenge']),
                root_receipt=deepcopy(claimed['root_receipt']),admission=admission)
            current()
            if self.peers.is_current(peer,deepcopy(root._operation['scope']['subject']),self._now()) is not True:raise ValueError()
            root._current();current()
            return root
        except Exception:
            if root is not None:
                try:root.abort()
                except Exception:pass
            raise CustodyDenied('NATIVE_OPERATOR_MAIL_PLAN_CLAIM_DENIED_OR_UNCERTAIN') from None
