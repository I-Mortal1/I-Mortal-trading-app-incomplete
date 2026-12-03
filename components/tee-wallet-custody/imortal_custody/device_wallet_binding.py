"""Once-only EVM wallet reservation for device-held ownership.

Public keys/possession proofs only. No deployment, private-key handling or default
provider. Construct in the approved TEE composition with independent checkpoints.
"""
from types import MappingProxyType
import re
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from .common import CustodyDenied, digest, hex_digest,snapshot_public_json
from .journal import AuthorizationJournal
from .registration_tee import RegistrationTeeAuthority
from .registration_lifecycle import RegistrationLifecycle
from .device_registry import ProtectedDeviceRegistry
from .registration_public import public_registration_evidence


def address(value):
    if type(value) is not str or not re.fullmatch(r'0x[0-9a-f]{40}', value) or value == '0x'+'0'*40:
        raise ValueError()
    return value


class ProtectedDeviceWalletBindings:
    def __init__(self, *, authority, journal, registry, lifecycle, deployment_profile,
                 key_attestation, deployment_verifier, clock):
        try:
            services=(registry,lifecycle)
            if (type(authority) is not RegistrationTeeAuthority or type(journal) is not AuthorizationJournal
                    or type(registry) is not ProtectedDeviceRegistry or type(lifecycle) is not RegistrationLifecycle
                    or any(type(s.authority) is not RegistrationTeeAuthority or s.authority.journal is not authority.journal
                        or s.authority is authority or (s.authority.policy,s.authority._verifier.image,s.authority._verifier.channel)!=
                        (authority.policy,authority._verifier.image,authority._verifier.channel) for s in services)
                    or len({journal.stream,authority.journal.stream,registry.journal.stream,lifecycle.journal.stream})!=4
                    or len({str(j.path.resolve()) for j in (journal,authority.journal,registry.journal,lifecycle.journal)})!=4
                    or journal.db is None or not callable(clock)
                    or not callable(getattr(key_attestation,'verify_owner_and_approval',None))
                    or not callable(getattr(key_attestation,'is_current',None))
                    or not callable(getattr(deployment_verifier,'verify_public_deployment',None))):raise ValueError()
            p=snapshot_public_json(deployment_profile)
            if (type(p) is not dict or set(p)!={'chain_id','network_set','factory_address','factory_code_hash',
                    'wallet_release_digest','recovery_policy_digest'} or type(p['chain_id']) is not int
                    or not 0<p['chain_id']<2**63 or p['network_set'] not in {'mainnet','testnet'}):raise ValueError()
            address(p['factory_address'])
            for k in ('factory_code_hash','wallet_release_digest','recovery_policy_digest'):hex_digest(p[k])
            self.profile=MappingProxyType(p);self.profile_digest=digest(p)
        except Exception:raise CustodyDenied('PROTECTED_DEVICE_WALLET_COMPOSITION_REQUIRED') from None
        self.authority,self.journal,self.registry,self.lifecycle=authority,journal,registry,lifecycle
        self.keys,self.deployment,self.clock=key_attestation,deployment_verifier,clock
        self._pinned_objects=(authority,journal,registry,lifecycle,key_attestation,deployment_verifier,clock)
        self._pinned_profile=self.profile_digest

    def _assert_profile(self):
        if (type(self._pinned_objects) is not tuple or len(self._pinned_objects)!=7
                or type(self.profile) is not MappingProxyType
                or type(self.profile_digest) is not str or type(self._pinned_profile) is not str):
            raise CustodyDenied('DEVICE_WALLET_PROFILE_CHANGED')
        profile=snapshot_public_json(dict(self.profile))
        objects=(self.authority,self.journal,self.registry,self.lifecycle,self.keys,self.deployment,self.clock)
        if (any(a is not b for a,b in zip(objects,self._pinned_objects))
                or self.profile_digest!=self._pinned_profile or digest(profile)!=self._pinned_profile):
            raise CustodyDenied('DEVICE_WALLET_PROFILE_CHANGED')

    @staticmethod
    def slot(account,chain,network):
        return digest({'protocol':'imortal-device-wallet-slot-v1','account_ref':hex_digest(account),
                       'chain_id':chain,'network_set':network})

    def describe(self, *, subject, registration_ref, action, owner_spki, approval_spki,
                 expected_commit, evidence_digest, intent_ref):
        try:
            subject=snapshot_public_json(subject)
            fields=snapshot_public_json(dict(registration_ref=registration_ref,action=action,owner_spki=owner_spki,
                approval_spki=approval_spki,expected_commit=expected_commit,evidence_digest=evidence_digest,intent_ref=intent_ref))
            registration_ref,action,owner_spki,approval_spki,expected_commit,evidence_digest,intent_ref=(fields[k] for k in
                ('registration_ref','action','owner_spki','approval_spki','expected_commit','evidence_digest','intent_ref'))
            self._assert_profile()
            if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:raise ValueError()
            for value in (*subject.values(),registration_ref,expected_commit,evidence_digest,intent_ref):hex_digest(value)
            if action not in {'reserve','confirm','read'} or (action=='reserve')!=(expected_commit=='0'*64):raise ValueError()
            _,owner=ProtectedDeviceRegistry.public_key(owner_spki)
            _,approval=ProtectedDeviceRegistry.public_key(approval_spki)
            if owner==approval:raise ValueError()
            # No chain ID: equal approved factory/init-code deployments may retain
            # an EVM address across chains. Equality is never assumed or fabricated.
            salt=digest({'protocol':'imortal-device-wallet-salt-v1','account_ref':subject['account_ref'],
                         'network_set':self.profile['network_set']})
            binding={'account_ref':subject['account_ref'],'device_ref':subject['device_ref'],
                'registration_ref':registration_ref,'profile_digest':self.profile_digest,
                'chain_id':self.profile['chain_id'],'network_set':self.profile['network_set'],
                'owner_spki':owner_spki,'approval_spki':approval_spki,
                'owner_fingerprint':owner,'approval_fingerprint':approval,'salt':salt}
            return {'protocol':'imortal-device-wallet-binding-v1','subject_digest':digest(subject),'action':action,
                'binding':binding,'binding_ref':digest(binding),'expected_commit':expected_commit,
                'evidence_digest':evidence_digest,'intent_ref':intent_ref}
        except Exception:raise CustodyDenied('INVALID_DEVICE_WALLET_BINDING_PLAN') from None

    @staticmethod
    def proof_message(plan,challenge,role):
        # Legacy reservation requests original-owner signatures. It cannot be
        # migrated by renaming a fingerprint or enabling a JIT acceptance flag.
        raise CustodyDenied('ROLE_SEPARATED_WALLET_PROOF_REQUIRED')

    def _load(self,account):
        event=self.journal.current(self.slot(account,self.profile['chain_id'],self.profile['network_set']))
        if event is None:return None
        commit=self.authority.journal.current(event.get('operation_id'))
        if (event.get('state') not in {'device-wallet-reserved','device-wallet-confirmed'} or not commit
                or commit['state']!='signed' or commit['signature_digest']!=digest(event)
                or event['binding']['account_ref']!=account):raise CustodyDenied('DEVICE_WALLET_COMMIT_UNCERTAIN')
        return event

    def _factors(self,subject,registration,binding,authorize):
        authorize()
        device=self.registry._load(subject['device_ref']);life=self.lifecycle._load(subject['account_ref'])
        if (not device or not life or life['status'] not in {'device-verified','wallet-confirmed'}
                or any(life[k]!=binding[k] for k in ('account_ref','device_ref','registration_ref'))
                or device['public_key_spki']!=binding['owner_spki']
                or device['public_key_fingerprint']!=binding['owner_fingerprint']
                or not self.registry.verified_for_registration(subject=subject,registration_ref=registration,
                    revision=device['revision'],operation_id=device['operation_id'],authorize=authorize)):
            raise CustodyDenied('CURRENT_REGISTERED_DEVICE_WALLET_OWNER_REQUIRED')
        now=authorize()
        if type(life['updated_at']) is not int or now<life['updated_at']:raise ValueError()
        return device,life

    def apply(self, *, plan, challenge, root_receipt, evidence, owner_signature=b'', approval_signature=b''):
        if type(owner_signature) is not bytes or owner_signature:
            raise CustodyDenied('ORIGINAL_DEVICE_KEY_PROOF_RETIRED')
        if type(approval_signature) is not bytes:
            raise CustodyDenied('ROLE_SEPARATED_WALLET_PROOF_REQUIRED')
        try:
            public_registration_evidence(plan);public_registration_evidence(evidence)
            plan,challenge,root_receipt,evidence=(snapshot_public_json(v) for v in (plan,challenge,root_receipt,evidence))
            if plan.get('action')=='reserve':
                raise CustodyDenied('ROLE_SEPARATED_WALLET_ENROLLMENT_REQUIRED')
            subject=challenge['scope']['subject'];binding=plan['binding']
            expected=self.describe(subject=subject,registration_ref=binding['registration_ref'],action=plan['action'],
                owner_spki=binding['owner_spki'],approval_spki=binding['approval_spki'],
                expected_commit=plan['expected_commit'],evidence_digest=digest(evidence),intent_ref=plan['intent_ref'])
            if (plan!=expected or challenge['scope']['operation']!=('record.read' if plan['action']=='read' else 'record.write')):raise ValueError()
        except Exception:raise CustodyDenied('DEVICE_WALLET_ROOT_SCOPE_REQUIRED') from None
        operation=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
        committed=None;observed=[0]
        try:
            def authorize():
                self._assert_profile()
                if committed is None:self.authority.revalidate(operation)
                else:self.authority.revalidate_completed(operation,result_digest=committed)
                now=self.clock()
                if type(now) is not int or not observed[0]<=now<2**63:raise ValueError()
                observed[0]=now;return now
            authorize();old=self._load(binding['account_ref'])
            if old is not None:
                observed[0]=max(observed[0],old['updated_at']);authorize()
            device,life=self._factors(subject,binding['registration_ref'],binding,authorize)
            def current():
                authorize()
                if self._factors(subject,binding['registration_ref'],binding,authorize)!=(device,life):raise ValueError()
                if self.journal.current(self.slot(binding['account_ref'],binding['chain_id'],binding['network_set']))!=old:raise ValueError()
                authorize()
            current()
            if plan['action']=='reserve':
                if old is not None:raise ValueError()
                for role,spki,signature in [('owner',binding['owner_spki'],owner_signature),('approval',binding['approval_spki'],approval_signature)]:
                    if type(signature) is not bytes or len(signature)!=64:raise ValueError()
                    key,_=ProtectedDeviceRegistry.public_key(spki)
                    key.verify(encode_dss_signature(int.from_bytes(signature[:32]),int.from_bytes(signature[32:])),
                               self.proof_message(plan,challenge,role),ec.ECDSA(hashes.SHA256()))
                if self.keys.verify_owner_and_approval(binding=snapshot_public_json(binding),device_record=snapshot_public_json(device),
                        evidence=snapshot_public_json(evidence),authorize=current) is not True:raise ValueError()
                current()
                event={'request_id':self.slot(binding['account_ref'],binding['chain_id'],binding['network_set']),
                    'state':'device-wallet-reserved','binding':binding,'binding_ref':plan['binding_ref'],
                    'key_evidence_digest':digest(evidence),'device_commit_digest':digest(device),
                    'initial_registration_commit_digest':digest(life),'wallet_address':None,'deployment_evidence':None,
                    'operation_id':operation['request_id'],'updated_at':authorize()}
            else:
                if (not old or old['binding']!=binding or plan['expected_commit']!=digest(old)
                        or owner_signature or approval_signature):raise ValueError()
                if self.keys.is_current(binding=snapshot_public_json(binding),evidence_digest=old['key_evidence_digest'],authorize=current) is not True:raise ValueError()
                if plan['action']=='read':
                    if evidence:raise ValueError()
                    event=old
                else:
                    if (old['state']!='device-wallet-reserved' or type(evidence) is not dict
                            or set(evidence)!={'wallet_address','transaction_hash','block_hash','block_number'}):raise ValueError()
                    address(evidence['wallet_address']);hex_digest(evidence['transaction_hash']);hex_digest(evidence['block_hash'])
                    if type(evidence['block_number']) is not int or not 0<evidence['block_number']<2**63:raise ValueError()
                    if self.deployment.verify_public_deployment(binding=snapshot_public_json(binding),profile=dict(self.profile),
                            evidence=snapshot_public_json(evidence),authorize=current) is not True:raise ValueError()
                    current()
                    event={**old,'state':'device-wallet-confirmed','wallet_address':evidence['wallet_address'],
                        'deployment_evidence':evidence,'reservation_commit_digest':digest(old),
                        'operation_id':operation['request_id'],'updated_at':authorize()}
            if plan['action']!='read':
                def append(rows):
                    if rows.get(event['request_id'])!=old:raise ValueError()
                    fingerprints={binding['owner_fingerprint'],binding['approval_fingerprint']}
                    for row in rows.values():
                        if row.get('state') not in {'device-wallet-reserved','device-wallet-confirmed'}:raise ValueError()
                        other=row['binding']
                        if other['account_ref']!=binding['account_ref'] and fingerprints & {other['owner_fingerprint'],other['approval_fingerprint']}:raise ValueError()
                        if other['account_ref']==binding['account_ref'] and any(other[k]!=binding[k] for k in ('device_ref','registration_ref','owner_fingerprint','approval_fingerprint')):raise ValueError()
                        if (event['wallet_address'] is not None and row['request_id']!=event['request_id']
                                and other['chain_id']==binding['chain_id'] and row.get('wallet_address')==event['wallet_address']):raise ValueError()
                    current();return event
                if self.keys.is_current(binding=snapshot_public_json(binding),evidence_digest=event['key_evidence_digest'],authorize=current) is not True:raise ValueError()
                current()
                self.journal._append(append)
            else:
                current()
                if event['state']=='device-wallet-confirmed' and self.deployment.verify_public_deployment(
                        binding=snapshot_public_json(binding),profile=dict(self.profile),
                        evidence=snapshot_public_json(event['deployment_evidence']),authorize=current) is not True:raise ValueError()
                current()
            result=self._public(event)
            self.authority.finish(operation,result_digest=digest(event) if plan['action']!='read' else digest(result))
            committed=digest(event) if plan['action']!='read' else digest(result)
            def published_current():
                authorize()
                if self.journal.current(event['request_id'])!=event or self._factors(subject,binding['registration_ref'],binding,authorize)!=(device,life):raise ValueError()
                return authorize()
            published_current()
            if self.keys.is_current(binding=snapshot_public_json(binding),evidence_digest=event['key_evidence_digest'],authorize=published_current) is not True:raise ValueError()
            if event['state']=='device-wallet-confirmed' and self.deployment.verify_public_deployment(
                    binding=snapshot_public_json(binding),profile=dict(self.profile),
                    evidence=snapshot_public_json(event['deployment_evidence']),authorize=published_current) is not True:raise ValueError()
            published_current();return result
        except Exception:
            try:self.authority.finish(operation)
            except Exception:pass
            raise CustodyDenied('DEVICE_WALLET_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None

    def verified_for_registration(self, *, subject, registration_ref, commit_digest, authorize):
        try:
            self._assert_profile()
            authorize();hex_digest(commit_digest);hex_digest(registration_ref)
            if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:raise ValueError()
            for value in subject.values():hex_digest(value)
            event=self._load(subject['account_ref'])
            if (not event or event['state']!='device-wallet-confirmed' or digest(event)!=commit_digest
                    or event['binding']['profile_digest']!=self.profile_digest
                    or event['binding']['registration_ref']!=registration_ref
                    or event['binding']['device_ref']!=subject['device_ref']):return False
            device,life=self._factors(subject,registration_ref,event['binding'],authorize)
            def current():
                self._assert_profile()
                authorize()
                if (self.journal.current(event['request_id'])!=event or
                        self._factors(subject,registration_ref,event['binding'],authorize)!=(device,life)):raise ValueError()
                return authorize()
            if self.keys.is_current(binding=snapshot_public_json(event['binding']),evidence_digest=event['key_evidence_digest'],authorize=current) is not True:return False
            if self.deployment.verify_public_deployment(binding=snapshot_public_json(event['binding']),profile=dict(self.profile),
                    evidence=snapshot_public_json(event['deployment_evidence']),authorize=current) is not True:return False
            current();return True
        except Exception:return False

    @staticmethod
    def _public(event):
        return {'binding_ref':event['binding_ref'],'commit_digest':digest(event),
            'status':'confirmed' if event['state']=='device-wallet-confirmed' else 'reserved',
            'chain_id':event['binding']['chain_id'],'wallet_address':event['wallet_address'],
            'owner_key_server_generated':False,'session_issued':False,'can_transact':False}


class RegistrationWalletBindingEvidence:
    """Bridge confirmed, current public wallet evidence into protected signup."""
    def __init__(self, *, bindings, other_verifier=None):
        if type(bindings) is not ProtectedDeviceWalletBindings:
            raise CustodyDenied('PROTECTED_WALLET_BINDING_EVIDENCE_REQUIRED')
        self.bindings,self.other=bindings,other_verifier
    def verify(self, *, action, subject, registration_ref, evidence, previous_status, now, authorize):
        if action!='confirm-wallet':
            return self.other is not None and self.other.verify(action=action,subject=subject,registration_ref=registration_ref,
                evidence=evidence,previous_status=previous_status,now=now,authorize=authorize) is True
        if (previous_status!='device-verified' or type(evidence) is not dict or set(evidence)!={'wallet_binding_commit'}):return False
        return self.bindings.verified_for_registration(subject=subject,registration_ref=registration_ref,
            commit_digest=evidence['wallet_binding_commit'],authorize=authorize)
