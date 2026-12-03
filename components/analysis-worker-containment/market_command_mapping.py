"""I_Mortal command-ledger parameter mapping, NOT consumption or authority.

Native code must authenticate the peer/binding, independently approve the command
store and its restore epoch, rederive this call and commit before journal access.
No SQL execution, credentials, generic IO or model tool is supplied here.
"""
from dataclasses import dataclass
import json
import re

from market_database_mapping import map_database_call
from market_journal_receiver import JournalPeerBinding


def _deny():
    raise ValueError('PUBLIC_MARKET_COMMAND_MAPPING_REQUIRED') from None


@dataclass(frozen=True, slots=True, repr=False)
class CommandDatabaseCall:
    function_signature: str
    parameter_types: tuple
    parameters: tuple
    operation_digest: str

    def __repr__(self):
        return '<I_Mortal fixed command database call; redacted>'


def map_command_call(binding, operation, *, store_epoch):
    """Validate exact original wire and binding; return no execute capability.

    store_epoch is the independently enrolled JOURNAL epoch, not proof of the
    separate command store's identity or restore lineage. Mapping must never be
    accepted as evidence that a peer or binding is authenticated.
    """
    try:
        if type(binding) is not JournalPeerBinding:
            _deny()
        journal_call=map_database_call(operation,store_epoch=store_epoch)
        for name,size in [('account_ref',64),('epoch_ref',64),('catalog_ref',64),
                          ('store_epoch',64),('workload_ref',64),('request_id',32),('request_digest',64)]:
            value=getattr(binding,name)
            if type(value) is not str or re.fullmatch(r'[a-f0-9]{'+str(size)+'}',value) is None:
                _deny()
            if name!='workload_ref' and value!=getattr(operation,name):
                _deny()
        if type(binding.operation) is not str or binding.operation!=operation.operation:
            _deny()
        return CommandDatabaseCall(
            'i_mortal_market_commands_v1.consume(bytea,bytea,bytea,bytea,bytea)',
            ('bytea',)*5,
            tuple(bytes.fromhex(value) for value in (binding.workload_ref,operation.command_id,
                  journal_call.operation_digest,operation.account_ref,operation.store_epoch)),
            journal_call.operation_digest)
    except Exception:
        _deny()


@dataclass(frozen=True, slots=True)
class CommandCommitReview:
    operation_digest: str
    command_id: str
    command_store_ref: str
    command_store_epoch: str
    kind: str = 'unverified-public-command-commit-review'


def inspect_command_commit(wire, binding, operation, *, store_epoch,
                           expected_command_store_ref, expected_command_store_epoch):
    """Review exact public ACK bytes; NEVER establish commit/authentication.

    Expected command-store identity/epoch must be independently enrolled native
    inputs, not reply/request-selected pins. Authenticated native transport,
    point-of-use currentness and actual durable commit/restore proof are external.
    An unauthenticated sender can fabricate every field reviewed here.
    """
    def deny():
        raise ValueError('PUBLIC_MARKET_COMMAND_COMMIT_REVIEW_REQUIRED') from None
    try:
        for pin in (expected_command_store_ref,expected_command_store_epoch):
            if type(pin) is not str or re.fullmatch(r'[a-f0-9]{64}',pin) is None or pin=='0'*64:
                deny()
        call=map_command_call(binding,operation,store_epoch=store_epoch)
        if type(wire) is not bytes or not 1<=len(wire)<=2048:
            deny()
        value=json.loads(wire.decode('utf-8',errors='strict'))
        expected=dict(protocol='imortal-market-command-result-v1',
                      operation_digest=call.operation_digest,workload_ref=binding.workload_ref,
                      command_id=operation.command_id,account_ref=operation.account_ref,
                      journal_store_epoch=operation.store_epoch,
                      command_store_ref=expected_command_store_ref,
                      command_store_epoch=expected_command_store_epoch)
        if (type(value) is not dict or set(value)!=set(expected)|{'committed','affected'}
                or json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(',',':')).encode('ascii')!=wire
                or any(type(value[k]) is not str or value[k]!=v for k,v in expected.items())
                or value['committed'] is not True or type(value['affected']) is not int or value['affected']!=1):
            deny()
        return CommandCommitReview(call.operation_digest,operation.command_id,
                                   expected_command_store_ref,expected_command_store_epoch)
    except Exception:
        deny()
