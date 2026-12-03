"""Explicit SOFTWARE-only provenance/schema fixtures; never production adapters."""
from imortal_custody.connection_inspection import ProtectedConnectionInspector, LocalInjectionRules


def connection_inspector(clock):
    return ProtectedConnectionInspector(
        resolve_provenance=lambda expected:{**expected,'observed_at':clock(),'expires_at':clock()+30},
        is_current=lambda *_:True,validate_schema=lambda *_:True,
        detector=LocalInjectionRules(),clock=clock,policy_digest='a'*64,workload_digest='b'*64)
