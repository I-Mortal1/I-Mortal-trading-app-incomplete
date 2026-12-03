"""Exact-request egress gate; no default transport, credentials, or allowlist.

Only a protected composition may supply route policy, root authority and transport.
This library does not sandbox arbitrary application networking. Private data is
blocked unless an independent disclosure authority permits the exact request.
"""
from .egress_route_policy import snapshot_route_policies
from urllib.parse import urlsplit
from types import MethodType
from .common import CustodyDenied, canonical, digest, hex_digest, snapshot_public_json, snapshot_inspection_json

class ProtectedEgressBroker:
    def __init__(self,*,authority=None,routes=None,transport=None,disclosure=None,inspection=None):
        self.authority=authority;self.routes=snapshot_route_policies(routes);self.transport=transport;self.disclosure=disclosure
        self.inspection=inspection
    def describe(self,*,route,method,path,payload,classification,subject_digest):
        try:
            route,method,path,classification,subject_digest=snapshot_public_json([route,method,path,classification,subject_digest])
            payload=snapshot_inspection_json(payload)
            hex_digest(subject_digest)
            policy=self.routes[route]
            origin=urlsplit(policy['origin'])
            if origin.scheme!='https' or not origin.hostname or origin.username or origin.password or origin.query or origin.fragment or origin.path not in ('','/') or origin.port not in (None,443):raise ValueError()
            if method not in ('GET','POST','DELETE') or (method,path) not in policy['operations']:raise ValueError()
            # Literal approved paths only; no redirect, user URL, query credentials,
            # command line, or authority override in the request shape.
            if not path.startswith('/') or path.startswith('//') or '?' in path or '#' in path:raise ValueError()
            if classification not in ('public-market','private-user'):raise ValueError()
            if classification not in policy.get('classifications',('public-market',)):raise ValueError()
            body=canonical(payload)
            if len(body)>16384:raise ValueError()
            return {'protocol':'imortal-egress-request-v1','route':route,'origin':policy['origin'],'method':method,'path':path,'payload_digest':digest(payload),'classification':classification,'subject_digest':subject_digest,'policy_digest':hex_digest(policy['policy_digest'])}
        except Exception:raise CustodyDenied('EGRESS_SCOPE_DENIED') from None
    def execute(self,*,request,payload,challenge,root_receipt,disclosure_receipt=None,parent_authorize=None):
        try:
            request,challenge,root_receipt,disclosure_receipt=snapshot_public_json([request,challenge,root_receipt,disclosure_receipt])
            payload=snapshot_inspection_json(payload)
            if parent_authorize is not None and not callable(parent_authorize):raise ValueError()
            authority,transport,inspection,disclosure,routes=self.authority,self.transport,self.inspection,self.disclosure,self.routes
            route_name=request['route']
            route_snapshot=snapshot_route_policies({route_name:routes[route_name]})
            bindings=tuple((obj,name,getattr(obj,name,None)) for obj,names in (
                (authority,('consume','revalidate','revalidate_completed','finish')),
                (transport,('exchange',)),(inspection,('inspect','revalidate')),
                (disclosure,('verify',))) for name in names)
            finish_operation=getattr(authority,'finish',None)
            def same_callback(left,right):
                if type(left) is MethodType and type(right) is MethodType:
                    return left.__self__ is right.__self__ and left.__func__ is right.__func__
                return left is right
            def references_current():
                if (self.authority is not authority or self.transport is not transport or self.inspection is not inspection
                        or self.disclosure is not disclosure or self.routes is not routes):raise ValueError()
                if snapshot_route_policies({route_name:routes[route_name]})!=route_snapshot:raise ValueError()
                for obj,name,captured in bindings:
                    if not same_callback(getattr(obj,name,None),captured):raise ValueError()
            def parent_current():
                try:
                    references_current()
                    if parent_authorize is not None and parent_authorize() is not True:raise ValueError()
                    references_current()
                except Exception:
                    raise CustodyDenied('PARENT_EGRESS_AUTHORIZATION_REVOKED') from None
            parent_current()
            # Retain one immutable-by-ownership view across native callbacks/I/O.
            # A caller must not swap the consent subject after root consumption.
            expected=self.describe(route=request['route'],method=request['method'],path=request['path'],payload=payload,classification=request['classification'],subject_digest=request['subject_digest'])
            if request!=expected or self.authority is None or self.transport is None:raise ValueError()
            from .connection_inspection import ProtectedConnectionInspector, KINDS
            kind=self.routes[request['route']].get('inspection_kind')
            if type(self.inspection) is not ProtectedConnectionInspector or kind not in KINDS:raise ValueError()
            scope=challenge['scope']
            if scope['operation']!='egress.request' or digest(scope['subject'])!=request['subject_digest']:raise ValueError()
            if request['classification']=='private-user':
                if self.disclosure is None or disclosure.verify(snapshot_public_json(disclosure_receipt),request_digest=digest(expected),subject=snapshot_public_json(scope['subject'])) is not True:raise ValueError()
        except Exception:raise CustodyDenied('EGRESS_AUTHORIZATION_REQUIRED') from None
        parent_current()
        consumed=authority.consume(challenge,root_receipt,resource_digest=digest(expected))
        completed=False
        try:
            # The protected transport MUST pin TLS/peer/DNS, reject proxies and
            # redirects, bound responses, and resolve credentials by scoped handle.
            # It must never return remote executable code to the root deployment.
            def authorize():
                parent_current()
                authority.revalidate(consumed)
                parent_current()
                if expected['classification']=='private-user' and disclosure.verify(snapshot_public_json(disclosure_receipt),request_digest=digest(expected),subject=snapshot_public_json(scope['subject'])) is not True:
                    raise CustodyDenied('PRIVATE_DISCLOSURE_REVOKED')
                # Disclosure/policy lookups can block; the root receipt must
                # still be live after they finish, not only when they started.
                parent_current()
                authority.revalidate(consumed)
                parent_current()
                return True
            authorize()
            result=transport.exchange(snapshot_public_json(expected),snapshot_inspection_json(payload),authorize=authorize)
            authorize()
            result=snapshot_inspection_json(result)
            if len(canonical(result))>262144:raise ValueError()
            inspection_scope={'subject_digest':expected['subject_digest'],
                'request_digest':digest(expected),'origin_digest':digest(expected['origin']),
                'challenge_digest':digest(challenge)}
            content_lease=inspection.inspect(kind=kind,scope=inspection_scope,value=result,authorize=authorize)
            authorize()
            result_digest=digest(result)
            authority.finish(consumed,result_digest=result_digest)
            completed=True
            # Durable anchoring can block while the parent/disclosure is revoked.
            parent_current()
            authority.revalidate_completed(consumed,result_digest=result_digest)
            parent_current()
            if expected['classification']=='private-user' and disclosure.verify(snapshot_public_json(disclosure_receipt),request_digest=digest(expected),subject=snapshot_public_json(scope['subject'])) is not True:
                raise CustodyDenied('PRIVATE_DISCLOSURE_REVOKED')
            parent_current()
            authority.revalidate_completed(consumed,result_digest=result_digest)
            parent_current()
            def completed_current():
                parent_current()
                authority.revalidate_completed(consumed,result_digest=result_digest)
                parent_current()
                if expected['classification']=='private-user' and disclosure.verify(snapshot_public_json(disclosure_receipt),request_digest=digest(expected),subject=snapshot_public_json(scope['subject'])) is not True:raise ValueError()
                parent_current()
                authority.revalidate_completed(consumed,result_digest=result_digest)
                parent_current();return True
            inspection.revalidate(content_lease,kind=kind,scope=inspection_scope,value=result,authorize=completed_current)
            parent_current()
            return result
        except Exception:
            if not completed:
                try:finish_operation(consumed)
                except Exception:pass
            raise CustodyDenied('EGRESS_OUTCOME_UNCERTAIN_DO_NOT_RETRY') from None
