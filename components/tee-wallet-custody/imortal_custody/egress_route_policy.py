"""I_Mortal bounded route configuration snapshot; no trust or network authority."""
from .common import CustodyDenied,hex_digest

def snapshot_route_policies(routes):
    try:
        if routes is None:return {}
        if type(routes) is not dict or len(routes)>128:raise ValueError()
        result={}
        for name,policy in routes.items():
            if type(name) is not str or not 1<=len(name)<=128 or not name.isascii():raise ValueError()
            if type(policy) is not dict or any(type(k) is not str for k in policy):raise ValueError()
            if not {'origin','operations','policy_digest'}<=set(policy)<= {'origin','operations','policy_digest','classifications','inspection_kind'}:raise ValueError()
            origin=policy['origin'];pin=policy['policy_digest']
            if type(origin) is not str or not 1<=len(origin)<=2048 or type(pin) is not str:raise ValueError()
            hex_digest(pin)
            operations=policy['operations']
            if type(operations) not in (tuple,list,set,frozenset) or not 1<=len(operations)<=128:raise ValueError()
            copied=[]
            for pair in operations:
                if type(pair) not in (tuple,list) or len(pair)!=2:raise ValueError()
                method,path=pair
                if type(method) is not str or method not in ('GET','POST','DELETE') or type(path) is not str or not 1<=len(path)<=4096:raise ValueError()
                copied.append(type(pair)((method,path)))
            row={'origin':origin,'operations':type(operations)(copied),'policy_digest':pin}
            if 'classifications' in policy:
                values=policy['classifications']
                if type(values) not in (tuple,list,set,frozenset) or not 1<=len(values)<=2:raise ValueError()
                if any(type(v) is not str or v not in ('public-market','private-user') for v in values):raise ValueError()
                row['classifications']=type(values)(values)
            if 'inspection_kind' in policy:
                kind=policy['inspection_kind']
                if kind is not None and (type(kind) is not str or not 1<=len(kind)<=64):raise ValueError()
                row['inspection_kind']=kind
            result[name]=row
        return result
    except Exception:
        raise CustodyDenied('EXACT_EGRESS_ROUTE_POLICY_REQUIRED') from None
