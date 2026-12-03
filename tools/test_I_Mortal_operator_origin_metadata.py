"""I_Mortal local operator metadata audit; public fixtures, no app authority."""
import copy,importlib.util,json,os,sys,tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'deployment/production-completion'))
import check_I_Mortal_operator_instruction_origin as origin

def main(work):
    work=Path(work).resolve(strict=True)
    checks=0
    good={**copy.deepcopy(origin.EXACT),**dict.fromkeys(origin.TRUE_FIELDS,True),
          **dict.fromkeys(origin.FALSE_FIELDS,False)}
    with tempfile.TemporaryDirectory(prefix='I_Mortal-public-origin-',dir=work) as temporary:
        root=Path(temporary).resolve(strict=True)
        assert root.is_relative_to(work)
        policy=root/origin.POLICY;policy.parent.mkdir(parents=True)
        def check(value=None,raw=None,valid=False):
            nonlocal checks
            policy.write_bytes(raw if raw is not None else json.dumps(value).encode())
            result=origin.check(root)
            assert result['requirements_consistent'] is valid
            assert all(result[k]is False for k in ['hardware_origin_verification_accepted','build_allowed','production_ready','live_signing_enabled'])
            assert result['errors']==([] if valid else ['OPERATOR_INSTRUCTION_ORIGIN_REQUIREMENTS_INVALID'])
            checks+=1
        check(good,valid=True)
        for field in origin.TRUE_FIELDS:
            value=copy.deepcopy(good);value[field]=False;check(value)
        for field in origin.FALSE_FIELDS:
            value=copy.deepcopy(good);value[field]=True;check(value)
        for field in list(good):
            value=copy.deepcopy(good);value.pop(field);check(value)
        for invalid in [True,60.0,'60',0,61,None]:
            value=copy.deepcopy(good);value['maximum_authorization_lifetime_seconds']=invalid;check(value)
        for field,invalid in [('operator_device_enrollment','caller-claims-local'),
          ('scope','customer-account'),('platforms',['windows']),
          ('required_bindings',['operation_digest']),('title','Other')]:
            value=copy.deepcopy(good);value[field]=invalid;check(value)
        for extra in ['approved','origin','hostname','ipAddress','deviceProof','authorization']:
            value=copy.deepcopy(good);value[extra]='PUBLIC_UNVERIFIED';check(value)
        raw=json.dumps(good).encode()
        check(raw=b'{"mandatory":true,'+raw[1:])
        check(raw=raw+b' trailing')
        check(raw=raw.replace(b'"operator_device_enrollment": null',b'"operator_device_enrollment": NaN'))
        for invalid in [b'',b'[]',b'null',b'"public"',b'\xff',b' '*32769,b'['*2000+b']'*2000]:check(raw=invalid)
        policy.write_bytes(raw)
        hardlink=root/'public-hardlink.json';os.link(policy,hardlink)
        result=origin.check(root);assert not result['requirements_consistent'];checks+=1
        assert hardlink.resolve().is_relative_to(root);hardlink.unlink()
        policy.unlink();policy.mkdir()
        result=origin.check(root);assert not result['requirements_consistent'];checks+=1
        # Explicitly check the disposable recursive-cleanup target before the
        # TemporaryDirectory context removes it. No existing project data.
        assert root.resolve(strict=True).is_relative_to(work)
    result={'title':'I_Mortal public operator-origin metadata audit','checks':checks,
      'failed':0,'skipped':0,'actual_device_origin_authenticated':False,
      'app_or_model_launched':False,'keys_or_credentials_used':False,
      'build_allowed':False,'production_ready':False,'live_signing_enabled':False}
    print(json.dumps(result))
if __name__=='__main__':
    assert len(sys.argv)==2
    main(sys.argv[1])
