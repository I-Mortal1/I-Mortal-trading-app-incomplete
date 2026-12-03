"""Native public transport fixture against real Python signed registry protocol."""
import base64,copy,os,select,struct,subprocess,sys,time

def run_acceptance(binary,key,profile,root):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec,utils
    from imortal_custody.common import canonical,strict_json
    from imortal_custody.native_registry_protocol import NativeReferenceRegistryProtocol
    sys.path.insert(0,str(root/'components/tee-wallet-custody/tests'))
    from test_native_reference_registry import NativeReferenceRegistryTests
    order=int('FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551',16)
    class Signer:
        def sign(self,message):
            r,s=utils.decode_dss_signature(key.sign(profile.message(message),ec.ECDSA(hashes.SHA256())))
            return r.to_bytes(32,'big')+min(s,order-s).to_bytes(32,'big')
    def exact(pipe,n):
        output=b'';deadline=time.monotonic()+5
        while len(output)<n:
            if not select.select([pipe],[],[],max(0,deadline-time.monotonic()))[0]:raise AssertionError('NATIVE_TRANSPORT_TIMEOUT')
            part=os.read(pipe.fileno(),n-len(output))
            if not part:return output
            output+=part
        return output
    for mode in range(17):
        fixture=NativeReferenceRegistryTests();fixture.setUp();cached=None;requests=[]
        protocol=NativeReferenceRegistryProtocol(registry=fixture.registry,signer=Signer(),signature_profile=profile,
            clients={'7'*64:['1'*64]},clock=lambda:1000)
        child=subprocess.Popen([str(binary),str(mode)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
        try:
            while True:
                header=exact(child.stdout,4)
                if not header:break
                assert len(header)==4;length=struct.unpack('>I',header)[0];assert 0<length<2048
                raw=exact(child.stdout,length);request=strict_json(raw);assert canonical(request)==raw
                requests.append(request);wire=protocol.handle(request,'7'*64)
                if cached is None:cached=copy.deepcopy(wire)
                if mode==1:response=b'{}'
                else:
                    if mode==2:wire['signature']='A'+wire['signature'][1:] if wire['signature'][0]!='A' else 'B'+wire['signature'][1:]
                    if mode==3 and len(requests)==2:wire=copy.deepcopy(cached)
                    if mode==12:wire['payload']['action']='snapshot'
                    if mode==14:wire['extra']=1
                    if mode==15:wire['payload']['result']=False
                    if mode==11:
                        alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
                        wire['signature']=wire['signature'][:-1]+alphabet[alphabet.index(wire['signature'][-1])+1]
                    response=canonical(wire)
                    if mode==9:response=b' '+response
                    if mode==10:response=response.replace(b'"result":true',b'"result":true,"result":true')
                    if mode==13:response=response[:-1]
                child.stdin.write(struct.pack('>I',len(response))+response);child.stdin.flush()
            child.stdin.close();child.wait(timeout=5)
            assert child.returncode==0 and child.stderr.read()==b'',('NATIVE_ADAPTER_CASE_FAILED',mode)
            assert len(requests)==(2 if mode in (0,3) else 1)
            assert fixture.registry.current(requests[0]['record']) is True # no silent rollback after response loss/tamper
            if len(requests)==2:assert requests[0]['nonce']!=requests[1]['nonce']
        finally:
            if child.poll() is None:child.kill();child.wait(timeout=5)
            child.stdout.close();child.stderr.close()
            if not child.stdin.closed:child.stdin.close()
            fixture.tearDown()
    return '17 native adapter/signed-service interoperability and failure scenarios passed; no production transport\n'
