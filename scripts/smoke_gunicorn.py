import os,tempfile,subprocess,time,urllib.request,socket
from pathlib import Path
from pytdf.admin import demo,demo_token
from pytdf.client import Client
with tempfile.TemporaryDirectory() as t:
    root=Path(t)/'state';pw='smoke-only-'+os.urandom(32).hex();issuer='https://demo.local';aud='pytdf'
    demo(root,pw)
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    env=dict(os.environ,PYTDF_STATE=str(root),PYTDF_KAS_PASSPHRASE=pw,PYTDF_ISSUER=issuer,PYTDF_AUDIENCE=aud,PYTDF_DEMO='1')
    proc=subprocess.Popen(['gunicorn','--bind',f'127.0.0.1:{port}','--workers','1','pytdf.wsgi:application'],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    url=f'http://127.0.0.1:{port}'
    try:
        for _ in range(60):
            try:
                with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url+'/health',timeout=1) as r:
                    assert r.status==200
                break
            except OSError:time.sleep(.5)
        else:raise RuntimeError('health failure')
        def c(sub,roles,attrs):return Client(url,demo_token(root,pw,issuer,aud,'tenant',sub,roles,attrs),True)
        c('admin',['policy-admin'],[]).call('/v1/policies',{'id':'p','rules':{'all':['a'],'any':[],'deny':[]}})
        yes=c('yes',['encrypt','decrypt'],['a']);no=c('no',['decrypt'],[])
        assert yes.call('/v1/authorization/decision',{'id':'p','revision':1})['allowed']
        assert not no.call('/v1/authorization/decision',{'id':'p','revision':1})['allowed']
        src=Path(t)/'input';src.write_bytes(b'Gunicorn smoke test');enc=Path(t)/'encrypted';out=Path(t)/'recovered'
        yes.protect(src,enc,'p');yes.recover(enc,out);assert out.read_bytes()==src.read_bytes()
        print('PASS: Gunicorn health, policy publication, authorization allow/deny, encrypted file roundtrip')
    finally:proc.terminate();proc.wait(timeout=15)
