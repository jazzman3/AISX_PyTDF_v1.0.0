import os,tempfile,time
from pathlib import Path
from Crypto.PublicKey import RSA
from .crypto import canonical,ident
from .identity import jwk,mint
from .store import Store,audit_verify

def atomic(path,contents,replace=False):
    fd,tmp=tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:f.write(contents);f.flush();os.fsync(f.fileno())
        if replace:os.replace(tmp,path)
        else:os.link(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def rotate(root,password,kid):
    if len(password)<24:raise ValueError('passphrase too short')
    root=Path(root);ident(kid);(root/'keys').mkdir(mode=0o700,parents=True,exist_ok=True)
    key=RSA.generate(3072);atomic(root/'keys'/(kid+'.pem'),key.export_key(format='PEM',passphrase=password,pkcs=8,protection='PBKDF2WithHMAC-SHA512AndAES256-CBC',prot_params={'iteration_count':210000}))
    atomic(root/'active-kid',kid.encode(),True)
    Store(root/'state.db').init()
def demo(root,password):
    root=Path(root);root.mkdir(mode=0o700,parents=True,exist_ok=False)
    rotate(root,password,'kas-v1');priv=RSA.generate(2048)
    atomic(root/'demo-idp.pem',priv.export_key(passphrase=password,pkcs=8,protection='PBKDF2WithHMAC-SHA512AndAES256-CBC',prot_params={'iteration_count':210000}))
    atomic(root/'jwks.json',canonical({'keys':[jwk(priv.public_key(),'demo-idp')]}))
def demo_token(root,password,issuer,aud,tenant,subject,roles,attrs):
    priv=RSA.import_key((Path(root)/'demo-idp.pem').read_bytes(),passphrase=password);now=int(time.time())
    return mint(priv,'demo-idp',{'iss':issuer,'aud':aud,'sub':subject,'tenant':tenant,'iat':now,'exp':now+900,'roles':roles,'attributes':attrs})
