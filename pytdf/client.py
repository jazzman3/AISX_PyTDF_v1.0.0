"""Client-side protected container, bounded IO, no extraction or plaintext upload."""
import urllib.request,urllib.error,urllib.parse,ssl,zipfile,os,tempfile
from pathlib import Path
from uuid import uuid4
from Crypto.PublicKey import RSA
from .crypto import *
class Client:
    def __init__(self,url,token,allow_loopback=False):
        p=urllib.parse.urlsplit(url)
        if p.username or p.password or p.query or p.fragment or p.path not in ('','/'):raise ValueError('invalid service origin')
        if p.scheme!='https' and not (allow_loopback and p.scheme=='http' and p.hostname in ('127.0.0.1','localhost','::1')):raise ValueError('HTTPS required')
        self.base=url.rstrip('/');self.token=token
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*args,**kwargs):raise ValueError('redirect rejected')
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    def call(self,path,data=None):
        req=urllib.request.Request(self.base+path,data=None if data is None else canonical(data),headers={'Authorization':'Bearer '+self.token,'Content-Type':'application/json'},method='GET' if data is None else 'POST')
        try:
            with self.opener.open(req,timeout=20) as r:
                b=r.read(1024*1024+1)
                if len(b)>1024*1024:raise ValueError('response too large')
                return parse(b)
        except urllib.error.HTTPError as e:raise RuntimeError(f'service returned HTTP {e.code}') from None
    def protect(self,source,dest,policy):
        with open(source,'rb') as f:data=f.read(MAX_FILE+1)
        m,ct=encrypt(data,self.call('/v1/policies/'+ident(policy)),self.call('/v1/kas/public-key'),uuid4().hex)
        dest=Path(dest);fd,tmp=tempfile.mkstemp(dir=dest.parent);os.close(fd)
        try:
            with zipfile.ZipFile(tmp,'w',compression=zipfile.ZIP_STORED) as z:z.writestr('manifest.json',canonical(m));z.writestr('0.payload',ct)
            os.link(tmp,dest)  # no overwrite
        finally:os.unlink(tmp)
        return m
    def recover(self,source,dest):
        m,ct=read_container(source)
        if not hmac.compare_digest(m['cipher_sha256'],digest(ct)):raise ValueError('payload digest mismatch')
        recipient=RSA.generate(3072)
        r=self.call('/v1/kas/rewrap',{'manifest':m,'recipient':recipient.public_key().export_key().decode()})
        if not hmac.compare_digest(r['manifest_sha256'],digest(canonical(m))):raise ValueError('response mismatch')
        key=unwrap(un64(r['wrapped']),recipient);data=decrypt(m,ct,key)
        dest=Path(dest);fd,tmp=tempfile.mkstemp(dir=dest.parent)
        try:
            with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
            os.link(tmp,dest)
        finally:os.unlink(tmp)
        return m

def read_container(source):
    # bound archive size before opening, require exactly two stored members
    if Path(source).stat().st_size>MAX_FILE+65536:raise ValueError('container exceeds limit')
    with zipfile.ZipFile(source) as z:
        infos=z.infolist()
        if len(infos)!=2 or {x.filename for x in infos}!={'manifest.json','0.payload'}:raise ValueError('unexpected members')
        for i in infos:
            limit=16384 if i.filename=='manifest.json' else MAX_FILE
            if i.compress_type!=zipfile.ZIP_STORED or i.file_size>limit or i.compress_size!=i.file_size or i.flag_bits&1:raise ValueError('unsupported member')
        return validate_manifest(parse(z.read('manifest.json'))),z.read('0.payload')
