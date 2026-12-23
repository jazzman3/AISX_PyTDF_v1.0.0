import unittest,tempfile,threading,time,os,json,zipfile
from pathlib import Path
from wsgiref.simple_server import make_server,WSGIRequestHandler
from Crypto.PublicKey import RSA
from pytdf.admin import demo,demo_token,rotate
from pytdf.server import App
from pytdf.client import Client,read_container
from pytdf.crypto import *
from pytdf.identity import mint
from pytdf.store import audit_verify
class Quiet(WSGIRequestHandler):
    def log_message(self,*args):pass
class System(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.root=Path(cls.tmp.name)/'state';cls.pw='test-only-'+('x'*32)
        cls.issuer='https://idp.example.test';cls.aud='pytdf';demo(cls.root,cls.pw)
        cls.app=App(cls.root,cls.pw,cls.issuer,cls.aud)
        cls.http=make_server('127.0.0.1',0,cls.app,handler_class=Quiet);cls.thread=threading.Thread(target=cls.http.serve_forever,daemon=True);cls.thread.start();cls.url=f'http://127.0.0.1:{cls.http.server_port}'
        cls.admin=cls.client('admin',['policy-admin']);cls.reader=cls.client('alice',['encrypt','decrypt'],['project:alpha','clearance:secret']);cls.denied=cls.client('bob',['decrypt'],['project:alpha']);cls.audit=cls.client('audit',['auditor'])
        cls.admin.call('/v1/policies',{'id':'secret','rules':{'all':['project:alpha','clearance:secret'],'any':[],'deny':['suspended']}})
        cls.source=Path(cls.tmp.name)/'original';cls.source.write_bytes(b'private bytes\0\xff'*700)
        cls.protected=Path(cls.tmp.name)/'protected.tdf';cls.reader.protect(cls.source,cls.protected,'secret');cls.m,cls.ct=read_container(cls.protected);cls.ephemeral=RSA.generate(3072)
    @classmethod
    def client(cls,subject,roles,attrs=(),tenant='a'):
        return Client(cls.url,demo_token(cls.root,cls.pw,cls.issuer,cls.aud,tenant,subject,roles,list(attrs)),True)
    @classmethod
    def tearDownClass(cls):cls.http.shutdown();cls.thread.join();cls.http.server_close();cls.tmp.cleanup()
    def rewrap(self,c,m):
        return c.call('/v1/kas/rewrap',{'manifest':m,'recipient':self.ephemeral.public_key().export_key().decode()})
    def test_01_roundtrip(self):
        out=Path(self.tmp.name)/'recovered';self.reader.recover(self.protected,out);self.assertEqual(out.read_bytes(),self.source.read_bytes())
    def test_02_unauthorised_attributes(self):
        with self.assertRaisesRegex(RuntimeError,'403'):self.rewrap(self.denied,self.m)
    def test_03_tenant_isolation(self):
        c=self.client('alice',['decrypt'],['project:alpha','clearance:secret'],'b')
        with self.assertRaisesRegex(RuntimeError,'403'):self.rewrap(c,self.m)
    def test_04_explicit_deny(self):
        c=self.client('eve',['decrypt'],['project:alpha','clearance:secret','suspended'])
        with self.assertRaisesRegex(RuntimeError,'403'):self.rewrap(c,self.m)
    def test_05_role_separation(self):
        with self.assertRaisesRegex(RuntimeError,'403'):self.reader.call('/v1/policies',{'id':'bad','rules':{'all':['x'],'any':[],'deny':[]}})
    def test_06_policy_tamper(self):
        self.admin.call('/v1/policies',{'id':'weak','rules':{'all':['project:alpha'],'any':[],'deny':[]}})
        with self.assertRaisesRegex(RuntimeError,'403'):self.rewrap(self.denied,dict(self.m,policy='weak'))
    def test_07_binding_tamper(self):
        with self.assertRaisesRegex(RuntimeError,'403'):self.rewrap(self.reader,dict(self.m,binding='0'*64))
    def test_08_cipher_tamper(self):
        k=unwrap(un64(self.rewrap(self.reader,self.m)['wrapped']),self.ephemeral)
        with self.assertRaises(ValueError):decrypt(self.m,bytes([self.ct[0]^1])+self.ct[1:],k)
    def test_09_wrong_recipient(self):
        r=self.rewrap(self.reader,self.m)
        with self.assertRaises(ValueError):unwrap(un64(r['wrapped']),RSA.generate(3072))
    def test_10_invalid_jwt(self):
        c=Client(self.url,'not.a.token',True)
        with self.assertRaisesRegex(RuntimeError,'401'):c.call('/v1/kas/public-key')
    def test_11_expired_jwt(self):
        priv=RSA.import_key((self.root/'demo-idp.pem').read_bytes(),passphrase=self.pw);now=int(time.time())
        token=mint(priv,'demo-idp',{'iss':self.issuer,'aud':self.aud,'sub':'alice','tenant':'a','roles':['encrypt'],'iat':now-600,'exp':now-1})
        with self.assertRaisesRegex(RuntimeError,'401'):Client(self.url,token,True).call('/v1/kas/public-key')
    def test_12_wrong_audience(self):
        t=demo_token(self.root,self.pw,self.issuer,'wrong','a','alice',['encrypt'],[])
        with self.assertRaisesRegex(RuntimeError,'401'):Client(self.url,t,True).call('/v1/kas/public-key')
    def test_13_unknown_key(self):
        with self.assertRaisesRegex(RuntimeError,'403'):self.rewrap(self.reader,dict(self.m,kid='unknown'))
    def test_14_no_overwrite(self):
        with self.assertRaises(FileExistsError):self.reader.protect(self.source,self.protected,'secret')
    def test_15_archive_extra_member(self):
        p=Path(self.tmp.name)/'bad.zip'
        with zipfile.ZipFile(p,'w') as z:z.writestr('../file',b'x');z.writestr('manifest.json',canonical(self.m));z.writestr('0.payload',self.ct)
        with self.assertRaises(ValueError):read_container(p)
    def test_16_audit(self):
        events=self.audit.call('/v1/audit')['events'];self.assertTrue(any(e['outcome']=='deny' for e in events))
        with self.app.db.tx() as db:self.assertTrue(audit_verify(db)[0])
    def test_17_https_default(self):
        with self.assertRaises(ValueError):Client(self.url,'test')
    def test_18_revoke(self):
        self.admin.call('/v1/policies/revoke',{'id':'secret','revision':1})
        with self.assertRaisesRegex(RuntimeError,'403'):self.rewrap(self.reader,self.m)
    def test_19_revision_and_rotation(self):
        r=self.admin.call('/v1/policies',{'id':'secret','rules':{'all':['project:alpha'],'any':[],'deny':[]}});self.assertEqual(r['revision'],2)
        p=Path(self.tmp.name)/'new.tdf';m=self.reader.protect(self.source,p,'secret')
        rotate(self.root,self.pw,'kas-v2')
        self.assertEqual(self.reader.call('/v1/kas/public-key')['kid'],'kas-v2')
        self.assertIsNotNone(self.rewrap(self.reader,m))
        with self.assertRaisesRegex(RuntimeError,'403'):self.rewrap(self.reader,self.m)
    def test_20_audit_tamper(self):
        with self.app.db.tx() as db:
            db.execute("UPDATE audit SET outcome='altered' WHERE seq=1")
            self.assertFalse(audit_verify(db)[0])
            db.execute("UPDATE audit SET outcome='allow' WHERE seq=1")
if __name__=='__main__':unittest.main()
