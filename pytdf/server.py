"""Python WSGI service: PAP, PDP, PIP (identity), and KAS."""
import os,logging,hmac
from pathlib import Path
from Crypto.PublicKey import RSA
from .crypto import canonical,parse,ident,validate_manifest,un64,unwrap,wrap,public_key,b64,binding,digest
from .identity import Identity
from .store import Store,rules,permits,audit
LOG=logging.getLogger('pytdf')
class HTTPError(Exception):
    def __init__(self,status,message):self.status=status;self.message=message
def require(p,role):
    if role not in p['roles']:raise HTTPError(403,'forbidden')
def config():
    root=Path(os.environ['PYTDF_STATE']).resolve()
    password=os.environ['PYTDF_KAS_PASSPHRASE']
    if len(password)<24:raise ValueError('KAS passphrase must have at least 24 characters')
    issuer=os.environ['PYTDF_ISSUER'];aud=os.environ['PYTDF_AUDIENCE']
    if os.environ.get('PYTDF_DEMO')!='1':
        if not issuer.startswith('https://'):raise ValueError('HTTPS OIDC issuer required')
        if (root/'demo-idp.pem').exists():raise ValueError('demo identity material forbidden in production')
    return root,password,issuer,aud
class App:
    def __init__(self,root,password,issuer,audience):
        self.root=Path(root);self.password=password;self.db=Store(self.root/'state.db');self.db.init()
        self.identity=Identity(issuer,audience,self.root/'jwks.json')
        self.key(self.active());parse((self.root/'jwks.json').read_bytes())
    def key(self,kid):
        k=RSA.import_key((self.root/'keys'/ (ident(kid)+'.pem')).read_bytes(),passphrase=self.password)
        if not k.has_private() or k.size_in_bits() not in (3072,4096):raise ValueError('invalid KAS key')
        return k
    def active(self):return ident((self.root/'active-kid').read_text().strip())
    def __call__(self,environ,start):
        try:
            method=environ['REQUEST_METHOD'];path=environ['PATH_INFO']
            if path=='/health' and method=='GET':
                if not (self.root/'keys'/(self.active()+'.pem')).is_file() or not (self.root/'jwks.json').is_file():raise HTTPError(503,'not ready')
                status,result=200,{'status':'ok','format':'aisx-pytdf/1'}
            else:
                auth=environ.get('HTTP_AUTHORIZATION','')
                if not auth.startswith('Bearer '):raise HTTPError(401,'authentication required')
                try:p=self.identity.verify(auth[7:])
                except Exception:raise HTTPError(401,'invalid access token')
                data={}
                if method=='POST':
                    if environ.get('CONTENT_TYPE','').split(';')[0]!='application/json':raise HTTPError(415,'JSON required')
                    try:n=int(environ.get('CONTENT_LENGTH',''))
                    except ValueError:raise HTTPError(411,'content length required')
                    if not 0<n<=65536:raise HTTPError(413,'request too large')
                    data=parse(environ['wsgi.input'].read(n))
                    if not isinstance(data,dict):raise ValueError('object required')
                status,result=self.route(p,method,path,data)
        except HTTPError as e:status,result=e.status,{'error':e.message}
        except (ValueError,KeyError,TypeError,IndexError,UnicodeError):status,result=400,{'error':'invalid request'}
        except Exception:LOG.exception('service error');status,result=503,{'error':'service unavailable'}
        from http import HTTPStatus
        raw=canonical(result);start(f'{status} {HTTPStatus(status).phrase}',[('Content-Type','application/json'),('Content-Length',str(len(raw))),('Cache-Control','no-store'),('X-Content-Type-Options','nosniff')]);return [raw]
    def route(self,p,method,path,d):
        tenant=p['tenant']; actor=p['sub']
        if method=='GET' and path=='/v1/kas/public-key':
            require(p,'encrypt');kid=self.active();return 200,{'kid':kid,'pem':self.key(kid).public_key().export_key().decode()}
        if method=='POST' and path=='/v1/policies':
            require(p,'policy-admin');pid=ident(d['id']);r=rules(d['rules'])
            if set(d)!={'id','rules'}:raise ValueError()
            with self.db.tx() as db:
                last=db.execute('SELECT MAX(revision) FROM policies WHERE tenant=? AND id=?',(tenant,pid)).fetchone()[0] or 0
                if last:db.execute('UPDATE policies SET revoked=1 WHERE tenant=? AND id=?',(tenant,pid))
                db.execute('INSERT INTO policies(tenant,id,revision,rules) VALUES(?,?,?,?)',(tenant,pid,last+1,canonical(r).decode()))
                audit(db,p,'policy.publish',pid,'allow')
            return 201,{'tenant':tenant,'id':pid,'revision':last+1,'rules':r}
        if method=='GET' and path.startswith('/v1/policies/'):
            require(p,'encrypt');pid=ident(path.split('/')[-1])
            with self.db.tx() as db:
                row=db.execute('SELECT * FROM policies WHERE tenant=? AND id=? AND revoked=0 ORDER BY revision DESC LIMIT 1',(tenant,pid)).fetchone()
            if not row:raise HTTPError(404,'policy not available')
            return 200,{'tenant':tenant,'id':pid,'revision':row['revision']}
        if method=='POST' and path=='/v1/policies/revoke':
            require(p,'policy-admin');pid=ident(d['id']);rev=d['revision']
            if type(rev)is not int or rev<1:raise ValueError()
            with self.db.tx() as db:
                changed=db.execute('UPDATE policies SET revoked=1 WHERE tenant=? AND id=? AND revision=? AND revoked=0',(tenant,pid,rev)).rowcount
                audit(db,p,'policy.revoke',pid,'allow' if changed else 'deny')
            if not changed:raise HTTPError(404,'active policy not found')
            return 200,{'revoked':True}
        if method=='POST' and path=='/v1/authorization/decision':
            require(p,'decrypt');pid=ident(d['id']);rev=d['revision']
            if type(rev)is not int or rev<1:raise ValueError()
            with self.db.tx() as db:
                row=db.execute('SELECT * FROM policies WHERE tenant=? AND id=? AND revision=?',(tenant,pid,rev)).fetchone()
                allowed=bool(row and not row['revoked'] and permits(parse(row['rules']),p['attributes']))
                audit(db,p,'authorization.decision',pid,'allow' if allowed else 'deny')
            return 200,{'allowed':allowed,'action':'decrypt','policy':pid,'revision':rev}
        if method=='POST' and path=='/v1/kas/rewrap':
            require(p,'decrypt');m=validate_manifest(d['manifest']);pub=public_key(d['recipient'].encode());resource=m['document']
            result=None
            with self.db.tx() as db:
                row=db.execute('SELECT * FROM policies WHERE tenant=? AND id=? AND revision=?',(tenant,m['policy'],m['revision'])).fetchone()
                if m['tenant']==tenant and row and not row['revoked'] and permits(parse(row['rules']),p['attributes']):
                    try:
                        key=unwrap(un64(m['wrapped']),self.key(m['kid']))
                        if len(key)==32 and hmac.compare_digest(m['binding'],binding(key,m)):
                            result={'wrapped':b64(wrap(key,pub)),'manifest_sha256':digest(canonical(m))}
                    except (ValueError,OSError):pass
                audit(db,p,'kas.rewrap',resource,'allow' if result else 'deny')
            if not result:raise HTTPError(403,'key access denied')
            return 200,result
        if method=='GET' and path=='/v1/audit':
            require(p,'auditor')
            with self.db.tx() as db:
                rows=[{k:r[k] for k in ('seq','tenant','actor','event','resource','outcome','ts')} for r in db.execute('SELECT * FROM audit WHERE tenant=? ORDER BY seq DESC LIMIT 200',(tenant,))]
            return 200,{'events':rows}
        raise HTTPError(404,'not found')
def create_app():return App(*config())
