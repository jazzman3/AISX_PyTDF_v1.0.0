"""Offline JWKS snapshot for a single explicitly configured OIDC issuer. RS256 only."""
import time,base64,re
from Crypto.PublicKey import RSA
from Crypto.Hash import SHA256
from Crypto.Signature import pkcs1_15
from .crypto import parse,ident,canonical

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()
def ub64(s):
    if not isinstance(s,str) or not re.fullmatch('[A-Za-z0-9_-]+',s): raise ValueError('invalid JWT encoding')
    return base64.urlsafe_b64decode(s+'='*((-len(s))%4))
def jwk(pub,kid):
    def enc(n): return b64u(n.to_bytes((n.bit_length()+7)//8,'big'))
    return {'kty':'RSA','kid':kid,'use':'sig','alg':'RS256','n':enc(pub.n),'e':enc(pub.e)}
def mint(priv,kid,claims):
    head=b64u(canonical({'alg':'RS256','kid':kid,'typ':'JWT'})); body=b64u(canonical(claims)); message=(head+'.'+body).encode()
    return message.decode()+'.'+b64u(pkcs1_15.new(priv).sign(SHA256.new(message)))
class Identity:
    def __init__(self,issuer,audience,jwks): self.issuer=issuer;self.audience=audience;self.jwks=jwks
    def verify(self,token):
        if len(token)>16000: raise ValueError('token too large')
        a,b,c=token.split('.'); head=parse(ub64(a)); claims=parse(ub64(b))
        if head.get('alg')!='RS256' or set(head)-{'alg','kid','typ'} or head.get('typ','JWT') not in ('JWT','at+jwt'): raise ValueError('unsupported header')
        kid=ident(head['kid']); keys=[k for k in parse(self.jwks.read_bytes())['keys'] if k.get('kid')==kid and k.get('kty')=='RSA' and k.get('alg','RS256')=='RS256' and k.get('use','sig')=='sig']
        if len(keys)!=1: raise ValueError('unknown signing key')
        k=keys[0]; pub=RSA.construct((int.from_bytes(ub64(k['n']),'big'),int.from_bytes(ub64(k['e']),'big')))
        if not 2048<=pub.size_in_bits()<=4096: raise ValueError('bad signing key')
        pkcs1_15.new(pub).verify(SHA256.new((a+'.'+b).encode()),ub64(c))
        now=int(time.time()); aud=claims.get('aud'); aud=[aud] if isinstance(aud,str) else aud
        if claims.get('iss')!=self.issuer or not isinstance(aud,list) or self.audience not in aud: raise ValueError('issuer/audience mismatch')
        for field in ('exp','iat'):
            if type(claims.get(field)) is not int: raise ValueError('missing time claim')
        if claims['exp']<=now or claims['iat']>now+30 or not 0<claims['exp']-claims['iat']<=3600: raise ValueError('expired or invalid lifetime')
        if 'nbf' in claims and (type(claims['nbf']) is not int or claims['nbf']>now+30): raise ValueError('not yet valid')
        sub=ident(claims['sub']); tenant=ident(claims['tenant']); roles=claims.get('roles',[]); attrs=claims.get('attributes',[])
        for v in (roles,attrs):
            if not isinstance(v,list) or len(v)>128 or any(not isinstance(x,str) or not 1<=len(x)<=256 for x in v): raise ValueError('bad claims')
        return {'sub':sub,'tenant':tenant,'roles':set(roles),'attributes':set(attrs)}
