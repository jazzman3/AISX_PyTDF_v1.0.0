"""Cryptographic primitives; PyCryptodome uses native C, not Rust."""
import base64, json, hashlib, hmac, re
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Random import get_random_bytes

FORMAT='aisx-pytdf/1'; MAX_FILE=32*1024*1024
ID=re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$')
def ident(v):
    if not isinstance(v,str) or not ID.fullmatch(v): raise ValueError('invalid identifier')
    return v

def canonical(v): return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def no_duplicates(pairs):
    d={}
    for k,v in pairs:
        if k in d: raise ValueError('duplicate JSON key')
        d[k]=v
    return d
def parse(raw): return json.loads(raw,object_pairs_hook=no_duplicates,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid number')))
def b64(v): return base64.b64encode(v).decode('ascii')
def un64(v, size=None):
    if not isinstance(v,str): raise ValueError('invalid base64')
    b=base64.b64decode(v,validate=True)
    if size is not None and len(b)!=size: raise ValueError('invalid length')
    return b

def digest(v): return hashlib.sha256(v).hexdigest()
def public_key(pem):
    k=RSA.import_key(pem)
    if k.has_private() or k.size_in_bits() not in (3072,4096): raise ValueError('public RSA 3072–4096 required')
    return k

def wrap(key,pub): return PKCS1_OAEP.new(pub,hashAlgo=SHA256,label=b'AISX-PyTDF-v1').encrypt(key)
def unwrap(wrapped,priv): return PKCS1_OAEP.new(priv,hashAlgo=SHA256,label=b'AISX-PyTDF-v1').decrypt(wrapped)
def binding(key,manifest): return hmac.new(key,b'AISX-PyTDF-policy-v1\0'+canonical({k:v for k,v in manifest.items() if k!='binding'}),hashlib.sha256).hexdigest()
def header(m): return {k:m[k] for k in ('format','document','tenant','policy','revision','kid','nonce')}
def encrypt(data,policy,key_info,doc):
    if len(data)>MAX_FILE: raise ValueError('file too large')
    key=get_random_bytes(32); nonce=get_random_bytes(12)
    m={'format':FORMAT,'document':ident(doc),'tenant':ident(policy['tenant']),'policy':ident(policy['id']),'revision':policy['revision'],'kid':ident(key_info['kid']),'nonce':b64(nonce)}
    cipher=AES.new(key,AES.MODE_GCM,nonce=nonce,mac_len=16); cipher.update(canonical(header(m)))
    ct,tag=cipher.encrypt_and_digest(data)
    m.update({'wrapped':b64(wrap(key,public_key(key_info['pem']))),'tag':b64(tag),'cipher_sha256':digest(ct)})
    m['binding']=binding(key,m)
    return m,ct

def validate_manifest(m):
    if not isinstance(m,dict) or set(m)!={'format','document','tenant','policy','revision','kid','nonce','wrapped','tag','cipher_sha256','binding'} or m['format']!=FORMAT: raise ValueError('unsupported manifest')
    for f in ('document','tenant','policy','kid'): ident(m[f])
    if type(m['revision']) is not int or not 1<=m['revision']<=2**31: raise ValueError('bad revision')
    un64(m['nonce'],12); un64(m['tag'],16)
    if len(un64(m['wrapped'])) not in (384,512): raise ValueError('bad wrapped key')
    for f in ('cipher_sha256','binding'):
        if not isinstance(m[f],str) or not re.fullmatch('[0-9a-f]{64}',m[f]): raise ValueError('invalid digest')
    return m

def decrypt(m,ct,key):
    validate_manifest(m)
    if len(key)!=32 or not hmac.compare_digest(m['binding'],binding(key,m)) or not hmac.compare_digest(m['cipher_sha256'],digest(ct)): raise ValueError('integrity failure')
    c=AES.new(key,AES.MODE_GCM,nonce=un64(m['nonce'],12),mac_len=16); c.update(canonical(header(m)))
    return c.decrypt_and_verify(ct,un64(m['tag'],16))
