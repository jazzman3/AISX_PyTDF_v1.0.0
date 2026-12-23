import sqlite3,time,hmac
from contextlib import contextmanager
from .crypto import canonical,parse,digest,ident
SCHEMA='''CREATE TABLE IF NOT EXISTS policies(tenant TEXT,id TEXT,revision INTEGER,rules TEXT,revoked INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(tenant,id,revision));
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT,tenant TEXT,actor TEXT,event TEXT,resource TEXT,outcome TEXT,ts INTEGER,prev TEXT,hash TEXT);'''
class Store:
    def __init__(self,path): self.path=path
    @contextmanager
    def tx(self):
        db=sqlite3.connect(self.path,timeout=10,isolation_level=None);db.row_factory=sqlite3.Row
        try:
            db.execute('PRAGMA busy_timeout=10000');db.execute('BEGIN IMMEDIATE');yield db;db.commit()
        except BaseException: db.rollback();raise
        finally: db.close()
    def init(self):
        db=sqlite3.connect(self.path);db.execute('PRAGMA journal_mode=WAL');db.executescript(SCHEMA);db.close()

def rules(v):
    if not isinstance(v,dict) or set(v)!={'all','any','deny'}: raise ValueError('expected all, any, deny')
    for x in v.values():
        if not isinstance(x,list) or len(x)>64 or any(not isinstance(a,str) or not 1<=len(a)<=256 for a in x) or len(set(x))!=len(x):raise ValueError('invalid rule values')
    if not v['all'] and not v['any']: raise ValueError('at least one positive attribute required')
    return v

def permits(r,attrs):return not bool(set(r['deny'])&attrs) and set(r['all'])<=attrs and (not r['any'] or bool(set(r['any'])&attrs))

def audit(db,p,event,resource,outcome):
    prev=db.execute('SELECT hash FROM audit ORDER BY seq DESC LIMIT 1').fetchone(); prev=prev[0] if prev else '0'*64
    row={'tenant':p['tenant'],'actor':p['sub'],'event':event,'resource':resource,'outcome':outcome,'ts':int(time.time()),'prev':prev}; h=digest(canonical(row))
    db.execute('INSERT INTO audit(tenant,actor,event,resource,outcome,ts,prev,hash) VALUES(:tenant,:actor,:event,:resource,:outcome,:ts,:prev,:hash)',dict(row,hash=h))

def audit_verify(db):
    prev='0'*64; seq=0
    for row in db.execute('SELECT * FROM audit ORDER BY seq'):
        d=dict(row); s=d.pop('seq'); h=d.pop('hash')
        if s!=seq+1 or d['prev']!=prev or not hmac.compare_digest(h,digest(canonical(d))):return False,seq,prev
        prev=h;seq=s
    return True,seq,prev
