import argparse,os,json,sys
from pathlib import Path
from .admin import rotate,demo,demo_token
from .store import Store,audit_verify
from .client import Client,read_container
from .server import create_app
def main():
    p=argparse.ArgumentParser(description='AISX PyTDF');p.add_argument('--url',default=os.getenv('PYTDF_URL','https://localhost'));p.add_argument('--loopback-http',action='store_true')
    s=p.add_subparsers(dest='cmd',required=True)
    s.add_parser('demo-init');r=s.add_parser('rotate-key');r.add_argument('kid')
    r=s.add_parser('demo-token');r.add_argument('subject');r.add_argument('--tenant',default='demo');r.add_argument('--role',action='append',default=[]);r.add_argument('--attr',action='append',default=[])
    r=s.add_parser('serve-dev');r.add_argument('--port',type=int,default=8080)
    r=s.add_parser('publish-policy');r.add_argument('id');r.add_argument('rules_json')
    r=s.add_parser('revoke-policy');r.add_argument('id');r.add_argument('revision',type=int)
    r=s.add_parser('protect');r.add_argument('source');r.add_argument('dest');r.add_argument('policy')
    r=s.add_parser('recover');r.add_argument('source');r.add_argument('dest')
    r=s.add_parser('inspect');r.add_argument('source')
    s.add_parser('audit');s.add_parser('verify-audit')
    a=p.parse_args()
    if a.cmd in ('demo-init','rotate-key','demo-token','verify-audit','serve-dev'):
        root=Path(os.environ['PYTDF_STATE'])
        if a.cmd=='verify-audit':
            with Store(root/'state.db').tx() as db:ok,seq,head=audit_verify(db)
            print(json.dumps({'valid':ok,'seq':seq,'head':head}));return 0 if ok else 1
        pw=os.environ['PYTDF_KAS_PASSPHRASE']
        if a.cmd=='rotate-key':rotate(root,pw,a.kid);return 0
        if a.cmd in ('demo-init','demo-token','serve-dev') and os.environ.get('PYTDF_DEMO')!='1':raise ValueError('explicit PYTDF_DEMO=1 required')
        if a.cmd=='demo-init':demo(root,pw);return 0
        if a.cmd=='demo-token':print(demo_token(root,pw,os.environ['PYTDF_ISSUER'],os.environ['PYTDF_AUDIENCE'],a.tenant,a.subject,a.role,a.attr));return 0
        from wsgiref.simple_server import make_server
        with make_server('127.0.0.1',a.port,create_app()) as server:server.serve_forever()
        return 0
    if a.cmd=='inspect':m,_=read_container(a.source);print(json.dumps(m,indent=2));return 0
    c=Client(a.url,os.environ['PYTDF_TOKEN'],a.loopback_http)
    if a.cmd=='publish-policy':v=c.call('/v1/policies',{'id':a.id,'rules':json.loads(a.rules_json)})
    elif a.cmd=='revoke-policy':v=c.call('/v1/policies/revoke',{'id':a.id,'revision':a.revision})
    elif a.cmd=='protect':v=c.protect(a.source,a.dest,a.policy)
    elif a.cmd=='recover':v=c.recover(a.source,a.dest)
    else:v=c.call('/v1/audit')
    print(json.dumps(v,indent=2));return 0
if __name__=='__main__':
    try:sys.exit(main())
    except (ValueError,RuntimeError,OSError,KeyError) as e:print('Error:',e,file=sys.stderr);sys.exit(1)
