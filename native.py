import base64
import datetime
import io
import json
import logging
import os
from pathlib import Path
import secrets
import threading
from types import SimpleNamespace
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import engine

log=logging.getLogger('host')


def encode(value):
    if isinstance(value,datetime.datetime):return {'t':'datetime','v':value.isoformat()}
    if isinstance(value,dict):return {'t':'dict','v':[[encode(k),encode(v)] for k,v in value.items()]}
    if isinstance(value,(tuple,set,list)):return {'t':type(value).__name__,'v':[encode(x) for x in value]}
    if isinstance(value,bytes):return {'t':'bytes','v':base64.b64encode(value).decode()}
    if value is None or isinstance(value,(str,int,float,bool)):return value
    raise TypeError('Unsupported persisted state type')


def decode(value):
    if not isinstance(value,dict):return value
    kind,items=value['t'],value['v']
    if kind=='datetime':return datetime.datetime.fromisoformat(items)
    if kind=='dict':return {decode(k):decode(v) for k,v in items}
    if kind=='list':return [decode(x) for x in items]
    if kind=='tuple':return tuple(decode(x) for x in items)
    if kind=='set':return set(decode(x) for x in items)
    if kind=='bytes':return base64.b64decode(items,validate=True)
    raise ValueError('Invalid persisted state')


def secret_file(path):
    try:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    except FileExistsError:
        value=path.read_bytes()
    else:
        value=secrets.token_bytes(32)
        with os.fdopen(fd,'wb') as stream:stream.write(value)
    if len(value)!=32:raise RuntimeError('Invalid persistent server secret')
    return value


class HostState(engine.ServerState):
    def __init__(self,store,assets):
        engine.BASE_DIR=store.directory
        engine.ASSET_DIR=Path(assets)
        self.store=store
        self.current_license=None
        self.native_owners={}
        self.request_lock=threading.RLock()
        self.state_key=secret_file(store.directory/'state.key')
        signer=engine.LocalSigner(store.directory/'signing')
        signer.hmac_secret=secret_file(store.directory/'lease.key')
        super().__init__('dynamic',engine.load_replay_fixtures(),assets/'payload.bin',signer,store.directory/'unused.log')
        self.backup_api=engine.BackupAPI(store.path,self.storage_owner)
        self._initialize_profile_tables()
        self.restore()

    def _bind_profile_owner(self,fingerprint,credential):
        return self.current_license or fingerprint

    def _resolve_profile_owner(self,fingerprint,token=None):
        return self.native_owners.get(token) or self.current_license or fingerprint

    def authenticate_backup_session(self,token):
        if self.current_license is None or self.native_owners.get(token)!=self.current_license:
            return None
        return super().authenticate_backup_session(token)

    def storage_owner(self,token):
        if self.authenticate_backup_session(token) is None:return None
        return self.native_owners[token]

    def remember_backup_session(self,response,request):
        super().remember_backup_session(response,request)
        for field in ('session_token','payload_session_token'):
            token=response.get(field)
            if token in self.backup_sessions:
                self.native_owners[token]=self.current_license

    def log_event(self,method,path,request,status,note):
        # Do not record request bodies, authorization codes, tickets or tokens.
        log.info('%s %s -> %s %s',method,path.split('?',1)[0],status,note)

    def persist(self):
        now=engine.utc_now()
        expired=[token for token,(_,expiry) in self.backup_sessions.items() if expiry<=now]
        for token in expired:
            self.backup_sessions.pop(token,None);self.operation_sessions.pop(token,None);self.native_owners.pop(token,None)
        self.operation_results={k:v for k,v in self.operation_results.items() if k[0] in self.backup_sessions}
        self.component_grants={k:v for k,v in self.component_grants.items() if v.get('expiry',now)>now}
        data={name:getattr(self,name) for name in ('backup_sessions','operation_sessions','operation_results','component_grants','native_owners')}
        raw=json.dumps(encode(data),separators=(',',':')).encode()
        nonce=secrets.token_bytes(12)
        encrypted=nonce+AESGCM(self.state_key).encrypt(nonce,raw,b'host-native-state-v1')
        with self.store.connect() as db:
            db.execute('INSERT INTO host_state VALUES(1,?) ON CONFLICT(id) DO UPDATE SET encrypted=excluded.encrypted',(encrypted,))

    def restore(self):
        with self.store.connect() as db:row=db.execute('SELECT encrypted FROM host_state WHERE id=1').fetchone()
        if not row:return
        data=row[0]
        restored=decode(json.loads(AESGCM(self.state_key).decrypt(data[:12],data[12:],b'host-native-state-v1')))
        for name in ('backup_sessions','operation_sessions','operation_results','component_grants','native_owners'):
            setattr(self,name,restored[name])


class MemorySocket:
    def __init__(self,request):self.input=io.BytesIO(request);self.output=io.BytesIO()
    def makefile(self,mode,*args,**kwargs):return self.input
    def sendall(self,data):self.output.write(data)


def dispatch(state,license_id,method,target,body):
    if any(c in target for c in ('\r','\n',' ')):raise ValueError('Invalid request target')
    wire=(f'{method} {target} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n').encode('ascii')+body
    sock=MemorySocket(wire)
    with state.request_lock:
        state.current_license='license:'+str(license_id)
        try:
            engine.make_handler(state)(sock,('127.0.0.1',0),SimpleNamespace())
            response=sock.output.getvalue()
            state.persist()
        finally:
            state.current_license=None
    head,separator,payload=response.partition(b'\r\n\r\n')
    if not separator:raise RuntimeError('Native handler did not produce an HTTP response')
    lines=head.decode('iso-8859-1').split('\r\n')
    status=int(lines[0].split(' ',2)[1])
    headers=[]
    for line in lines[1:]:
        name,value=line.split(':',1)
        if name.lower() in ('content-type','content-length'):
            headers.append((name,value.strip()))
    return status,headers,payload
