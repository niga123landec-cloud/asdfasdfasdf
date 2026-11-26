import base64
from concurrent.futures import ThreadPoolExecutor
import datetime
import io
import json
from pathlib import Path
import secrets
import sys
import tempfile
import time
import unittest
import os
import subprocess
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app import Host
import protocol
from store import Store,Rejected


def invoke(app,path,body=None,headers=None,method='POST'):
    raw=body if isinstance(body,bytes) else json.dumps(body or {},separators=(',',':')).encode()
    if method=='GET':raw=b''
    environ={'REQUEST_METHOD':method,'PATH_INFO':path,'QUERY_STRING':'','CONTENT_LENGTH':str(len(raw)),
             'wsgi.input':io.BytesIO(raw),'REMOTE_ADDR':'127.0.0.1'}
    environ.update(headers or {})
    result={}
    def start(status,headers):result.update(status=int(status.split()[0]),headers=dict(headers))
    iterable=app(environ,start)
    try:result['body']=b''.join(iterable)
    finally:
        if hasattr(iterable,'close'):iterable.close()
    try:result['json']=json.loads(result['body'])
    except ValueError:pass
    return result


class Client:
    def __init__(self):
        self.key=ec.generate_private_key(ec.SECP256R1())
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Local Bridge Test')])
        now=datetime.datetime.now(datetime.timezone.utc)
        self.cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(self.key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+datetime.timedelta(days=10)).sign(self.key,hashes.SHA256())
        self.pem=self.cert.public_bytes(serialization.Encoding.PEM).decode()
        self.fingerprint=self.cert.fingerprint(hashes.SHA256()).hex()
        self.installation=secrets.token_hex(16)
        self.token=None

    def sign(self,message):return base64.b64encode(self.key.sign(message,ec.ECDSA(hashes.SHA256()))).decode()

    def activation(self,code):
        timestamp=str(int(time.time()));nonce=secrets.token_hex(16)
        return dict(code=code,certificate_pem=self.pem,installation_id=self.installation,
                    timestamp=timestamp,nonce=nonce,signature=self.sign(protocol.activation_message(code,self.fingerprint,self.installation,timestamp,nonce)))

    def activate(self,app,code):
        response=invoke(app,'/bridge/v1/activate',self.activation(code))
        if response['status']==200:self.token=response['json']['bridge_token']
        return response

    def wire(self,path,body=None,method='POST'):
        raw=json.dumps(body or {},separators=(',',':')).encode() if method=='POST' else b''
        timestamp=str(int(time.time()));nonce=secrets.token_hex(16)
        headers={'HTTP_AUTHORIZATION':'Bearer '+self.token,'HTTP_X_BRIDGE_TIMESTAMP':timestamp,
                 'HTTP_X_BRIDGE_NONCE':nonce,'HTTP_X_BRIDGE_SIGNATURE':self.sign(protocol.request_message(self.token,method,path,timestamp,nonce,raw))}
        return raw,headers

    def request(self,app,path,body=None,method='POST'):
        raw,headers=self.wire(path,body,method)
        return invoke(app,path,raw,headers,method)


class HostTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.directory=Path(self.tmp.name)/'data'
        self.assets=Path(self.tmp.name)/'assets';self.assets.mkdir()
        (self.assets/'payload.bin').write_bytes(b'MZ-test-payload')
        self.app=Host(self.directory,self.assets)
        self.identifier,self.code=self.app.store.create_code(30,'test')
        self.client=Client()

    def tearDown(self):self.tmp.cleanup()

    def login(self,client=None,code=None):
        client=client or self.client
        self.assertEqual(client.activate(self.app,code or self.code)['status'],200)
        result=client.request(self.app,'/api/v1/auth/validate',{'fingerprint':'same-device-fingerprint'})
        self.assertEqual(result['status'],200,result.get('json'))
        return result['json']

    def test_activation_and_expiry_start_once(self):
        with self.app.store.connect() as db:
            db.execute('UPDATE license_codes SET created_at=?',(int(time.time())-2000000,))
            self.assertIsNone(db.execute('SELECT activated_at FROM license_codes').fetchone()[0])
        first=self.client.activate(self.app,self.code)
        self.assertEqual(first['status'],200)
        value=first['json'];self.assertLess(abs(value['activated_at']-time.time()),5)
        self.assertEqual(value['license_expires_at']-value['activated_at'],30*86400)
        other=Client();second=other.activate(self.app,self.code)
        self.assertEqual(second['json']['activated_at'],value['activated_at'])
        self.assertEqual(second['json']['license_expires_at'],value['license_expires_at'])
        with self.app.store.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM bridge_certificates').fetchone()[0],2)
            self.assertNotIn(self.code,str(db.execute('SELECT * FROM license_codes').fetchone()[:]))

    def test_invalid_proof_does_not_activate(self):
        body=self.client.activation(self.code);body['signature']='AAAA'
        self.assertEqual(invoke(self.app,'/bridge/v1/activate',body)['status'],403)
        with self.app.store.connect() as db:self.assertIsNone(db.execute('SELECT activated_at FROM license_codes').fetchone()[0])

    def test_direct_access_and_replay_and_tamper(self):
        self.assertEqual(invoke(self.app,'/api/v1/auth/validate',{})['status'],401)
        self.login()
        path='/api/v1/auth/challenge';body,headers=self.client.wire(path)
        self.assertEqual(invoke(self.app,path,body,headers)['status'],200)
        self.assertEqual(invoke(self.app,path,body,headers)['status'],409)
        body,headers=self.client.wire(path)
        self.assertEqual(invoke(self.app,path,b'{"altered":true}',headers)['status'],403)
        headers['HTTP_X_BRIDGE_TIMESTAMP']=str(int(time.time())-1000)
        self.assertEqual(invoke(self.app,path,body,headers)['status'],403)

    def test_native_compatibility_storage_limit_and_isolation(self):
        native=self.login();token=native['session_token']
        self.assertTrue(native['lease']['features']['driver_load'])
        path='/api/v1/identity-profile/resolve'
        ids=[]
        for i in range(5):
            r=self.client.request(self.app,path,dict(session_token=token,mode='create_new',name=str(i),payload='HWIDPROFILEv2\nTEST\t1\t41\n'))
            self.assertEqual(r['status'],200,r.get('json'));ids.append(r['json']['profile_id'])
        full=self.client.request(self.app,path,dict(session_token=token,mode='create_new',payload='HWIDPROFILEv2\nTEST\t1\t42\n'))
        self.assertEqual(full['status'],409)
        self.assertEqual(self.client.request(self.app,path,dict(session_token=token,mode='delete',profile_id=ids[0]))['status'],200)
        with self.app.store.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM identity_profiles').fetchone()[0],5)
            self.assertEqual(db.execute('SELECT count(*) FROM identity_profiles WHERE archived=1').fetchone()[0],1)
        # The backup engine uses the same license owner, not a spoofable fingerprint.
        self.app.native.backup_api.put_backup('license:'+str(self.identifier),payload='test-backup',components={'core':True})
        backup=self.client.request(self.app,'/api/v1/hwid-backup/status',dict(session_token=token))
        self.assertTrue(backup['json']['exists'])
        other_id,other_code=self.app.store.create_code(10);other=Client();other_native=self.login(other,other_code)
        stolen=other.request(self.app,path,dict(session_token=token,mode='list'))
        self.assertEqual(stolen['status'],401)
        own=other.request(self.app,path,dict(session_token=other_native['session_token'],mode='list'))
        self.assertEqual(own['json']['slots'],[])
        self.assertFalse(other.request(self.app,'/api/v1/hwid-backup/status',dict(session_token=other_native['session_token']))['json']['exists'])
        own_backup=Client();self.assertEqual(own_backup.activate(self.app,self.code)['status'],200)
        renewed=own_backup.request(self.app,'/api/v1/auth/validate',{'fingerprint':'different-new-pc'})
        own_list=own_backup.request(self.app,path,dict(session_token=renewed['json']['session_token'],mode='list'))
        self.assertEqual(len(own_list['json']['slots']),4)

    def test_restart_persists_sessions_keys_and_profiles(self):
        native=self.login();token=native['session_token'];key_id=self.app.native.signer.key_id
        path='/api/v1/identity-profile/resolve'
        self.client.request(self.app,path,dict(session_token=token,mode='create_new',payload='HWIDPROFILEv2\nTEST\t1\t41\n'))
        self.app=Host(self.directory,self.assets)
        self.assertEqual(self.app.native.signer.key_id,key_id)
        result=self.client.request(self.app,path,dict(session_token=token,mode='list'))
        self.assertEqual(result['status'],200,result.get('json'))
        self.assertEqual(len(result['json']['slots']),1)
        beat=self.client.request(self.app,'/api/v1/auth/heartbeat',dict(session_token=token,lease_token=native['lease']['lease_token']))
        self.assertEqual(beat['status'],200,beat.get('json'))

    def test_expiry_and_revocation_apply_to_existing_sessions(self):
        self.login()
        with self.app.store.connect() as db:db.execute('UPDATE license_codes SET expires_at=? WHERE id=?',(int(time.time())-1,self.identifier))
        self.assertEqual(self.client.request(self.app,'/api/v1/auth/challenge')['status'],403)
        self.assertEqual(self.client.activate(self.app,self.code)['status'],403)
        with self.app.store.connect() as db:db.execute('UPDATE license_codes SET expires_at=?,revoked=1 WHERE id=?',(int(time.time())+86400,self.identifier))
        self.assertEqual(self.client.request(self.app,'/api/v1/auth/challenge')['status'],403)

    def test_certificate_revocation(self):
        self.login()
        with self.app.store.connect() as db:db.execute('UPDATE bridge_certificates SET revoked=1 WHERE fingerprint=?',(self.client.fingerprint,))
        self.assertEqual(self.client.request(self.app,'/api/v1/auth/challenge')['status'],403)
        self.assertEqual(self.client.activate(self.app,self.code)['status'],403)

    def test_bridge_refresh_preserves_code_expiration(self):
        self.login();old=self.client.token
        before=self.app.store.session(old)
        result=self.client.request(self.app,'/bridge/v1/refresh')
        self.assertEqual(result['status'],200)
        self.client.token=result['json']['bridge_token']
        self.assertNotEqual(old,self.client.token)
        self.assertEqual(result['json']['license_expires_at'],before['license_expires_at'])
        self.assertEqual(self.client.request(self.app,'/bridge/v1/status',method='GET')['status'],200)
        self.assertLessEqual(self.app.store.session(old)['expires_at'],int(time.time())+300)

    def test_driver_and_filter_envelopes(self):
        import shutil
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        downloads=self.assets/'downloads';downloads.mkdir()
        supplied=Path(__file__).resolve().parents[1]/'assets'/'downloads'
        for filename in ('driver.sys','storage_filter.sys'):shutil.copyfile(supplied/filename,downloads/filename)
        native=self.login();token=native['session_token']
        for path,filename,context,ticket in (
            ('/api/v1/driver/fetch','driver.sys',b'pawyc-driver-fetch-aes256-v1',native['operation_tickets'][0]),
            ('/api/v1/filter/fetch','storage_filter.sys',b'pawyc-storage-filter-fetch-aes256-v1',native['operation_tickets'][1])):
            request=dict(session_token=token,lease_token=native['lease']['lease_token'],fingerprint='same-device-fingerprint',operation_ticket=ticket)
            result=self.client.request(self.app,path,request)
            self.assertEqual(result['status'],200,result.get('json'))
            blob=result['body'];self.assertEqual(blob[:5],b'PWDR\x01')
            key=HKDF(algorithm=hashes.SHA256(),length=32,salt=bytes.fromhex(native['driver_fetch_salt']),info=context).derive(token.encode())
            self.assertEqual(AESGCM(key).decrypt(blob[5:17],blob[33:]+blob[17:33],None),(downloads/filename).read_bytes())
            self.assertEqual(self.client.request(self.app,path,request)['status'],403)

    def test_binary_stream_requires_auth(self):
        self.assertEqual(invoke(self.app,'/api/v1/payload/fetch',{})['status'],401)
        self.login()
        result=self.client.request(self.app,'/api/v1/payload/fetch')
        self.assertEqual(result['body'],b'MZ-test-payload')

    def test_concurrent_first_activation_does_not_extend_duration(self):
        clients=[Client() for _ in range(8)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            results=list(pool.map(lambda client: client.activate(self.app,self.code),clients))
        self.assertTrue(all(r['status']==200 for r in results))
        self.assertEqual(len({r['json']['license_expires_at'] for r in results}),1)

    def test_admin_commands_use_persistent_database(self):
        project=Path(__file__).resolve().parents[1]
        environment=dict(os.environ,DATA_DIR=str(self.directory))
        def command(*args):
            result=subprocess.run([sys.executable,str(project/'admin.py'),*args],env=environment,cwd=project,
                                  capture_output=True,text=True,check=True)
            return result.stdout
        created=json.loads(command('create-code','--days','2'))
        self.assertEqual(len(created['code']),64)
        listed=json.loads(command('list-codes'))
        row=next(row for row in listed if row['id']==created['id'])
        self.assertIsNone(row['activated_at'])
        self.assertNotIn(created['code'],json.dumps(listed))
        command('extend-code','--id',str(created['id']),'--days','1')
        with self.app.store.connect() as db:
            self.assertEqual(db.execute('SELECT duration_seconds FROM license_codes WHERE id=?',(created['id'],)).fetchone()[0],3*86400)
        command('revoke-code','--id',str(created['id']))
        self.assertEqual(Client().activate(self.app,created['code'])['status'],403)

    def test_public_info_exposes_only_public_signing_key(self):
        info=invoke(self.app,'/bridge/v1/info',method='GET')
        self.assertEqual(info['status'],200)
        self.assertIn('BEGIN PUBLIC KEY',info['json']['signing_public_key_pem'])
        self.assertNotIn('PRIVATE KEY',info['body'].decode())

    def test_code_import_is_atomic(self):
        project=Path(__file__).resolve().parents[1]
        environment=dict(os.environ,DATA_DIR=str(self.directory))
        csv=Path(self.tmp.name)/'import.csv'
        fresh=secrets.token_hex(32)
        csv.write_text('code,days,label\n'+fresh+',7,new\n'+self.code+',30,duplicate\n',encoding='utf-8')
        result=subprocess.run([sys.executable,str(project/'admin.py'),'import-codes',str(csv)],
                              cwd=project,env=environment,capture_output=True,text=True)
        self.assertNotEqual(result.returncode,0)
        with self.app.store.connect() as db:self.assertEqual(db.execute('SELECT count(*) FROM license_codes').fetchone()[0],1)

    def test_persistent_volume_is_required_in_railway(self):
        from unittest.mock import patch
        from admin import data_directory
        with patch.dict(os.environ,{'DATA_DIR':str(self.directory),'RAILWAY_SERVICE_ID':'test-service'},clear=True):
            with self.assertRaises(RuntimeError):data_directory()

    def test_real_http_activation(self):
        import threading
        import urllib.request
        from wsgiref.simple_server import make_server,WSGIRequestHandler
        class Quiet(WSGIRequestHandler):
            def log_message(self,*args):pass
        server=make_server('127.0.0.1',0,self.app,handler_class=Quiet)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            body=json.dumps(self.client.activation(self.code)).encode()
            request=urllib.request.Request(f'http://127.0.0.1:{server.server_port}/bridge/v1/activate',body,
                                          {'Content-Type':'application/json'})
            with urllib.request.urlopen(request,timeout=5) as result:
                response=json.load(result)
            self.assertIn('bridge_token',response)
        finally:
            server.shutdown();server.server_close();thread.join(timeout=5)


if __name__=='__main__':unittest.main()
