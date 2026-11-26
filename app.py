from http import HTTPStatus
from pathlib import Path
import json
import logging
import os
import time
from cryptography.hazmat.primitives import serialization
from admin import data_directory
from store import Store,Rejected
import protocol

log=logging.getLogger('host')
MAX_BODY=16*1024*1024


class Host:
    def __init__(self,directory,assets):
        # Import only after the persistent location and asset root are configured.
        os.environ['DATA_DIR']=str(Path(directory).resolve())
        os.environ['ASSET_DIR']=str(Path(assets).resolve())
        self.store=Store(directory)
        import native_login
        native_login.initialize(self.store)
        self.assets=Path(assets)
        from native import HostState
        self.native=HostState(self.store,self.assets)

    def __call__(self,environ,start_response):
        def respond(status,body,headers=()):
            if not isinstance(body,bytes):body=json.dumps(body,separators=(',',':')).encode()
            result=[('Content-Type','application/json'),('Content-Length',str(len(body))),('Cache-Control','no-store')]
            result.extend(headers)
            start_response(f'{status} {HTTPStatus(status).phrase}',result)
            return [body]
        try:
            method=environ.get('REQUEST_METHOD','GET')
            path=environ.get('PATH_INFO','/')
            query=environ.get('QUERY_STRING','')
            target=environ.get('RAW_URI') or (path+('?' + query if query else ''))
            if method=='GET' and path=='/health':
                with self.store.connect() as db:db.execute('SELECT 1').fetchone()
                return respond(200,dict(status='ok',protocol_version=1))
            if method=='GET' and path=='/bridge/v1/info':
                key=self.native.signer.private_key.public_key()
                return respond(200,dict(protocol_version=1,native_login_version=1,profile_limit=5,
                    signing_key_id=self.native.signer.key_id,
                    signing_public_key_pem=key.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
                    certificate_registration='activation',proof_algorithm='ECDSA-P256-SHA256-DER'))
            if method not in ('POST','GET'):raise Rejected('method_not_allowed',405)
            if environ.get('HTTP_TRANSFER_ENCODING'):raise Rejected('transfer_encoding_not_supported',400)
            try:length=int(environ.get('CONTENT_LENGTH') or '0')
            except ValueError:raise Rejected('content_length_invalid',400)
            if not 0<=length<=MAX_BODY:raise Rejected('request_too_large',413)
            body=environ['wsgi.input'].read(length)
            if len(body)!=length:raise Rejected('incomplete_body',400)
            if path=='/bridge/v1/activate' and method=='POST':
                if length>32768:raise Rejected('request_too_large',413)
                self.store.rate_limit_activation(environ.get('REMOTE_ADDR','unknown'))
                try:request=json.loads(body)
                except (ValueError,UnicodeError):raise Rejected('request_invalid',400)
                values=protocol.check_activation(request)
                return respond(200,self.store.activate(*values))
            if path in ('/bridge/v1/native-login/challenge','/bridge/v1/native-login/validate') and method=='POST':
                if length>32768:raise Rejected('request_too_large',413)
                self.store.rate_limit_activation(environ.get('REMOTE_ADDR','unknown'))
                try:request=json.loads(body)
                except (ValueError,UnicodeError):raise Rejected('request_invalid',400)
                if not isinstance(request,dict):raise Rejected('request_invalid',400)
                import native_login
                action=native_login.challenge if path.endswith('/challenge') else native_login.validate
                return respond(200,action(self.store,request))
            authorization=environ.get('HTTP_AUTHORIZATION','')
            if not authorization.startswith('Bearer ') or not 32<=len(authorization[7:])<=256:
                raise Rejected('bridge_authentication_required',401)
            token=authorization[7:]
            session=protocol.check_request(self.store,token,method,target,body,{
                'timestamp':environ.get('HTTP_X_BRIDGE_TIMESTAMP'),
                'nonce':environ.get('HTTP_X_BRIDGE_NONCE'),
                'signature':environ.get('HTTP_X_BRIDGE_SIGNATURE')})
            if path=='/bridge/v1/status' and method=='GET':
                return respond(200,dict(status='ok',license_expires_at=session['license_expires_at'],
                    session_expires_at=session['expires_at'],certificate_fingerprint=session['fingerprint']))
            if path=='/bridge/v1/refresh' and method=='POST':
                return respond(200,self.store.refresh(token))
            if not path.startswith('/api/v1/') or method!='POST':raise Rejected('not_found',404)
            # Preserve native JSON exactly but reject malformed requests before handing them off.
            try:request=json.loads(body)
            except (ValueError,UnicodeError):raise Rejected('request_invalid',400)
            if not isinstance(request,dict):raise Rejected('request_invalid',400)
            if path=='/api/v1/payload/fetch':
                payload=self.assets/'payload.bin'
                if not payload.is_file():raise Rejected('payload_not_uploaded',503)
                stream=payload.open('rb')
                start_response('200 OK',[('Content-Type','application/octet-stream'),('Content-Length',str(payload.stat().st_size)),('Cache-Control','no-store')])
                def chunks():
                    try:
                        while True:
                            chunk=stream.read(262144)
                            if not chunk:break
                            yield chunk
                    finally:stream.close()
                return chunks()
            from native import dispatch
            status,headers,response=dispatch(self.native,session['license_id'],method,target,body)
            start_response(f'{status} {HTTPStatus(status).phrase}',headers+[('Cache-Control','no-store')])
            return [response]
        except Rejected as error:
            return respond(error.status,dict(status='error',reason_code=error.reason))
        except Exception:
            log.exception('Request failed; request bodies and credentials are not logged')
            return respond(500,dict(status='error',reason_code='internal_error'))


def create_app():
    assets=Path(os.environ.get('ASSET_DIR',Path(__file__).parent/'assets')).resolve()
    return Host(data_directory(),assets)
