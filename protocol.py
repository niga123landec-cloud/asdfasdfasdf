import base64
import datetime
import re
import time
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature
from store import Rejected, sha

PROTOCOL_VERSION = 1


def timestamp_nonce(timestamp, nonce):
    if not isinstance(timestamp, str) or not re.fullmatch(r'[0-9]{10,12}', timestamp):
        raise Rejected('timestamp_invalid', 400)
    if abs(int(timestamp)-int(time.time())) > 90:
        raise Rejected('timestamp_out_of_range')
    if not isinstance(nonce,str) or not re.fullmatch(r'[0-9a-f]{32}',nonce):
        raise Rejected('nonce_invalid',400)


def certificate(pem):
    try:
        if not isinstance(pem,str) or len(pem)>16384:
            raise ValueError()
        cert = x509.load_pem_x509_certificate(pem.encode('ascii'))
        key = cert.public_key()
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve,ec.SECP256R1):
            raise ValueError()
        now = datetime.datetime.now(datetime.timezone.utc)
        if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
            raise ValueError()
        canonical = cert.public_bytes(serialization.Encoding.PEM).decode('ascii')
        return key, cert.fingerprint(hashes.SHA256()).hex(), canonical
    except (ValueError,TypeError,UnicodeError):
        raise Rejected('certificate_invalid',400)


def verify(key, message, signature):
    try:
        if not isinstance(signature,str) or len(signature)>256:
            raise ValueError()
        decoded = base64.b64decode(signature,validate=True)
        key.verify(decoded,message,ec.ECDSA(hashes.SHA256()))
    except (ValueError,TypeError,InvalidSignature):
        raise Rejected('signature_invalid')


def activation_message(code, fingerprint, installation, timestamp, nonce):
    return '\n'.join(('BRIDGE-ACTIVATE-V1',sha(code),fingerprint,installation,timestamp,nonce)).encode('ascii')


def request_message(token, method, target, timestamp, nonce, body):
    return '\n'.join(('BRIDGE-REQUEST-V1',sha(token),method,target,timestamp,nonce,sha(body))).encode('utf-8')


def check_activation(body):
    if not isinstance(body,dict):
        raise Rejected('request_invalid',400)
    code = body.get('code')
    installation = body.get('installation_id')
    if not isinstance(code,str) or not 16 <= len(code) <= 256:
        raise Rejected('code_invalid',400)
    if not isinstance(installation,str) or not re.fullmatch(r'[0-9a-f]{32}',installation):
        raise Rejected('installation_id_invalid',400)
    timestamp_nonce(body.get('timestamp'),body.get('nonce'))
    key, fingerprint, pem = certificate(body.get('certificate_pem'))
    verify(key,activation_message(code,fingerprint,installation,body['timestamp'],body['nonce']),body.get('signature'))
    return code, fingerprint, pem, installation, body['nonce']


def check_request(store, token, method, target, body, headers):
    timestamp,nonce = headers.get('timestamp'),headers.get('nonce')
    timestamp_nonce(timestamp,nonce)
    session = store.session(token)
    key,_,_ = certificate(session['pem'])
    verify(key,request_message(token,method,target,timestamp,nonce,body),headers.get('signature'))
    return store.accept_request(token,nonce)
