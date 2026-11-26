"""License login using the existing client's challenge-response, without GUI capture."""
import hashlib
import hmac
import json
import re
import secrets
import time
import protocol
from store import Rejected,sha


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()


def message(kind,identity,timestamp,nonce,native,pending_id=''):
    return '\n'.join((kind,identity,pending_id,timestamp,nonce,sha(canonical(native)))).encode()


def initialize(store):
    with store.connect() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS native_login_challenges(
            id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, certificate_pem TEXT NOT NULL,
            installation_id TEXT NOT NULL, native_nonce TEXT NOT NULL, device_fingerprint TEXT,
            expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0)''')


def challenge(store,body):
    protocol.timestamp_nonce(body.get('timestamp'),body.get('nonce'))
    key,fingerprint,pem=protocol.certificate(body.get('certificate_pem'))
    installation=body.get('installation_id')
    native=body.get('client_request')
    if not isinstance(installation,str) or not re.fullmatch('[0-9a-f]{32}',installation) or not isinstance(native,dict):
        raise Rejected('native_request_invalid',400)
    protocol.verify(key,message('BRIDGE-NATIVE-CHALLENGE-V1',fingerprint,body['timestamp'],body['nonce'],native),body.get('signature'))
    pending=secrets.token_urlsafe(24);native_nonce=secrets.token_hex(32);now=int(time.time())
    device=native.get('fingerprint')
    if device is not None and (not isinstance(device,str) or len(device)>512):
        raise Rejected('fingerprint_invalid',400)
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        store.use_nonce(db,'preauth:'+fingerprint,body['nonce'],now)
        db.execute('DELETE FROM native_login_challenges WHERE expires_at<?',(now,))
        db.execute('INSERT INTO native_login_challenges VALUES(?,?,?,?,?,?,?,0)',
                   (pending,fingerprint,pem,installation,native_nonce,device,now+90))
    return dict(status='ok',pending_id=pending,client_response=dict(nonce=native_nonce,server_timestamp=now))


def validate(store,body):
    pending_id=body.get('pending_id');native=body.get('client_request')
    if not isinstance(pending_id,str) or len(pending_id)>128 or not isinstance(native,dict):
        raise Rejected('native_request_invalid',400)
    protocol.timestamp_nonce(body.get('timestamp'),body.get('nonce'))
    now=int(time.time())
    with store.connect() as db:
        row=db.execute('SELECT * FROM native_login_challenges WHERE id=?',(pending_id,)).fetchone()
    if not row or row['expires_at']<=now or row['used']:
        raise Rejected('native_challenge_invalid')
    key,fingerprint,pem=protocol.certificate(row['certificate_pem'])
    protocol.verify(key,message('BRIDGE-NATIVE-VALIDATE-V1',fingerprint,body['timestamp'],body['nonce'],native,pending_id),body.get('signature'))
    digest=native.get('key_hash') or native.get('auto_credential_hash')
    nonce=native.get('nonce');device=native.get('fingerprint');timestamp=native.get('timestamp');response=native.get('response')
    if not isinstance(digest,str) or not re.fullmatch('[0-9a-f]{64}',digest):raise Rejected('license_invalid')
    if nonce!=row['native_nonce'] or not isinstance(device,str) or len(device)>512:raise Rejected('native_challenge_mismatch')
    if row['device_fingerprint'] and device!=row['device_fingerprint']:raise Rejected('native_fingerprint_mismatch')
    if not isinstance(timestamp,str) or not timestamp.isdigit() or abs(int(timestamp)-now)>90:raise Rejected('native_timestamp_invalid')
    expected=hmac.new(bytes.fromhex(digest),(nonce+device+timestamp).encode(),hashlib.sha256).hexdigest()
    if not isinstance(response,str) or not hmac.compare_digest(expected,response):raise Rejected('native_response_invalid')
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        license_row=db.execute('SELECT * FROM license_codes WHERE code_hash=?',(digest,)).fetchone()
        store.check_license(license_row,now)
        changed=db.execute('UPDATE native_login_challenges SET used=1 WHERE id=? AND used=0 AND expires_at>?',(pending_id,now))
        if changed.rowcount!=1:raise Rejected('native_challenge_replayed',409)
        store.use_nonce(db,'preauth:'+fingerprint,body['nonce'],now)
    return store.activate_digest(digest,fingerprint,pem,row['installation_id'],body['nonce'])
