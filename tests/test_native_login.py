import base64
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sys
import time
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_host as fixtures
Client=fixtures.Client
invoke=fixtures.invoke
import native_login


def packet(client,kind,native,pending=''):
    timestamp=str(int(time.time()));nonce=secrets.token_hex(16)
    result=dict(client_request=native,timestamp=timestamp,nonce=nonce,
        signature=client.sign(native_login.message(kind,client.fingerprint,timestamp,nonce,native,pending)))
    if pending:result['pending_id']=pending
    else:result.update(certificate_pem=client.pem,installation_id=client.installation)
    return result


class NativeLoginTests(unittest.TestCase):
    setUp=fixtures.HostTests.setUp
    tearDown=fixtures.HostTests.tearDown
    def test_native_manual_login(self):
        fp=secrets.token_hex(32)
        challenge=invoke(self.app,'/bridge/v1/native-login/challenge',packet(self.client,'BRIDGE-NATIVE-CHALLENGE-V1',{'fingerprint':fp}))
        self.assertEqual(challenge['status'],200)
        pending=challenge['json']['pending_id'];nonce=challenge['json']['client_response']['nonce']
        timestamp=str(int(time.time()));digest=hashlib.sha256(self.code.encode()).hexdigest()
        native=dict(key_hash=digest,nonce=nonce,fingerprint=fp,timestamp=timestamp,
                    response=hmac.new(bytes.fromhex(digest),(nonce+fp+timestamp).encode(),hashlib.sha256).hexdigest())
        invalid=dict(native,response='0'*64)
        self.assertEqual(invoke(self.app,'/bridge/v1/native-login/validate',packet(self.client,'BRIDGE-NATIVE-VALIDATE-V1',invalid,pending))['status'],403)
        with self.app.store.connect() as db:self.assertIsNone(db.execute('SELECT activated_at FROM license_codes').fetchone()[0])
        result=invoke(self.app,'/bridge/v1/native-login/validate',packet(self.client,'BRIDGE-NATIVE-VALIDATE-V1',native,pending))
        self.assertEqual(result['status'],200)
        self.client.token=result['json']['bridge_token']
        self.assertEqual(self.client.request(self.app,'/api/v1/auth/validate',native)['status'],200)
        self.assertEqual(invoke(self.app,'/bridge/v1/native-login/validate',packet(self.client,'BRIDGE-NATIVE-VALIDATE-V1',native,pending))['status'],403)

    def test_native_challenge_binds_certificate(self):
        first=invoke(self.app,'/bridge/v1/native-login/challenge',packet(self.client,'BRIDGE-NATIVE-CHALLENGE-V1',{}))
        other=Client();pending=first['json']['pending_id'];nonce=first['json']['client_response']['nonce']
        digest=hashlib.sha256(self.code.encode()).hexdigest();fp='fp';ts=str(int(time.time()))
        native=dict(auto_credential_hash=digest,nonce=nonce,fingerprint=fp,timestamp=ts,
                    response=hmac.new(bytes.fromhex(digest),(nonce+fp+ts).encode(),hashlib.sha256).hexdigest())
        result=invoke(self.app,'/bridge/v1/native-login/validate',packet(other,'BRIDGE-NATIVE-VALIDATE-V1',native,pending))
        self.assertEqual(result['status'],403)


if __name__=='__main__':unittest.main()
