from contextlib import contextmanager
from pathlib import Path
import hashlib
import secrets
import sqlite3
import time


def sha(value):
    return hashlib.sha256(value.encode() if isinstance(value, str) else value).hexdigest()


class Rejected(Exception):
    def __init__(self, reason, status=403):
        self.reason, self.status = reason, status


class Store:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / 'host.sqlite'
        with self.connect() as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.executescript('''
                CREATE TABLE IF NOT EXISTS license_codes(
                    id INTEGER PRIMARY KEY, code_hash TEXT UNIQUE NOT NULL,
                    duration_seconds INTEGER NOT NULL CHECK(duration_seconds>0),
                    created_at INTEGER NOT NULL, activated_at INTEGER, expires_at INTEGER,
                    revoked INTEGER NOT NULL DEFAULT 0, label TEXT NOT NULL DEFAULT '');
                CREATE TABLE IF NOT EXISTS bridge_certificates(
                    fingerprint TEXT PRIMARY KEY, pem TEXT NOT NULL, first_seen INTEGER NOT NULL,
                    last_seen INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS bridge_installations(
                    license_id INTEGER NOT NULL, fingerprint TEXT NOT NULL, installation_id TEXT NOT NULL,
                    first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
                    PRIMARY KEY(license_id,fingerprint,installation_id));
                CREATE TABLE IF NOT EXISTS bridge_sessions(
                    token_hash TEXT PRIMARY KEY, license_id INTEGER NOT NULL,
                    fingerprint TEXT NOT NULL, installation_id TEXT NOT NULL,
                    created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS bridge_nonces(
                    scope TEXT NOT NULL, nonce TEXT NOT NULL, seen_at INTEGER NOT NULL,
                    PRIMARY KEY(scope,nonce));
                CREATE TABLE IF NOT EXISTS activation_rates(
                    source TEXT NOT NULL, bucket INTEGER NOT NULL, attempts INTEGER NOT NULL,
                    PRIMARY KEY(source,bucket));
                CREATE TABLE IF NOT EXISTS host_state(id INTEGER PRIMARY KEY CHECK(id=1), encrypted BLOB NOT NULL);
            ''')

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA busy_timeout=30000')
        try:
            with db:
                yield db
        finally:
            db.close()

    def create_code(self, days, label='', supplied=None):
        if type(days) is not int or not 1 <= days <= 36500:
            raise ValueError('days must be between 1 and 36500')
        code = supplied or secrets.token_hex(32)
        if not isinstance(code, str) or not 16 <= len(code) <= 256 or code != code.strip():
            raise ValueError('code must contain 16..256 characters without surrounding spaces')
        with self.connect() as db:
            cursor = db.execute('INSERT INTO license_codes(code_hash,duration_seconds,created_at,label) VALUES(?,?,?,?)',
                                (sha(code), days*86400, int(time.time()), label))
        return cursor.lastrowid, code

    def rate_limit_activation(self, source):
        bucket = int(time.time()) // 60
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM activation_rates WHERE bucket<?', (bucket-10,))
            db.execute('INSERT INTO activation_rates VALUES(?,?,1) ON CONFLICT(source,bucket) DO UPDATE SET attempts=attempts+1', (source,bucket))
            count = db.execute('SELECT attempts FROM activation_rates WHERE source=? AND bucket=?', (source,bucket)).fetchone()[0]
        if count > 60:
            raise Rejected('activation_rate_limited', 429)

    @staticmethod
    def check_license(row, now):
        if row is None or row['revoked']:
            raise Rejected('license_invalid')
        if row['expires_at'] is not None and row['expires_at'] <= now:
            raise Rejected('license_expired')

    @staticmethod
    def use_nonce(db, scope, nonce, now):
        db.execute('DELETE FROM bridge_nonces WHERE seen_at<?', (now-300,))
        try:
            db.execute('INSERT INTO bridge_nonces VALUES(?,?,?)', (scope,nonce,now))
        except sqlite3.IntegrityError:
            raise Rejected('request_replayed', 409)

    def activate(self, code, fingerprint, pem, installation, nonce):
        return self.activate_digest(sha(code),fingerprint,pem,installation,nonce)

    def activate_digest(self, code_digest, fingerprint, pem, installation, nonce):
        now = int(time.time())
        token = secrets.token_urlsafe(48)
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT * FROM license_codes WHERE code_hash=?', (code_digest,)).fetchone()
            self.check_license(row, now)
            certificate = db.execute('SELECT * FROM bridge_certificates WHERE fingerprint=?', (fingerprint,)).fetchone()
            if certificate and certificate['revoked']:
                raise Rejected('certificate_revoked')
            self.use_nonce(db, 'activate:'+str(row['id']), nonce, now)
            activated = row['activated_at'] if row['activated_at'] is not None else now
            expires = row['expires_at'] if row['expires_at'] is not None else now+row['duration_seconds']
            db.execute('UPDATE license_codes SET activated_at=?,expires_at=? WHERE id=?', (activated,expires,row['id']))
            db.execute('INSERT INTO bridge_certificates VALUES(?,?,?,?,0) ON CONFLICT(fingerprint) DO UPDATE SET last_seen=excluded.last_seen', (fingerprint,pem,now,now))
            db.execute('INSERT INTO bridge_installations VALUES(?,?,?,?,?) ON CONFLICT(license_id,fingerprint,installation_id) DO UPDATE SET last_seen=excluded.last_seen', (row['id'],fingerprint,installation,now,now))
            db.execute('DELETE FROM bridge_sessions WHERE expires_at<=?', (now,))
            session_expiry = min(expires,now+86400)
            db.execute('INSERT INTO bridge_sessions VALUES(?,?,?,?,?,?)', (sha(token),row['id'],fingerprint,installation,now,session_expiry))
        return dict(status='ok', bridge_token=token, session_expires_at=session_expiry,
                    license_expires_at=expires, activated_at=activated, certificate_fingerprint=fingerprint)

    def session(self, token):
        now = int(time.time())
        with self.connect() as db:
            row = db.execute('''SELECT s.*,c.pem,c.revoked AS certificate_revoked,
                l.revoked,l.expires_at AS license_expires_at
                FROM bridge_sessions s JOIN bridge_certificates c ON c.fingerprint=s.fingerprint
                JOIN license_codes l ON l.id=s.license_id WHERE token_hash=?''', (sha(token),)).fetchone()
        if row is None or row['expires_at'] <= now:
            raise Rejected('bridge_session_invalid', 401)
        if row['revoked'] or row['certificate_revoked'] or row['license_expires_at'] <= now:
            raise Rejected('license_or_certificate_inactive')
        return dict(row)

    def accept_request(self, token, nonce):
        row = self.session(token)
        now = int(time.time())
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            self.use_nonce(db, 'session:'+sha(token), nonce, now)
            db.execute('UPDATE bridge_certificates SET last_seen=? WHERE fingerprint=?', (now,row['fingerprint']))
            db.execute('UPDATE bridge_installations SET last_seen=? WHERE license_id=? AND fingerprint=? AND installation_id=?',
                       (now,row['license_id'],row['fingerprint'],row['installation_id']))
        return row

    def refresh(self, token):
        row=self.session(token)
        now=int(time.time());fresh=secrets.token_urlsafe(48)
        expires=min(row['license_expires_at'],now+86400)
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT INTO bridge_sessions VALUES(?,?,?,?,?,?)',
                       (sha(fresh),row['license_id'],row['fingerprint'],row['installation_id'],now,expires))
            db.execute('UPDATE bridge_sessions SET expires_at=min(expires_at,?) WHERE token_hash=?',(now+300,sha(token)))
        return dict(status='ok',bridge_token=fresh,session_expires_at=expires,
                    license_expires_at=row['license_expires_at'],certificate_fingerprint=row['fingerprint'])
