#!/usr/bin/env python3
"""
Local HTTP/HTTPS API server on 127.0.0.1 for local development and testing.

Modes:
  - replay  (default): Serves built-in fixture responses; --log can override them.
  - dynamic          : Generates fresh tokens/timestamps and signs responses
                       with the local P-256 ES256-P1363 development key.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID


BASE_DIR = Path(os.environ["DATA_DIR"])
ASSET_DIR = Path(os.environ["ASSET_DIR"])
DEFAULT_LOG_PATH = BASE_DIR / "requests_log.jsonl"
DEFAULT_PAYLOAD_PATH = ASSET_DIR / "payload.bin"
DEFAULT_CERT_DIR = BASE_DIR / "local_certs"
MAX_IDENTITY_PROFILES = 5



def ensure_native_journal_storage() -> str:
    """Create the registry container required by the native client's journal writer.

    The client opens this key before mapping its driver. The client owns the
    journal contents, generation and read-back verification.
    """
    if os.name != "nt":
        return "not_applicable"
    import winreg
    path = r"SOFTWARE\Microsoft\WindowsBootSession"
    access = winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, access):
            return "available"
    except FileNotFoundError:
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, access):
            return "created"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def iso_z(dt: datetime.datetime, microseconds: bool = False) -> str:
    if microseconds:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False)


# Embedded copies of the five captured API response templates.
# Decode on each load so mutations cannot change the built-in defaults.
EMBEDDED_REPLAY_FIXTURES_JSON = '{"/api/v1/auth/challenge":{},"/api/v1/auth/validate":{},"/api/v1/releases/manifest":{"signed":{"_type":"release_manifest","spec_version":"1.0","version":1795522122950,"issued_at":"2026-11-24T12:08:42Z","expires_at":"2026-11-24T12:13:42Z","status":"ok","protocol_version":3,"components":[{"component":"loader","channel":"stable","release_id":1013,"version":"2.0.90","build_id":"loader_stable_2.0.90_20261123163753","artifact_sha256":"9bbd349c9ff919e39a1afebd1ab28ac155dfb2408aeb7c711959aafbcda7974d","artifact_size":12743168,"signer_spki_sha256":null,"min_loader_version":null,"min_payload_version":null},{"component":"payload","channel":"stable","release_id":1030,"version":"2.0.173","build_id":"payload_stable_2.0.173_20261124112930","artifact_sha256":"af1955c328c1849ce276ea204b8e132e55b0d6175c287303871c27220f31b295","artifact_size":32302592,"signer_spki_sha256":null,"min_loader_version":null,"min_payload_version":null,"driver_contract":{"manifest_schema":2,"driver_contract_version":1,"core_abi_min":3,"core_abi_max":3,"core_coverage_min":8,"core_coverage_max":8,"storage_filter_abi_min":1,"storage_filter_abi_max":1,"storage_filter_coverage_min":2,"storage_filter_coverage_max":3},"driver_contract_status":"present"}]}},"/api/v1/payload/prepare":{"status":"ok","payload_release_id":1030,"payload_version":"2.0.173","payload_build_id":"payload_stable_2.0.173_20261124112930","artifact_sha256":"af1955c328c1849ce276ea204b8e132e55b0d6175c287303871c27220f31b295","artifact_size":32302592,"message":null},"/api/v1/payload/launch-grant":{}}'


def load_replay_fixtures(log_path: Path | None = None) -> dict[str, dict[str, Any]]:
    """Load built-in templates, or read an explicitly supplied capture log.

    External logs retain their original parsing and validation behavior.
    """
    if log_path is None:
        return json.loads(EMBEDDED_REPLAY_FIXTURES_JSON)
    fixtures: dict[str, dict[str, Any]] = {}
    if not log_path.exists():
        raise FileNotFoundError(f"Log file not found: {log_path}")

    with log_path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            if obj.get("event") != "exchange":
                continue
            req = obj.get("request") or {}
            resp = obj.get("response") or {}
            path = req.get("path")
            resp_json = resp.get("json")
            if not path or resp.get("json_capture") != "captured" or not isinstance(resp_json, dict):
                continue
            # Skip redacted entries
            if any(v == "[REDACTED]" for v in resp_json.values()):
                continue
            fixtures[path] = resp_json

    required = [
        "/api/v1/auth/challenge",
        "/api/v1/auth/validate",
        "/api/v1/releases/manifest",
        "/api/v1/payload/prepare",
        "/api/v1/payload/launch-grant",
    ]
    missing = [p for p in required if p not in fixtures]
    if missing:
        raise RuntimeError(f"Missing captured responses in {log_path}: {missing}")
    return fixtures


def ensure_tls_cert(cert_dir: Path) -> tuple[Path, Path]:
    cert_dir.mkdir(parents=True, exist_ok=True)
    cert_path = cert_dir / "api.pawyc.cloud.crt"
    key_path = cert_dir / "api.pawyc.cloud.key"
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path

    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "api.pawyc.cloud"),
        ]
    )
    now = utc_now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("api.pawyc.cloud"),
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


class LocalSigner:
    """P-256 ES256-P1363 signer for dynamic mode."""

    def __init__(self, key_dir: Path) -> None:
        key_dir.mkdir(parents=True, exist_ok=True)
        pem_path = key_dir / "es256_signing_key.pem"
        if pem_path.exists():
            self.private_key = serialization.load_pem_private_key(
                pem_path.read_bytes(), password=None
            )
        else:
            self.private_key = ec.generate_private_key(ec.SECP256R1())
            pem_path.write_bytes(
                self.private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )

        nums = self.private_key.public_key().public_numbers()
        raw_xy = nums.x.to_bytes(32, "big") + nums.y.to_bytes(32, "big")
        self.pubkey_hex = raw_xy.hex()
        self.key_id = hashlib.sha256(raw_xy).hexdigest()
        self.hmac_secret = b"local-pawyc-dev-hs256-secret"

    def sign_canonical_es256_p1363(self, canonical_str: str) -> str:
        der_sig = self.private_key.sign(canonical_str.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        p1363 = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return b64url(p1363)

    def sign_jwt_hs256(self, header: dict[str, Any], payload: dict[str, Any]) -> str:
        h_b64 = b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        p_b64 = b64url(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        sig = hmac.new(self.hmac_secret, signing_input, hashlib.sha256).digest()
        return f"{h_b64}.{p_b64}.{b64url(sig)}"



# Embedded backup adapter. Kept in its own namespace to preserve server helpers.
import types as _backup_types
import threading as _backup_threading
_backup_module = _backup_types.ModuleType("_embedded_test_backup_api")
sys.modules[_backup_module.__name__] = _backup_module
exec(compile('"""Standalone backup adapter and recorded lease/profile diagnostics.\n\nAuthentication is supplied through BackupAPI(database_path, authenticate).\nProfile validation reports structural errors, not a verified client-compatible\nidentity-profile implementation. Lease signatures are not verified here.\n"""\n\n\n\nfrom collections import Counter\nfrom dataclasses import dataclass\nimport re\n\n\n@dataclass(frozen=True)\nclass BackupRecord:\n    tag: str\n    fields: tuple[str, ...]\n\n\ndef parse_payload(payload):\n    """Return records with their original text fields, including unknown tags.\n\n    The grammar comes from captured payloads. Validation of the original\n    executable\'s semantic rules is outside this structural parser.\n    """\n    if not isinstance(payload, str):\n        raise ValueError("Backup payload must be text")\n    lines = payload.splitlines()\n    if not lines or lines[0] != "HWIDBACKUPv2":\n        raise ValueError("Unsupported backup header")\n    records = []\n    for number, line in enumerate(lines[1:], start=2):\n        cells = line.split("\\t")\n        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", cells[0]):\n            raise ValueError(f"Invalid record tag on line {number}")\n        records.append(BackupRecord(cells[0], tuple(cells[1:])))\n    return records\n\n\ndef serialize_payload(records):\n    """Build tab-separated text. Original newline style is normalized to LF."""\n    lines = ["HWIDBACKUPv2"]\n    for record in records:\n        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", record.tag):\n            raise ValueError("Invalid record tag")\n        if any(not isinstance(field, str) or any(c in field for c in "\\t\\r\\n")\n               for field in record.fields):\n            raise ValueError("Fields must be strings without record delimiters")\n        lines.append("\\t".join((record.tag, *record.fields)))\n    return "\\n".join(lines) + "\\n"\n\n\ndef summarize_payload(payload):\n    records = parse_payload(payload)\n    return {\n        "format": "HWIDBACKUPv2",\n        "record_count": len(records),\n        "tag_counts": dict(Counter(record.tag for record in records)),\n        "components": [list(record.fields) for record in records if record.tag == "COMPONENT"],\n    }\n\n\ndef component_metadata(records):\n    """Derive the component summary shape present in the observed server response."""\n    statuses = {}\n    tags = set()\n    for record in records:\n        if record.tag == "COMPONENT":\n            if len(record.fields) != 2 or record.fields[0] in statuses:\n                raise ValueError("Invalid or duplicate component record")\n            statuses[record.fields[0]] = record.fields[1]\n        else:\n            if record.tag != "REGISTRY":\n                tags.add(record.tag)\n            if record.tag == "REGISTRY" and record.fields:\n                tags.add(record.fields[0])\n    if not statuses:\n        raise ValueError("Missing component records")\n    return {\n        "tags": sorted(tags),\n        "complete": all(statuses.get(name) == "captured" for name in ("USER_MODE", "REGISTRY_METADATA")),\n        "statuses": statuses,\n        "schema_version": 2,\n    }\n\n\ndef decode_hex_field(value):\n    """Decode a hexadecimal field without assuming its original registry type."""\n    if not isinstance(value, str) or len(value) % 2 or not re.fullmatch(r"[0-9A-Fa-f]*", value):\n        raise ValueError("Expected an even-length hexadecimal string")\n    return bytes.fromhex(value)\n\n\n\nfrom contextlib import contextmanager\nfrom datetime import datetime, timezone\nimport json\nimport sqlite3\nfrom uuid import uuid4\n\n\n\nMAX_BACKUP_BYTES = 2 * 1024 * 1024\n\n\ndef utc_now():\n    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")\n\n\ndef boolean(value):\n    if type(value) is bool:\n        return value\n    if value in ("true", "false"):\n        return value == "true"\n    raise ValueError("Expected a boolean or \'true\'/\'false\'")\n\n\nclass BackupAPI:\n    """authenticate(token) must return an account/device storage key, or None.\n\n    Use the same authenticated owner key when importing a backup with put_backup.\n    The opaque payload must come from that owner\'s real backup producer.\n    """\n\n    def __init__(self, database_path, authenticate):\n        self.database_path = str(database_path)\n        self.authenticate = authenticate\n        with self.connection() as db:\n            db.executescript("""\n                CREATE TABLE IF NOT EXISTS backups (\n                    owner TEXT PRIMARY KEY, document TEXT NOT NULL\n                );\n                CREATE TABLE IF NOT EXISTS restore_attempts (\n                    id TEXT PRIMARY KEY, owner TEXT NOT NULL, document TEXT NOT NULL,\n                    report TEXT, response TEXT\n                );\n            """)\n\n    @contextmanager\n    def connection(self):\n        db = sqlite3.connect(self.database_path, timeout=30)\n        try:\n            with db:\n                yield db\n        finally:\n            db.close()\n\n    def put_backup(self, owner, *, payload, components, schema_version=2,\n                   backup_cycle_id=None, created_at=None):\n        """Internal method for importing an existing backup for an authenticated owner."""\n        if not isinstance(owner, str) or not owner:\n            raise ValueError("owner must be a non-empty storage key")\n        if not isinstance(payload, str) or not payload:\n            raise ValueError("payload must contain a real backup")\n        if not isinstance(components, dict) or type(schema_version) is not int:\n            raise ValueError("Invalid backup metadata")\n        document = dict(payload=payload, components=components, schema_version=schema_version,\n                        backup_cycle_id=backup_cycle_id or uuid4().hex,\n                        created_at=created_at or utc_now())\n        encoded = json.dumps(document, allow_nan=False)\n        with self.connection() as db:\n            db.execute("INSERT INTO backups(owner, document) VALUES (?, ?) "\n                       "ON CONFLICT(owner) DO UPDATE SET document=excluded.document", (owner, encoded))\n        return document["backup_cycle_id"]\n\n    def handle(self, method, path, body):\n        """Return (HTTP status, JSON object) for a parsed JSON request body.\n\n        Session authentication failures and other error shapes are adapter choices.\n        Only successful status/restore and failed completion were observed on wire.\n        """\n        routes = {\n            "/api/v1/hwid-backup/status": self.status,\n            "/api/v1/hwid-backup/capture": self.capture,\n            "/api/v1/hwid-backup/restore": self.restore,\n            "/api/v1/hwid-backup/restore/complete": self.complete,\n        }\n        if path not in routes:\n            return 404, {"status": "error", "message": "Unknown route"}\n        if method != "POST":\n            return 405, {"status": "error", "message": "POST required"}\n        if not isinstance(body, dict):\n            return 400, {"status": "error", "message": "JSON object required"}\n        token = body.get("session_token")\n        if not isinstance(token, str) or not token:\n            return 401, {"status": "error", "message": "Session required"}\n        owner = self.authenticate(token)\n        if not isinstance(owner, str) or not owner:\n            return 401, {"status": "error", "message": "Invalid session"}\n        try:\n            return routes[path](owner, body)\n        except ValueError:\n            return 400, {"status": "error", "message": "Invalid request fields"}\n\n    @staticmethod\n    def load_backup(db, owner):\n        row = db.execute("SELECT document FROM backups WHERE owner=?", (owner,)).fetchone()\n        return json.loads(row[0]) if row else None\n\n    def status(self, owner, body):\n        with self.connection() as db:\n            backup = self.load_backup(db, owner)\n        if backup is None:\n            # Unobserved no-backup case, supplied as an integration default.\n            return 200, dict(status="ok", exists=False, schema_version=2, needs_upgrade=False,\n                             backup_cycle_id=None, components=None, created_at=None, message=None)\n        return 200, dict(status="ok", exists=True, schema_version=backup["schema_version"],\n                         needs_upgrade=backup["schema_version"] < 2,\n                         backup_cycle_id=backup["backup_cycle_id"], components=backup["components"],\n                         created_at=backup["created_at"], message=None)\n\n    def capture(self, owner, body):\n        payload = body.get("payload")\n        if not isinstance(payload, str) or not payload:\n            return 400, {"status": "error", "message": "backup_payload_missing"}\n        if len(payload.encode("utf-8")) > MAX_BACKUP_BYTES:\n            return 413, {"status": "error", "message": "backup_payload_too_large"}\n        version = body.get("schema_version")\n        if type(version) is bool or version not in (2, "2"):\n            return 400, {"status": "error", "message": "backup_payload_unsupported"}\n        try:\n            records = parse_payload(payload)\n        except ValueError:\n            return 400, {"status": "error", "message": "backup_payload_unsupported"}\n        metadata = component_metadata(records)\n        build = body.get("client_build_id")\n        if build is not None and not isinstance(build, str):\n            raise ValueError("Invalid client_build_id")\n        with self.connection() as db:\n            db.execute("BEGIN IMMEDIATE")\n            backup = self.load_backup(db, owner)\n            status = "exists"\n            if backup is None:\n                status = "created"\n                backup = dict(payload=payload, components=metadata, schema_version=2,\n                              backup_cycle_id=uuid4().hex, created_at=utc_now())\n                db.execute("INSERT INTO backups(owner, document) VALUES (?, ?)",\n                           (owner, json.dumps(backup)))\n        return 200, dict(status=status, schema_version=backup["schema_version"],\n                         backup_cycle_id=backup["backup_cycle_id"], created_at=backup["created_at"],\n                         message=None)\n\n    def restore(self, owner, body):\n        with self.connection() as db:\n            db.execute("BEGIN IMMEDIATE")\n            backup = self.load_backup(db, owner)\n            if backup is None:\n                return 404, {"status": "error", "message": "Backup unavailable"}\n            attempt = uuid4().hex\n            # Snapshot ties completion to the backup actually returned, even after replacement.\n            db.execute("INSERT INTO restore_attempts(id, owner, document) VALUES (?, ?, ?)",\n                       (attempt, owner, json.dumps(backup)))\n        return 200, dict(status="ok", **backup, restore_attempt_id=attempt, message=None)\n\n    def complete(self, owner, body):\n        attempt = body.get("restore_attempt_id")\n        if not isinstance(attempt, str) or not attempt:\n            raise ValueError("Missing restore_attempt_id")\n        success = boolean(body.get("success"))\n        reboot_required = boolean(body.get("reboot_required"))\n        results = body.get("component_results")\n        if not isinstance(results, dict):\n            raise ValueError("Missing component_results")\n        report = json.dumps(dict(success=success, reboot_required=reboot_required,\n                                 component_results=results), sort_keys=True, allow_nan=False)\n        with self.connection() as db:\n            db.execute("BEGIN IMMEDIATE")\n            row = db.execute("SELECT report, response FROM restore_attempts WHERE id=? AND owner=?",\n                             (attempt, owner)).fetchone()\n            if row is None:\n                return 404, {"status": "error", "message": "Unknown restore attempt"}\n            if row[0] is not None:\n                if row[0] != report:\n                    return 409, {"status": "error", "message": "Restore report already submitted"}\n                return 200, json.loads(row[1])\n            # Successful completion is inferred. The producer\'s report is stored as reported.\n            response = dict(status="ok" if success else "failed", restored_at=utc_now(),\n                            message=None)\n            db.execute("UPDATE restore_attempts SET report=?, response=? WHERE id=? AND owner=?",\n                       (report, json.dumps(response), attempt, owner))\n        return 200, response\n\n\n\nimport argparse\nfrom datetime import datetime, timezone\nimport json\nfrom pathlib import Path\n\n\ndef diagnose(lease, feature, at):\n    if not isinstance(lease, dict):\n        return {"reason": "lease_missing"}\n    expires = lease.get("lease_expires_at")\n    try:\n        expiration = datetime.fromisoformat(expires.replace("Z", "+00:00"))\n        if expiration.tzinfo is None:\n            raise ValueError("Missing timezone")\n    except (AttributeError, TypeError, ValueError):\n        return {"reason": "lease_expiry_invalid"}\n    if at >= expiration:\n        return {"reason": "lease_expired", "expires_at": expires}\n    features = lease.get("features")\n    if not isinstance(features, dict) or features.get(feature) is not True:\n        return {"reason": "feature_not_granted", "feature": feature}\n    return {"reason": "recorded_feature_granted", "feature": feature,\n            "signature_verification": "not_performed"}\n\n\n\ndef profile_id_value(value):\n    if type(value) is int:\n        number = value\n    elif isinstance(value, str) and re.fullmatch(r"[0-9]{1,20}", value):\n        number = int(value)\n    else:\n        return None\n    return number if 0 < number < 2 ** 64 else None\n\n\ndef diagnose_profile_response(body, mode="use_existing"):\n    import hashlib\n    errors = []\n    if not isinstance(body, dict):\n        return {"reason": "profile_response_invalid", "errors": ["JSON object required"]}\n    if body.get("status") not in ("ok", "exists", "captured", "created", "rotated", "selected", "missing"):\n        errors.append("profile_status_rejected")\n    slots = body.get("slots")\n    ids = []\n    if not isinstance(slots, list):\n        errors.append("slots_missing_or_invalid")\n    else:\n        for index, slot in enumerate(slots):\n            if not isinstance(slot, dict):\n                errors.append(f"slot_{index}_invalid")\n                continue\n            number = profile_id_value(slot.get("profile_id"))\n            if number is None:\n                errors.append(f"slot_{index}_id_invalid")\n            else:\n                ids.append(number)\n            for name in ("name", "seed_tag"):\n                if not isinstance(slot.get(name), str):\n                    errors.append(f"slot_{index}_{name}_invalid")\n    active = body.get("active_profile_id")\n    if active not in (None, 0, "0"):\n        active_id = profile_id_value(active)\n        if active_id is None or active_id not in ids:\n            errors.append("active_profile_not_in_slots")\n    if len(ids) != len(set(ids)):\n        errors.append("duplicate_profile_ids")\n    if mode == "use_existing" and body.get("status") != "missing":\n        payload = body.get("payload")\n        if not isinstance(payload, str) or not payload:\n            errors.append("profile_payload_missing")\n        else:\n            if not payload.startswith("HWIDPROFILEv2\\n"):\n                errors.append("profile_format_unrecognized")\n            if len(payload.encode("utf-8")) > 2 * 1024 * 1024:\n                errors.append("profile_payload_too_large")\n            expected = body.get("payload_hash")\n            if not isinstance(expected, str) or hashlib.sha256(payload.encode("utf-8")).hexdigest() != expected.lower():\n                errors.append("profile_payload_hash_mismatch")\n    return {"reason": "profile_structure_invalid" if errors else "recorded_structure_matches",\n            "errors": errors, "semantic_compatibility": "not_verified"}\n\n\nPROFILE_NATIVE_FINDINGS = {\n    "binary": "downloaded.exe",\n    "resolve_function": "0x14002f590",\n    "error_display_function": "0x140189a80",\n    "error_display_case": 7,\n    "route": "/api/v1/identity-profile/resolve",\n    "decoded_modes": ["list", "capture", "select", "rename", "delete", "create_new"],\n    "decoded_statuses": ["exists", "captured", "created", "rotated", "selected", "missing"],\n    "invalid_slots_log": "[AUTH] Identity profile response: invalid slots snapshot",\n    "limitations": "Profile producer and local application still require reconstruction; format and hash checks use captured v2 data."\n}\n', "<embedded backup API>", "exec"), _backup_module.__dict__)
BackupAPI = _backup_module.BackupAPI
diagnose_profile_response = _backup_module.diagnose_profile_response
diagnose_lease = _backup_module.diagnose

class ServerState:
    def __init__(
        self,
        mode: str,
        fixtures: dict[str, dict[str, Any]],
        payload_path: Path,
        signer: LocalSigner,
        log_file: Path,
    ) -> None:
        self.mode = mode
        self.fixtures = fixtures
        self.payload_path = payload_path
        self.signer = signer
        self.log_file = log_file
        self.component_service = self
        self.operation_service = self
        self.component_grants = {}
        self.operation_sessions = {}
        self.operation_results = {}
        self.backup_sessions = {}
        self.backup_session_lock = _backup_threading.Lock()
        self.backup_api = BackupAPI(BASE_DIR / "host.sqlite",
                                    self.authenticate_backup_session)

    def remember_backup_session(self, response, request):
        fingerprint = request.get("fingerprint")
        if not isinstance(fingerprint, str) or not fingerprint:
            return
        expires = response.get("expires_at")
        try:
            expiry = datetime.datetime.fromisoformat(expires.replace("Z", "+00:00"))
            if expiry.tzinfo is None:
                return
        except (AttributeError, ValueError):
            return
        profile_owner = self._bind_profile_owner(fingerprint, request.get("auto_credential_hash"))
        with self.backup_session_lock:
            for key in ("session_token", "payload_session_token"):
                token = response.get(key)
                if isinstance(token, str) and token:
                    self.backup_sessions[token] = (fingerprint, expiry)
                    lease = response.get("lease") or {}
                    self.operation_sessions[token] = {
                        "profile_owner": profile_owner,
                        "lease": lease,
                        "driver_fetch_salt": response.get("driver_fetch_salt"),
                        "previous_leases": {},
                        "tickets": set(response.get("operation_tickets") or []),
                    }

    @staticmethod
    def lease_token_matches(session, supplied):
        if not isinstance(supplied, str) or not supplied:
            return False
        if supplied == session["lease"].get("lease_token"):
            return True
        return utc_now().timestamp() < session.get("previous_leases", {}).get(supplied, 0)

    def component_delivery(self, path, request):
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        owner = self.authenticate_backup_session(request.get("session_token"))
        if owner is None:
            return 401, {"status": "error", "message": "Invalid session"}
        token = request["session_token"]
        template = json.loads('{"_type": "release_manifest", "spec_version": "1.0", "version": "1.0.4", "issued_at": "2026-11-25T10:45:54Z", "expires_at": "2026-11-25T10:47:54Z", "manifest_kind": "discord_mitm_proxy_delivery", "component": "discord_mitm_proxy", "release_id": 388, "channel": "stable", "security_epoch": 5, "artifact_kind": "pe_dll_x64", "validation_profile": "discord_sdk_proxy_v1", "artifact_sha256": "d833df502a18bf342c5fc2753f55efdc58726c27a5d6c773a2b3f1d3fa3816a6", "artifact_size": 211456, "export_set_sha256": "746e2b5aeceda0bdb2daf2b736078c07042d490a71fc8ec2b362934b4eaecade", "pe_machine": 34404, "pe_time_date_stamp": 1784838982, "pe_size_of_image": 233472, "protocol_version": 1, "required_capability": "majestic_bypass", "min_payload_version": null, "allowed_mode": "passthrough", "grant_id": 6083, "grant_nonce": "56980a27df817c3fdc5113969963a0804ed10d9f11fc1f1e7602506f29882f4f", "delivery_build_id": "26d25394b89fc260", "majestic_client_sha256": "", "libce2_sha256": ""}')
        component = template["component"]
        source = ASSET_DIR / "downloads" / "discord_mitm_proxy.dll"
        with self.backup_session_lock:
            session = self.operation_sessions.get(token)
            lease = session.get("lease", {}) if session else {}
            now = utc_now()
            try:
                expiry = datetime.datetime.fromisoformat(lease["lease_expires_at"].replace("Z", "+00:00"))
                live = expiry.tzinfo is not None and now < expiry
            except (KeyError, AttributeError, ValueError):
                live = False
            if not live or not self.lease_token_matches(session, request.get("lease_token")) or request.get("fingerprint") != owner:
                return 403, {"status": "error", "message": "Invalid lease binding"}
            if (lease.get("features") or {}).get(template["required_capability"]) is not True:
                return 403, {"status": "error", "message": "Component capability not granted"}
            if not source.is_file():
                return 503, {"status": "error", "message": "Component source missing"}
            binary = source.read_bytes()
            if len(binary) != template["artifact_size"] or hashlib.sha256(binary).hexdigest() != template["artifact_sha256"]:
                return 503, {"status": "error", "message": "Component source mismatch"}
            for key, grant in list(self.component_grants.items()):
                if now >= grant["expiry"]:
                    del self.component_grants[key]
            if path == "/api/v1/component-delivery/session":
                requested = request.get("components")
                if requested != [component] or request.get("mode") != template["allowed_mode"]:
                    return 400, {"status": "error", "message": "Unsupported component or mode"}
                if len(self.component_grants) >= 128:
                    return 429, {"status": "error", "message": "Too many active delivery grants"}
                grant_id = secrets.randbelow(2 ** 52 - 1) + 1
                while grant_id in self.component_grants:
                    grant_id = secrets.randbelow(2 ** 52 - 1) + 1
                ticket = secrets.token_urlsafe(32)
                observation = secrets.token_hex(32)
                nonce = secrets.token_hex(32)
                build = secrets.token_hex(8)
                expires = min(expiry, now + datetime.timedelta(minutes=2))
                manifest = dict(template, issued_at=iso_z(now), expires_at=iso_z(expires),
                                grant_id=grant_id, grant_nonce=nonce, delivery_build_id=build)
                signed = dict(_type="operation_grant", spec_version="1.0", version=int(now.timestamp()*1000),
                              issued_at=iso_z(now), expires_at=iso_z(expires), grant_id=grant_id,
                              component=component, release_id=template["release_id"], channel=template["channel"],
                              security_epoch=template["security_epoch"], artifact_sha256=template["artifact_sha256"],
                              artifact_size=len(binary), allowed_mode=template["allowed_mode"], nonce=nonce,
                              delivery_build_id=build, observation_token_sha256=hashlib.sha256(observation.encode()).hexdigest())
                self.component_grants[grant_id] = dict(token=token, owner=owner, ticket=ticket,
                                                      expiry=expires, manifest=manifest, consumed=False)
                return 200, dict(status="ok", components=[dict(component_key=component, grant_id=grant_id,
                    release_id=template["release_id"], version=template["version"], channel=template["channel"],
                    security_epoch=template["security_epoch"], manifest_kind=template["manifest_kind"],
                    protocol_version=template["protocol_version"], artifact_sha256=template["artifact_sha256"],
                    size_bytes=len(binary), expires_at=iso_z(expires), download_ticket=ticket,
                    observation_token=observation, signed_grant=self.sign_object(signed))])
            parts = path.strip("/").split("/")
            if len(parts) != 5 or not parts[3].isdigit() or parts[4] not in ("manifest", "artifact"):
                return 404, {"status": "error", "message": "Unknown component route"}
            grant_id = int(parts[3])
            grant = self.component_grants.get(grant_id)
            if grant is None or grant["token"] != token or grant["owner"] != owner or not secrets.compare_digest(str(request.get("grant_token", "")), grant["ticket"]):
                return 403, {"status": "error", "message": "Invalid delivery grant"}
            if parts[4] == "manifest":
                return 200, self.sign_object(grant["manifest"])
            if grant["consumed"]:
                return 410, {"status": "error", "message": "Delivery ticket consumed"}
            try:
                salt = bytes.fromhex(session["driver_fetch_salt"])
            except (KeyError, TypeError, ValueError):
                return 503, {"status": "error", "message": "Fetch salt unavailable"}
            context = b"pawyc-discord-mitm-delivery-v1"
            aad = context + b":" + str(grant_id).encode() + b":" + grant["manifest"]["grant_nonce"].encode()
            key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=context).derive(token.encode())
            iv = secrets.token_bytes(12)
            encrypted = AESGCM(key).encrypt(iv, binary, aad)
            grant["consumed"] = True
            return 200, b"PWDC\x01" + iv + encrypted[-16:] + encrypted[:-16]

    def sign_object(self, value):
        canonical = canonical_json(value)
        return dict(status="ok", signed=value, signed_canonical=canonical,
                    signatures=[dict(key_id=self.signer.key_id, alg="ES256-P1363",
                                     sig=self.signer.sign_canonical_es256_p1363(canonical))])

    def driver_manifest(self, request):
        owner = self.authenticate_backup_session(request.get("session_token"))
        if owner is None:
            return 401, {"status": "error", "message": "Invalid session"}
        with self.backup_session_lock:
            session = self.operation_sessions.get(request["session_token"])
            lease = session.get("lease", {}) if session else {}
            try:
                expiry = datetime.datetime.fromisoformat(lease["lease_expires_at"].replace("Z", "+00:00"))
                live = expiry.tzinfo is not None and utc_now() < expiry
            except (KeyError, AttributeError, ValueError):
                live = False
            if not live or not self.lease_token_matches(session, request.get("lease_token")) or request.get("fingerprint") != owner:
                return 403, {"status": "error", "message": "Invalid lease binding"}
        manifest = json.loads('{"_type": "release_manifest", "spec_version": "1.0", "version": 1795608823985, "issued_at": "2026-11-25T12:13:43Z", "expires_at": "2026-11-25T12:18:43Z", "manifest_kind": "driver_delivery", "release_set_id": "rs_20261124_150504_fafe81", "channel": "stable", "rollout_percent": 100, "security_epoch": 105, "core_driver": {"version": "2.4.223", "build_id": "driver_core_stable_2.4.223_20261124112909", "sha256": "067ccde73b555fdb4c9747d92e4c301fcdc71a3b465d20a956eb785d61ce76b1", "size_bytes": 117248, "abi_version": 3, "coverage_schema_version": 8, "smbios_mode": "enabled", "capabilities": ["one_shot_map", "registry_coverage_journal", "smbios", "gpu_nvidia_track3", "volume_serial", "stable_identity_seed"]}, "storage_filter": {"enabled": true, "required": true, "version": "2.4.199", "build_id": "driver_storage_filter_stable_2.4.199_20261124112912", "sha256": "850ffc925bb20d4e3480026da2488f65b7f85d035849adf405ebd8ae8a67e20e", "size_bytes": 57344, "abi_version": 1, "coverage_schema_version": 3, "capabilities": ["control_device_status", "heartbeat", "gpt_disk_id", "partition_id", "storage_descriptor", "scsi_vpd", "nvme_identify", "smart_identify"]}, "smbios_admission": {"schema_version": 1, "policy": "stable", "decision": "admitted", "reason": "admitted", "admission_id": 1, "channel_security_epoch": 3, "ntoskrnl_sha256": "563f486f45853248e54b3ee800d6b19289101c6cca15e0e3fa11a70452b5ce91", "time_date_stamp": 476233443, "size_of_image": 17063936, "resolver_contract": {"schema_version": 2, "mode": "runtime_discovery", "digest_sha256": "622da8e9cccd6e02fa24d1277ebbaced724982b4056c0d5b8dde586763d4b598", "resolver_rva": 0, "physical_address_rva": 0, "table_length_rva": 0, "lock_rva": 0, "pdb_guid": "00000000000000000000000000000000", "pdb_age": 0, "contract_revision": "e46d10df55aec95aee606d764bd49a80d5934a0aeb194201a4b6fd33fb8be452"}, "release_binding": {"contract_revision": "e46d10df55aec95aee606d764bd49a80d5934a0aeb194201a4b6fd33fb8be452", "release_set_id": "rs_20261124_150504_fafe81", "release_set_security_epoch": 105, "core_artifact_sha256": "067ccde73b555fdb4c9747d92e4c301fcdc71a3b465d20a956eb785d61ce76b1", "core_abi": 3, "core_coverage": 8}}}')
        for component, filename in (("core_driver", "driver.sys"), ("storage_filter", "storage_filter.sys")):
            file = ASSET_DIR / "downloads" / filename
            if not file.is_file():
                return 503, {"status": "error", "message": "Manifest binary source missing"}
            content = file.read_bytes()
            details = manifest[component]
            if len(content) != details["size_bytes"] or hashlib.sha256(content).hexdigest() != details["sha256"]:
                return 503, {"status": "error", "message": "Manifest binary source mismatch"}
        now = utc_now()
        manifest.update(version=int(now.timestamp()*1000), issued_at=iso_z(now),
                        expires_at=iso_z(min(expiry, now+datetime.timedelta(minutes=5))))
        canonical = canonical_json(manifest)
        signature = self.signer.sign_canonical_es256_p1363(canonical)
        return 200, dict(status="ok", signed=manifest, signed_canonical=canonical,
                         signatures=[dict(key_id=self.signer.key_id, alg="ES256-P1363", sig=signature)])

    def handle(self, path, request):
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        if path.startswith("/api/v1/component-delivery/"):
            return self.component_delivery(path, request)
        if path == "/api/v1/release/manifest/v2":
            return self.driver_manifest(request)
        files = {
            "/api/v1/driver/fetch": ("driver.sys", b"pawyc-driver-fetch-aes256-v1",
                "067ccde73b555fdb4c9747d92e4c301fcdc71a3b465d20a956eb785d61ce76b1"),
            "/api/v1/filter/fetch": ("storage_filter.sys", b"pawyc-storage-filter-fetch-aes256-v1",
                "850ffc925bb20d4e3480026da2488f65b7f85d035849adf405ebd8ae8a67e20e"),
        }
        if path not in files:
            return 503, {"status": "error", "message": "Component manifest/delivery not configured"}
        token = request.get("session_token")
        owner = self.authenticate_backup_session(token)
        if owner is None:
            return 401, {"status": "error", "message": "Invalid session"}
        filename, info, expected_hash = files[path]
        source = ASSET_DIR / "downloads" / filename
        if not source.is_file():
            return 503, {"status": "error", "message": "Binary source missing"}
        plaintext = source.read_bytes()
        if hashlib.sha256(plaintext).hexdigest() != expected_hash:
            return 503, {"status": "error", "message": "Binary hash mismatch"}
        ticket = request.get("operation_ticket")
        with self.backup_session_lock:
            session = self.operation_sessions.get(token)
            lease = session.get("lease", {}) if session else {}
            try:
                expiry = datetime.datetime.fromisoformat(lease["lease_expires_at"].replace("Z", "+00:00"))
                valid = expiry.tzinfo is not None and utc_now() < expiry
            except (KeyError, AttributeError, ValueError):
                valid = False
            if not valid or not self.lease_token_matches(session, request.get("lease_token")) or request.get("fingerprint") != owner:
                return 403, {"status": "error", "message": "Invalid lease binding"}
            if not isinstance(ticket, str) or ticket not in session["tickets"]:
                return 403, {"status": "error", "message": "Invalid or consumed operation ticket"}
            try:
                salt = bytes.fromhex(session["driver_fetch_salt"])
            except (KeyError, TypeError, ValueError):
                return 503, {"status": "error", "message": "Fetch salt unavailable"}
            key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(token.encode("utf-8"))
            nonce = secrets.token_bytes(12)
            encrypted = AESGCM(key).encrypt(nonce, plaintext, None)
            envelope = b"PWDR\x01" + nonce + encrypted[-16:] + encrypted[:-16]
            session["tickets"].remove(ticket)
            return 200, envelope

    def heartbeat(self, request):
        token = request.get("session_token")
        owner = self.authenticate_backup_session(token)
        if owner is None:
            return 401, {"status": "error", "reason_code": "invalid_session", "message": None}
        with self.backup_session_lock:
            session = self.operation_sessions.get(token)
            if session is None:
                return 401, {"status": "error", "reason_code": "invalid_session", "message": None}
            lease = session["lease"]
            if not self.lease_token_matches(session, request.get("lease_token")):
                return 403, {"status": "error", "reason_code": "lease_invalid", "message": None}
            now = utc_now()
            try:
                expiry = datetime.datetime.fromisoformat(lease["lease_expires_at"].replace("Z", "+00:00"))
                if expiry.tzinfo is None or now >= expiry:
                    return 403, {"status": "error", "reason_code": "lease_expired", "message": None}
            except (KeyError, AttributeError, ValueError):
                return 403, {"status": "error", "reason_code": "lease_invalid", "message": None}
            # Renew only a live locally issued lease, capped by session expiry.
            if (expiry - now).total_seconds() < 900:
                current_token = lease["lease_token"]
                try:
                    header_part, payload_part, signature_part = current_token.split(".")
                    signing_input = (header_part + "." + payload_part).encode("ascii")
                    expected = hmac.new(self.signer.hmac_secret, signing_input, hashlib.sha256).digest()
                    actual = base64.urlsafe_b64decode(signature_part + "===")
                    if not hmac.compare_digest(expected, actual):
                        raise ValueError("Invalid local lease signature")
                    claims = json.loads(base64.urlsafe_b64decode(payload_part + "==="))
                    header = json.loads(base64.urlsafe_b64decode(header_part + "==="))
                    if header.get("alg") != "HS256":
                        raise ValueError("Unexpected lease algorithm")
                except (ValueError, TypeError, UnicodeError):
                    return 403, {"status": "error", "reason_code": "lease_signature_invalid", "message": None}
                expires = min(self.backup_sessions[token][1], now + datetime.timedelta(hours=1))
                claims.update(iat=int(now.timestamp()), exp=int(expires.timestamp()))
                renewed = self.signer.sign_jwt_hs256(header, claims)
                previous = session["previous_leases"]
                session["previous_leases"] = {key: deadline for key, deadline in previous.items()
                                               if deadline > now.timestamp()}
                session["previous_leases"][current_token] = min(expiry.timestamp(), now.timestamp()+60)
                lease = dict(lease, lease_token=renewed, lease_expires_at=iso_z(expires, microseconds=True))
                session["lease"] = lease
            missing = max(0, 20 - len(session["tickets"]))
            tickets = [secrets.token_hex(16) + ":" + str(int(now.timestamp())) + ":" + secrets.token_hex(32)
                       for _ in range(missing)]
            session["tickets"].update(tickets)
            return 200, dict(status="ok", expires_at=iso_z(self.backup_sessions[token][1], microseconds=True),
                             lease=dict(lease), update_available=False, latest_version=None,
                             operation_tickets=sorted(session["tickets"]))

    def authorize(self, request):
        token = request.get("session_token")
        owner = self.authenticate_backup_session(token)
        if owner is None:
            return 401, {"status": "error", "reason_code": "invalid_session", "message": None}
        operation = request.get("operation")
        mask = request.get("selected_module_mask")
        try:
            if type(mask) is bool:
                raise ValueError()
            mask = int(mask)
            if not 0 <= mask <= 0xffffffff:
                raise ValueError()
        except (TypeError, ValueError):
            return 400, {"status": "error", "reason_code": "invalid_module_mask", "message": None}
        if not isinstance(operation, str) or not operation:
            return 400, {"status": "error", "reason_code": "invalid_operation", "message": None}
        ticket = request.get("operation_ticket")
        if not isinstance(ticket, str) or not ticket:
            return 403, {"status": "error", "reason_code": "invalid_operation_ticket", "message": None}
        with self.backup_session_lock:
            session = self.operation_sessions.get(token)
            lease = session.get("lease", {}) if session else {}
            try:
                expires = datetime.datetime.fromisoformat(lease["lease_expires_at"].replace("Z", "+00:00"))
                live = expires.tzinfo is not None and utc_now() < expires
            except (KeyError, TypeError, ValueError, AttributeError):
                live = False
            if not live or not self.lease_token_matches(session, request.get("lease_token")) or request.get("fingerprint") != owner:
                return 403, {"status": "error", "reason_code": "lease_invalid", "message": None}
            # Only operations whose policy is explicitly configured are enabled.
            policy = {"apply_soft": "spoof", "cleaner_run": "spoof", "tcpip_guid_rename": "spoof"}
            feature = policy.get(operation)
            if feature is None or (lease.get("features") or {}).get(feature) is not True:
                return 403, {"status": "error", "reason_code": "operation_not_granted", "message": None}
            key = (token, ticket)
            binding = (operation, mask, owner)
            previous = self.operation_results.get(key)
            if previous:
                if previous[0] != binding:
                    return 409, {"status": "error", "reason_code": "ticket_already_used", "message": None}
                return 200, previous[1]
            if ticket not in session["tickets"]:
                return 403, {"status": "error", "reason_code": "invalid_operation_ticket", "message": None}
            now = utc_now()
            signed = dict(_type="operation_grant", spec_version="1.0", version=int(now.timestamp()*1000),
                          issued_at=iso_z(now), expires_at=iso_z(min(expires, now+datetime.timedelta(seconds=60))),
                          operation=operation, session_token_sha256=hashlib.sha256(token.encode()).hexdigest(),
                          fingerprint=owner, grant_id=secrets.token_hex(16), selected_module_mask=mask)
            canonical = canonical_json(signed)
            signature = self.signer.sign_canonical_es256_p1363(canonical)
            response = dict(status="ok", reason_code=None, message=None,
                            operation_grant=dict(status="ok", signed=signed, signed_canonical=canonical,
                                signatures=[dict(key_id=self.signer.key_id, alg="ES256-P1363", sig=signature)]))
            session["tickets"].remove(ticket)
            self.operation_results[key] = (binding, response)
            return 200, response

    def authenticate_backup_session(self, token):
        with self.backup_session_lock:
            entry = self.backup_sessions.get(token)
            if entry is None:
                return None
            owner, expiry = entry
            if utc_now() >= expiry:
                self.backup_sessions.pop(token, None)
                return None
            return owner

    def _bind_profile_owner(self, fingerprint, credential_hash):
        # A successful login may keep its credential while its device fingerprint changes.
        self._initialize_profile_tables()
        if not (isinstance(credential_hash, str) and len(credential_hash) == 64
                and all(c in "0123456789abcdefABCDEF" for c in credential_hash)):
            return self._resolve_profile_owner(fingerprint)
        owner = "account:" + hashlib.sha256(credential_hash.lower().encode("ascii")).hexdigest()
        with self.backup_api.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            conflict = db.execute("SELECT 1 FROM profile_owner_bindings WHERE fingerprint=? AND owner<>?",
                                  (fingerprint, owner)).fetchone()
            db.execute("INSERT OR IGNORE INTO profile_owner_bindings VALUES (?,?)", (fingerprint, owner))
            if not conflict:
                active = db.execute("SELECT id FROM identity_profiles WHERE owner IN (?,?) AND active=1 AND archived=0 ORDER BY created_at DESC,id DESC LIMIT 1",
                                    (fingerprint, owner)).fetchone()
                db.execute("UPDATE identity_profiles SET active=0 WHERE owner IN (?,?)", (fingerprint, owner))
                db.execute("UPDATE identity_profiles SET owner=? WHERE owner=?", (owner, fingerprint))
                db.execute("UPDATE identity_profile_revisions SET owner=? WHERE owner=?", (owner, fingerprint))
                if active:
                    db.execute("UPDATE identity_profiles SET active=1 WHERE owner=? AND id=?", (owner, active[0]))
                self._enforce_profile_limit(db, owner)
                setting = db.execute("SELECT enabled FROM profile_settings WHERE owner=?", (fingerprint,)).fetchone()
                if setting:
                    db.execute("INSERT INTO profile_settings VALUES (?,?) ON CONFLICT(owner) DO NOTHING", (owner, setting[0]))
        return owner

    def _resolve_profile_owner(self, fingerprint, token=None):
        session = getattr(self, "operation_sessions", {}).get(token) or {}
        if session.get("profile_owner"):
            return session["profile_owner"]
        with self.backup_api.connection() as db:
            owners = db.execute("SELECT owner FROM profile_owner_bindings WHERE fingerprint=?", (fingerprint,)).fetchall()
        return owners[0][0] if len(owners) == 1 else fingerprint

    def import_profile_owner_bindings(self, log_path):
        self._initialize_profile_tables()
        observed = set()
        if not Path(log_path).is_file():
            return 0
        with Path(log_path).open(encoding="utf-8-sig") as stream:
            for line in stream:
                try:
                    row = json.loads(line)
                except (ValueError, TypeError):
                    continue
                if row.get("path") != "/api/v1/auth/validate" or row.get("status") != 200:
                    continue
                request = row.get("request_json") or {}
                fingerprint = request.get("fingerprint")
                credential = request.get("auto_credential_hash")
                if not isinstance(fingerprint, str) or not fingerprint or not isinstance(credential, str):
                    continue
                pair = (fingerprint, credential)
                if pair not in observed:
                    self._bind_profile_owner(fingerprint, credential)
                    observed.add(pair)
        return len(observed)

    def import_recorded_profiles(self, log_path):
        """Import only hash-verified profiles with an observed session/device binding."""
        rows = []
        with Path(log_path).open(encoding="utf-8-sig") as stream:
            for line in stream:
                if line.strip():
                    rows.append(json.loads(line))
        owners = {}
        for row in rows:
            req = row.get("request") or {}
            sent = req.get("json") or {}
            body = (row.get("response") or {}).get("json") or {}
            if not isinstance(sent, dict) or not isinstance(body, dict):
                continue
            fingerprint = sent.get("fingerprint")
            if isinstance(fingerprint, str) and fingerprint:
                for token_name in ("session_token", "payload_session_token"):
                    token = body.get(token_name)
                    if isinstance(token, str) and token:
                        owners[token] = fingerprint
        imported = 0
        for row in rows:
            req = row.get("request") or {}
            if req.get("path") != "/api/v1/identity-profile/resolve":
                continue
            sent = req.get("json") or {}
            body = (row.get("response") or {}).get("json") or {}
            if not isinstance(sent, dict) or not isinstance(body, dict):
                continue
            owner = owners.get(sent.get("session_token"))
            payload = body.get("payload")
            if not owner or not isinstance(payload, str) or not payload.startswith("HWIDPROFILEv2\n"):
                continue
            digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            if digest != body.get("payload_hash"):
                continue
            # Initialize storage and import only into devices without an existing profile.
            self._initialize_profile_tables()
            owner = self._resolve_profile_owner(owner)
            with self.backup_api.connection() as db:
                db.execute("BEGIN IMMEDIATE")
                if db.execute("SELECT 1 FROM identity_profiles WHERE owner=?", (owner,)).fetchone():
                    continue
                slots = body.get("slots") or []
                slot = next((x for x in slots if isinstance(x, dict) and x.get("profile_id") == body.get("profile_id")), {})
                db.execute("INSERT INTO identity_profiles(owner,name,payload,seed_tag,created_at,active) VALUES (?,?,?,?,?,1)",
                           (owner, slot.get("name") or "Imported profile", payload,
                            body.get("seed_tag") or "", body.get("created_at") or iso_z(utc_now())))
                db.execute("INSERT INTO profile_settings VALUES (?, ?) ON CONFLICT(owner) DO NOTHING",
                           (owner, int(body.get("anti_analysis_enabled") is True)))
                imported += 1
        return imported

    def _initialize_profile_tables(self):
        with self.backup_api.connection() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS profile_owner_bindings(
                    fingerprint TEXT NOT NULL, owner TEXT NOT NULL, PRIMARY KEY(fingerprint,owner));
                CREATE TABLE IF NOT EXISTS profile_settings(owner TEXT PRIMARY KEY, enabled INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS identity_profiles(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL,
                    name TEXT NOT NULL, payload TEXT NOT NULL, seed_tag TEXT NOT NULL,
                    created_at TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 0);
                CREATE UNIQUE INDEX IF NOT EXISTS one_active_identity_profile
                    ON identity_profiles(owner) WHERE active=1;
                CREATE TABLE IF NOT EXISTS identity_profile_revisions(
                    revision_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    profile_id INTEGER NOT NULL, owner TEXT NOT NULL, name TEXT NOT NULL,
                    payload TEXT NOT NULL, seed_tag TEXT NOT NULL, created_at TEXT NOT NULL,
                    saved_at TEXT NOT NULL, reason TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS identity_profile_revision_lookup
                    ON identity_profile_revisions(owner, profile_id, revision_id);
                INSERT INTO identity_profile_revisions
                    (profile_id,owner,name,payload,seed_tag,created_at,saved_at,reason)
                    SELECT id,owner,name,payload,seed_tag,created_at,
                           strftime('%Y-%m-%dT%H:%M:%fZ','now'),'migration'
                    FROM identity_profiles AS p WHERE NOT EXISTS
                        (SELECT 1 FROM identity_profile_revisions AS r WHERE r.profile_id=p.id);
                CREATE TRIGGER IF NOT EXISTS identity_profile_keep_created
                    AFTER INSERT ON identity_profiles BEGIN
                    INSERT INTO identity_profile_revisions
                        (profile_id,owner,name,payload,seed_tag,created_at,saved_at,reason)
                        VALUES (NEW.id,NEW.owner,NEW.name,NEW.payload,NEW.seed_tag,NEW.created_at,
                                strftime('%Y-%m-%dT%H:%M:%fZ','now'),'created');
                    END;
                CREATE TRIGGER IF NOT EXISTS identity_profile_keep_updates
                    AFTER UPDATE OF payload,name,seed_tag ON identity_profiles
                    WHEN OLD.payload IS NOT NEW.payload OR OLD.name IS NOT NEW.name
                         OR OLD.seed_tag IS NOT NEW.seed_tag BEGIN
                    INSERT INTO identity_profile_revisions
                        (profile_id,owner,name,payload,seed_tag,created_at,saved_at,reason)
                        VALUES (NEW.id,NEW.owner,NEW.name,NEW.payload,NEW.seed_tag,NEW.created_at,
                                strftime('%Y-%m-%dT%H:%M:%fZ','now'),'updated');
                    END;
                CREATE TRIGGER IF NOT EXISTS identity_profile_prevent_delete
                    BEFORE DELETE ON identity_profiles BEGIN
                    SELECT RAISE(ABORT,'Profile retention is enabled');
                    END;
            """)
            db.execute("BEGIN IMMEDIATE")
            columns = {row[1] for row in db.execute("PRAGMA table_info(identity_profiles)")}
            if "archived" not in columns:
                db.execute("ALTER TABLE identity_profiles ADD COLUMN archived INTEGER NOT NULL DEFAULT 0")
            owners = db.execute("SELECT DISTINCT owner FROM identity_profiles WHERE archived=0").fetchall()
            for (owner,) in owners:
                self._enforce_profile_limit(db, owner)

    def _enforce_profile_limit(self, db, owner):
        # Keep the selected profile and the newest remaining slots. No row is deleted.
        extra = db.execute("SELECT id FROM identity_profiles WHERE owner=? AND archived=0 ORDER BY active DESC,created_at DESC,id DESC LIMIT -1 OFFSET ?",
                           (owner, MAX_IDENTITY_PROFILES)).fetchall()
        for (ident,) in extra:
            db.execute("UPDATE identity_profiles SET archived=1,active=0 WHERE owner=? AND id=?", (owner, ident))

    def resolve_profile_settings(self, request):
        owner = self.authenticate_backup_session(request.get("session_token"))
        if owner is None:
            return 401, {"status": "error", "message": "Invalid session"}
        mode = request.get("mode") or "use_existing"
        modes = ("list", "set_enabled", "use_existing", "capture", "create_new",
                 "create_if_missing", "select", "rename", "delete")
        if mode not in modes:
            return 400, {"status": "error", "message": "Unsupported profile operation"}
        self._initialize_profile_tables()
        owner = self._resolve_profile_owner(owner, request.get("session_token"))
        with self.backup_api.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            setting = db.execute("SELECT enabled FROM profile_settings WHERE owner=?", (owner,)).fetchone()
            enabled = bool(setting[0]) if setting else False
            status = "ok"
            archived_profile_id = None
            if mode == "set_enabled":
                try:
                    enabled = _backup_module.boolean(request.get("anti_analysis_enabled"))
                except ValueError:
                    return 400, {"status": "error", "message": "Invalid anti_analysis_enabled"}
                db.execute("INSERT INTO profile_settings VALUES (?, ?) ON CONFLICT(owner) DO UPDATE SET enabled=excluded.enabled", (owner, int(enabled)))
            current = db.execute("SELECT id FROM identity_profiles WHERE owner=? AND active=1 AND archived=0", (owner,)).fetchone()
            if mode == "create_if_missing" and current:
                status = "exists"
            elif mode in ("capture", "create_new", "create_if_missing"):
                payload = request.get("payload")
                if not isinstance(payload, str) or not payload.startswith("HWIDPROFILEv2\n"):
                    return 400, {"status": "error", "message": "A genuine HWIDPROFILEv2 payload is required"}
                if len(payload.encode("utf-8")) > 2 * 1024 * 1024:
                    return 413, {"status": "error", "message": "Profile exceeds 2 MiB"}
                name = request.get("name", "Profile")
                seed = request.get("seed_tag", "")
                if not isinstance(name, str) or not name.strip() or not isinstance(seed, str):
                    return 400, {"status": "error", "message": "Invalid profile metadata"}
                if mode == "capture" and current:
                    db.execute("UPDATE identity_profiles SET payload=? WHERE owner=? AND id=?",
                               (payload, owner, current[0]))
                    status = "captured"
                else:
                    count = db.execute("SELECT count(*) FROM identity_profiles WHERE owner=? AND archived=0", (owner,)).fetchone()[0]
                    if count >= MAX_IDENTITY_PROFILES:
                        return 409, {"status": "error", "reason_code": "profile_limit_reached",
                                     "message": "Maximum 5 profiles; archive a profile before creating another",
                                     "profile_limit": MAX_IDENTITY_PROFILES}
                    db.execute("UPDATE identity_profiles SET active=0 WHERE owner=?", (owner,))
                    db.execute("INSERT INTO identity_profiles(owner,name,payload,seed_tag,created_at,active) VALUES (?,?,?,?,?,1)",
                               (owner, name, payload, seed, iso_z(utc_now())))
                    status = "captured" if mode == "capture" else "created"
            if mode in ("select", "rename", "delete"):
                ident = _backup_module.profile_id_value(request.get("profile_id"))
                if ident is None or ident > 2 ** 63 - 1:
                    return 400, {"status": "error", "message": "Invalid profile_id"}
                if db.execute("SELECT id FROM identity_profiles WHERE owner=? AND id=?", (owner, ident)).fetchone() is None:
                    return 404, {"status": "error", "message": "Profile not found"}
                if mode == "select":
                    archived = db.execute("SELECT archived FROM identity_profiles WHERE owner=? AND id=?", (owner, ident)).fetchone()[0]
                    if archived:
                        count = db.execute("SELECT count(*) FROM identity_profiles WHERE owner=? AND archived=0", (owner,)).fetchone()[0]
                        if count >= MAX_IDENTITY_PROFILES:
                            return 409, {"status": "error", "reason_code": "profile_limit_reached",
                                         "message": "Maximum 5 profiles; archive a profile before restoring another",
                                         "profile_limit": MAX_IDENTITY_PROFILES}
                        db.execute("UPDATE identity_profiles SET archived=0 WHERE owner=? AND id=?", (owner, ident))
                    db.execute("UPDATE identity_profiles SET active=0 WHERE owner=?", (owner,))
                    db.execute("UPDATE identity_profiles SET active=1 WHERE owner=? AND id=?", (owner, ident))
                    status = "selected"
                elif mode == "rename":
                    name = request.get("name")
                    if not isinstance(name, str) or not name.strip():
                        return 400, {"status": "error", "message": "Invalid name"}
                    db.execute("UPDATE identity_profiles SET name=? WHERE owner=? AND id=?", (name, owner, ident))
                else:
                    db.execute("UPDATE identity_profiles SET archived=1,active=0 WHERE owner=? AND id=?", (owner, ident))
                    archived_profile_id = ident
                    if current and current[0] == ident:
                        fallback = db.execute("SELECT id FROM identity_profiles WHERE owner=? AND archived=0 ORDER BY created_at DESC,id DESC LIMIT 1", (owner,)).fetchone()
                        if fallback:
                            db.execute("UPDATE identity_profiles SET active=1 WHERE owner=? AND id=?", (owner, fallback[0]))
            records = db.execute("SELECT id,name,payload,seed_tag,created_at,active FROM identity_profiles WHERE owner=? AND archived=0 ORDER BY id", (owner,)).fetchall()
        active = next((row for row in records if row[5]), None)
        slots = [dict(profile_id=row[0], name=row[1], seed_tag=row[3], created_at=row[4],
                      is_active=bool(row[5]), schema_version=2) for row in records]
        include_payload = mode in ("use_existing", "capture", "create_new", "create_if_missing", "select")
        payload = active[2] if active and include_payload else None
        if mode == "use_existing":
            status = "exists" if active else "missing"
        return 200, dict(status=status, schema_version=2 if active else None, payload=payload,
                         payload_hash=hashlib.sha256(payload.encode("utf-8")).hexdigest() if payload else None,
                         created_at=active[4] if active else None, archived_profile_id=archived_profile_id,
                         message=None, profile_id=active[0] if active else None,
                         seed_tag=active[3] if active else None, anti_analysis_enabled=enabled,
                         active_profile_id=active[0] if active else None, slots=slots, profile_limit=MAX_IDENTITY_PROFILES)

    def payload_info(self) -> tuple[bool, int, str]:
        if not self.payload_path.exists():
            return False, 0, ""
        h = hashlib.sha256()
        size = 0
        with self.payload_path.open("rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                size += len(chunk)
                h.update(chunk)
        return True, size, h.hexdigest()

    def log_event(self, method: str, path: str, req_body: Any, status: int, note: str) -> None:
        ts = iso_z(utc_now())
        line = f"[{ts}] {method} {path} -> {status} ({note})"
        print(line, flush=True)
        try:
            with self.log_file.open("a", encoding="utf-8") as f:
                f.write(
                    json.dumps(
                        {
                            "time_utc": ts,
                            "method": method,
                            "path": path,
                            "request_json": req_body,
                            "status": status,
                            "note": note,
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
        except OSError:
            pass


def make_handler(state: ServerState) -> type[BaseHTTPRequestHandler]:
    class PawycLocalHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            # Handled explicitly by state.log_event
            pass

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            try:
                parsed = json.loads(raw.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else {}
            except Exception:
                return {}

        def _send_json(self, status: int, payload: dict[str, Any], path: str, req_body: Any, note: str) -> None:
            if path in ("/api/v1/auth/validate", "/api/v1/payload/bootstrap") and status == 200:
                state.remember_backup_session(payload, req_body)
            body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(body)
            state.log_event(self.command, path, req_body, status, note)

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path in ("/", "/health"):
                has_payload, size, sha = state.payload_info()
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "mode": state.mode,
                        "payload_present": has_payload,
                        "payload_size": size,
                        "payload_sha256": sha or None,
                    },
                    path,
                    {},
                    "health",
                )
                return
            self._send_json(404, {"status": "error", "message": "not found"}, path, {}, "not_found")

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            req = self._read_json_body()

            if path == "/api/v1/auth/challenge":
                if state.mode == "replay":
                    resp = state.fixtures[path]
                else:
                    resp = {
                        "nonce": secrets.token_hex(32),
                        "server_timestamp": int(time.time()),
                    }
                self._send_json(200, resp, path, req, state.mode)
                return

            if path == "/api/v1/auth/validate":
                if state.mode == "replay":
                    resp = state.fixtures[path]
                else:
                    resp = self._build_dynamic_validate(req)
                self._send_json(200, resp, path, req, state.mode)
                return

            if path == "/api/v1/releases/manifest":
                if state.mode == "replay":
                    resp = state.fixtures[path]
                else:
                    resp = self._build_dynamic_manifest()
                self._send_json(200, resp, path, req, state.mode)
                return

            if path == "/api/v1/payload/prepare":
                if state.mode == "replay":
                    resp = state.fixtures[path]
                else:
                    resp = self._build_dynamic_prepare()
                self._send_json(200, resp, path, req, state.mode)
                return

            if path == "/api/v1/payload/fetch":
                if not state.payload_path.exists():
                    self._send_json(
                        503,
                        {
                            "status": "error",
                            "message": (
                                f"Payload binary not found at {state.payload_path}. "
                                "requests_log.jsonl did not capture the 31.95 MB binary body "
                                "(json_capture='unparsed'). Place the payload binary there and retry."
                            ),
                        },
                        path,
                        req,
                        "missing_payload_bin",
                    )
                    return

                size = state.payload_path.stat().st_size
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(size))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                with state.payload_path.open("rb") as f:
                    for chunk in iter(lambda: f.read(1024 * 1024), b""):
                        self.wfile.write(chunk)
                state.log_event(self.command, path, req, 200, f"streamed {size} bytes")
                return

            if path == "/api/v1/payload/launch-grant":
                if state.mode == "replay":
                    resp = state.fixtures[path]
                else:
                    now = utc_now()
                    resp = {
                        "status": "ok",
                        "launch_token": secrets.token_urlsafe(48),
                        "launch_token_expires_at": iso_z(
                            now + datetime.timedelta(seconds=60), microseconds=True
                        ),
                        "message": None,
                    }
                self._send_json(200, resp, path, req, state.mode)
                return

            if path == "/api/v1/payload/bootstrap":
                resp = self._build_dynamic_bootstrap(req)
                self._send_json(200, resp, path, req, state.mode)
                return

            if path.startswith("/api/v1/telemetry/"):
                if state.authenticate_backup_session(req.get("session_token")) is None:
                    self._send_json(401, {"status": "error", "message": "Invalid session"}, path, {}, "telemetry_auth")
                    return
                state.log_event(self.command, path, {"event_type": req.get("event_type"),
                                "reason": req.get("reason"), "channel": req.get("channel")}, 200, "telemetry_received")
                self._send_json(200, {"status": "ok", "message": None}, path, {}, "telemetry_ack")
                return

            if path in ("/api/v1/telemetry/security-event", "/api/v1/telemetry/shim-observation", "/api/v1/telemetry/kernel-smbios-recovery"):
                if state.authenticate_backup_session(req.get("session_token")) is None:
                    self._send_json(401, {"status": "error", "message": "Invalid session"}, path, {}, "telemetry_auth")
                    return
                state.log_event(self.command, path, req, 200, "telemetry_received")
                self._send_json(200, {"status": "ok", "message": None}, path, {}, "telemetry_ack")
                return

            if path == "/api/v1/auth/heartbeat":
                code, response = state.heartbeat(req)
                self._send_json(code, response, path, req, "heartbeat:" + str(response.get("reason_code") or "ok"))
                return

            if path == "/api/v1/auth/operation/authorize":
                if state.authenticate_backup_session(req.get("session_token")) is None:
                    self._send_json(401, {"status": "error", "reason_code": "invalid_session", "message": "Invalid session"}, path, req, "operation_auth")
                    return
                if state.operation_service is None:
                    self._send_json(503, {"status": "error", "reason_code": "operation_service_unconfigured", "message": "Configure the operation authorization service"}, path, req, "operation_unconfigured")
                    return
                code, response = state.operation_service.authorize(req)
                self._send_json(code, response, path, req, "operation_service:" + str(response.get("reason_code") or "ok"))
                return

            if path == "/api/v1/component-delivery/session" or path.startswith("/api/v1/component-delivery/") or path in ("/api/v1/release/manifest/v2", "/api/v1/driver/fetch", "/api/v1/filter/fetch"):
                if state.authenticate_backup_session(req.get("session_token")) is None:
                    self._send_json(401, {"status": "error", "message": "Invalid session"}, path, req, "component_auth")
                    return
                if state.component_service is None:
                    self._send_json(503, {"status": "error", "message": "Component delivery service is not configured"}, path, req, "component_unconfigured")
                    return
                code, response = state.component_service.handle(path, req)
                if isinstance(response, bytes):
                    self.send_response(code)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(response)))
                    self.end_headers()
                    self.wfile.write(response)
                    state.log_event(self.command, path, {}, code, f"component binary {len(response)} bytes")
                else:
                    self._send_json(code, response, path, req, "component_service")
                return

            if path == "/api/v1/identity-profile/resolve":
                status, response = state.resolve_profile_settings(req)
                self._send_json(status, response, path, req, "profile_settings")
                return

            if path in (
                "/api/v1/hwid-backup/status",
                "/api/v1/hwid-backup/capture",
                "/api/v1/hwid-backup/restore",
                "/api/v1/hwid-backup/restore/complete",
            ):
                status, response = state.backup_api.handle("POST", path, req)
                if path.endswith("/capture") and status == 200:
                    _, snapshot = state.backup_api.handle("POST", "/api/v1/hwid-backup/status", req)
                    response["components"] = snapshot.get("components")
                self._send_json(status, response, path, req, "backup_api")
                return

            self._send_json(404, {"status": "error", "message": f"unknown endpoint: {path}"}, path, req, "unknown")

        def _build_dynamic_validate(self, req: dict[str, Any]) -> dict[str, Any]:
            now = utc_now()
            now_ts = int(now.timestamp())
            exp_dt = now + datetime.timedelta(days=30)
            lease_exp_dt = now + datetime.timedelta(hours=1)
            session_token = secrets.token_hex(32)
            refresh_token = secrets.token_urlsafe(64)
            lease_id = secrets.token_hex(32)
            fp = str(req.get("fingerprint") or "8bab93c06a0228d6a6924d8c20d5dcf6a6150c46c45454c42062911d1ba4bafe")
            build_id = str(req.get("build_id") or "694f569c44154b84")

            features = {
                "spoof": True,
                "driver_load": True,
                "driver_fetch_v2": True,
                "driver_manifest_v2_required": True,
                "trixx_25h2_fallback_enabled": True,
                "cleaner_run": True,
                "manifest_fetch": True,
                "payload_fetch": True,
                "payload_launch": True,
                "persistent_mode": True,
                "majestic_bypass": False,
                "discord_mitm": True,
            }

            lease_token = state.signer.sign_jwt_hs256(
                {"alg": "HS256", "typ": "PAWYC_LEASE", "ver": 1},
                {
                    "build_id": build_id,
                    "client_version": "2.0.90",
                    "exp": int(lease_exp_dt.timestamp()),
                    "features": features,
                    "fp": fp,
                    "iat": now_ts,
                    "jti": secrets.token_hex(16),
                    "kid": 2825,
                    "lease_id": lease_id,
                    "sid": 47197,
                },
            )

            signed_obj = {
                "_type": "auth_session",
                "spec_version": "1.0",
                "version": int(now.timestamp() * 1000),
                "issued_at": iso_z(now),
                "expires_at": iso_z(exp_dt),
                "session_token_sha256": hashlib.sha256(session_token.encode("ascii")).hexdigest(),
                "fingerprint": fp,
                "build_id": build_id,
                "auth_context_version": 2,
                "session_kind": "loader",
                "lease_features": features,
            }
            signed_canon = canonical_json(signed_obj)
            sig = state.signer.sign_canonical_es256_p1363(signed_canon)

            tickets = [
                f"{secrets.token_hex(16)}:{now_ts}:{secrets.token_hex(32)}"
                for _ in range(20)
            ]

            return {
                "status": "ok",
                "loader_language": "en",
                "session_token": session_token,
                "refresh_token": refresh_token,
                "driver_decrypt_key": None,
                "driver_fetch_salt": "d77aaaa061d298f098ac13190481f6d5fe00edf6a6abd7aab4af5670d012238f",
                "expires_at": iso_z(exp_dt, microseconds=True),
                "activated_at": iso_z(now, microseconds=True),
                "lease": {
                    "lease_id": lease_id,
                    "lease_expires_at": iso_z(lease_exp_dt, microseconds=True),
                    "features": features,
                    "lease_token": lease_token,
                    "signature_alg": "HS256",
                },
                "signed_session": {
                    "status": "ok",
                    "signed": signed_obj,
                    "signed_canonical": signed_canon,
                    "signatures": [
                        {
                            "key_id": state.signer.key_id,
                            "alg": "ES256-P1363",
                            "sig": sig,
                        }
                    ],
                },
                "is_tester": False,
                "operation_tickets": tickets,
                "message": None,
            }

        def _build_dynamic_manifest(self) -> dict[str, Any]:
            now = utc_now()
            base_manifest = json.loads(
                json.dumps(state.fixtures["/api/v1/releases/manifest"]["signed"])
            )
            base_manifest["version"] = int(now.timestamp() * 1000)
            base_manifest["issued_at"] = iso_z(now)
            base_manifest["expires_at"] = iso_z(now + datetime.timedelta(minutes=5))

            has_payload, size, sha = state.payload_info()
            if has_payload:
                for comp in base_manifest.get("components", []):
                    if comp.get("component") == "payload":
                        comp["artifact_size"] = size
                        comp["artifact_sha256"] = sha

            signed_canon = canonical_json(base_manifest)
            sig = state.signer.sign_canonical_es256_p1363(signed_canon)
            return {
                "status": "ok",
                "signed": base_manifest,
                "signed_canonical": signed_canon,
                "signatures": [
                    {
                        "key_id": state.signer.key_id,
                        "alg": "ES256-P1363",
                        "sig": sig,
                    }
                ],
            }

        def _build_dynamic_prepare(self) -> dict[str, Any]:
            now = utc_now()
            base = dict(state.fixtures["/api/v1/payload/prepare"])
            has_payload, size, sha = state.payload_info()
            if has_payload:
                base["artifact_size"] = size
                base["artifact_sha256"] = sha
            base["payload_fetch_ticket"] = secrets.token_urlsafe(32)
            base["payload_fetch_ticket_expires_at"] = iso_z(
                now + datetime.timedelta(seconds=60), microseconds=True
            )
            return base

        def _build_dynamic_bootstrap(self, req: dict[str, Any]) -> dict[str, Any]:
            base = self._build_dynamic_validate(req)
            payload_session_token = secrets.token_hex(32)
            now = utc_now()
            exp_dt = now + datetime.timedelta(days=30)
            fp = str(
                req.get("fingerprint")
                or "8bab93c06a0228d6a6924d8c20d5dcf6a6150c46c45454c42062911d1ba4bafe"
            )
            build_id = str(req.get("payload_build_id") or "694f569c44154b84")
            features = base["lease"]["features"]

            signed_obj = {
                "_type": "auth_session",
                "spec_version": "1.0",
                "version": int(now.timestamp() * 1000),
                "issued_at": iso_z(now),
                "expires_at": iso_z(exp_dt),
                "session_token_sha256": hashlib.sha256(
                    payload_session_token.encode("ascii")
                ).hexdigest(),
                "fingerprint": fp,
                "build_id": build_id,
                "auth_context_version": 2,
                "session_kind": "payload",
                "lease_features": features,
            }
            signed_canon = canonical_json(signed_obj)
            sig = state.signer.sign_canonical_es256_p1363(signed_canon)

            base["payload_session_token"] = payload_session_token
            base["session_token"] = payload_session_token
            base["signed_session"] = {
                "status": "ok",
                "signed": signed_obj,
                "signed_canonical": signed_canon,
                "signatures": [
                    {
                        "key_id": state.signer.key_id,
                        "alg": "ES256-P1363",
                        "sig": sig,
                    }
                ],
            }
            return base

    return PawycLocalHandler


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Local 127.0.0.1 server from requests_log.jsonl")
    p.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    p.add_argument("--port", type=int, default=443, help="Bind port (default: 443 for HTTPS, use e.g. 8080 with --http)")
    p.add_argument("--http", action="store_true", help="Serve plain HTTP instead of HTTPS")
    p.add_argument("--mode", choices=["replay", "dynamic"], default="replay", help="Response mode (default: replay)")
    p.add_argument("--log", type=Path, default=None, help="Optional capture log overriding the built-in API templates")
    p.add_argument("--payload", type=Path, default=DEFAULT_PAYLOAD_PATH, help="Path to payload binary for /api/v1/payload/fetch")
    p.add_argument("--cert-dir", type=Path, default=DEFAULT_CERT_DIR, help="Directory for local TLS cert and ES256 key")
    return p.parse_args()


class LoggingThreadingHTTPServer(ThreadingHTTPServer):
    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseHTTPRequestHandler],
        state: ServerState,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._state = state
        self._ssl_context = ssl_context
        super().__init__(server_address, RequestHandlerClass)

    def get_request(self) -> tuple[Any, Any]:
        sock, addr = super().get_request()
        if self._ssl_context is None:
            self._state.log_event("TCP", f"{addr[0]}:{addr[1]}", {}, 0, "accepted_plain")
            return sock, addr
        try:
            tls_sock = self._ssl_context.wrap_socket(sock, server_side=True)
            self._state.log_event(
                "TLS",
                f"{addr[0]}:{addr[1]}",
                {},
                0,
                f"handshake_ok {tls_sock.version()}",
            )
            return tls_sock, addr
        except Exception as e:
            self._state.log_event("TLS", f"{addr[0]}:{addr[1]}", {}, 0, f"handshake_err: {e}")
            try:
                sock.close()
            except OSError:
                pass
            raise


def main() -> int:
    args = parse_args()
    fixtures = load_replay_fixtures(args.log)
    try:
        journal_storage = ensure_native_journal_storage()
        print(f"Native journal storage: {journal_storage}", flush=True)
    except OSError as error:
        print(f"Native journal storage unavailable: {error}", file=sys.stderr, flush=True)

    signer = LocalSigner(args.cert_dir)
    state = ServerState(
        mode=args.mode,
        fixtures=fixtures,
        payload_path=args.payload,
        signer=signer,
        log_file=BASE_DIR / "local_server_requests.log",
    )

    state.import_profile_owner_bindings(BASE_DIR / "local_server_requests.log")
    recorded_profiles = BASE_DIR / "payload_json_exchanges.jsonl"
    if recorded_profiles.is_file():
        imported = state.import_recorded_profiles(recorded_profiles)
        print(f"Imported {imported} recorded device profiles", flush=True)

    ssl_ctx: ssl.SSLContext | None = None
    scheme = "http"
    if not args.http:
        cert_path, key_path = ensure_tls_cert(args.cert_dir)
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        scheme = "https"

    server = LoggingThreadingHTTPServer((args.host, args.port), make_handler(state), state, ssl_ctx)

    has_payload, size, sha = state.payload_info()
    print(f"Listening on {scheme}://{args.host}:{args.port} (mode={args.mode})", flush=True)
    print(f"Loaded {len(fixtures)} endpoint fixtures from {args.log if args.log is not None else 'built-in templates'}", flush=True)
    if has_payload:
        print(f"Payload ready: {args.payload} ({size} bytes, sha256={sha})", flush=True)
    else:
        print(f"Payload missing: {args.payload} (/api/v1/payload/fetch will return HTTP 503)", flush=True)
    if args.mode == "dynamic":
        print(f"Local ES256 key_id : {signer.key_id}", flush=True)
        print(f"Local ES256 pubkey : {signer.pubkey_hex}", flush=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.", flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit("Use Gunicorn app:create_app() to enable mandatory license and bridge authentication")



PROFILE_GENERATION_TRACE = {'seed_generator': '0x14003e8e0', 'core_profile_generator': '0x140048370', 'profile_serializer': '0x14004a4b0', 'legacy_compatibility_rewriter': '0x14004c080', 'sync_function': '0x140197590', 'cloud_resolve': '0x14002f590', 'extended_json_limit_bytes': 65536, 'extended_json_encoder': '0x14003e000', 'client_generated': True, 'core_fields': ['MACHINEGUID', 'PRODUCTID', 'COMPUTERNAME_DNS', 'COMPUTERNAME_NETBIOS', 'HWPROFILEGUID', 'PROFILE_SEED', 'INSTALL_DATE_UNIX', 'BASELINE_CORE_HASH', 'EXTENDED_PROFILE_JSON'], 'limits': 'Exact deterministic per-field generators and extended JSON producer are not yet fully translated.'}
