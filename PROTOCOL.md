# Bridge ↔ Host, version 1

All production traffic uses the Railway HTTPS URL. Verify the remote HTTPS certificate. The local Windows TLS certificate and the Railway HTTPS certificate are independent.

The host accepts public `GET /health` and `GET /bridge/v1/info`. All `/api/v1/...` routes require the authenticated envelope below. The bridge forwards client request bodies byte-for-byte; no original client private key, captured session or machine database is needed to register.

## Local identity

Create an ECDSA P-256 private key and a matching X.509 certificate on the PC. Keep the private key locally. Persist a random installation_id of exactly 32 lowercase hex characters. Neither the certificate subject nor installation_id needs a username or hardware serial.

The certificate SHA-256 fingerprint is calculated over DER bytes and encoded as 64 lowercase hex characters. Certificates must currently be valid and have a P-256 public key. Registration establishes possession of that key; the host does not treat an arbitrary Windows CA chain as account authorization.

## Activate

`POST /bridge/v1/activate`, JSON body:

```json
{
  "code": "USER_CODE",
  "certificate_pem": "-----BEGIN CERTIFICATE-----\n...",
  "installation_id": "32_lowercase_hex_characters",
  "timestamp": "unix_seconds_as_decimal_string",
  "nonce": "32_fresh_lowercase_hex_characters",
  "signature": "standard_base64_of_DER_signature"
}
```

Sign these UTF-8/ASCII bytes, joining fields with one LF and **no final LF**:

```text
BRIDGE-ACTIVATE-V1
SHA256_ASCII_HEX_OF_CODE
CERTIFICATE_SHA256_HEX
INSTALLATION_ID
TIMESTAMP
NONCE
```

Use ECDSA SHA-256; encode the signature as ASN.1 DER and then standard Base64. SHA256_ASCII_HEX_OF_CODE means SHA-256 over the code's UTF-8 bytes, rendered as lowercase hex. Do not hash the decoded binary value of a hexadecimal code.

The response returns `bridge_token`, `session_expires_at`, `license_expires_at`, `activated_at`, and `certificate_fingerprint`. Times are Unix seconds. The code lifetime begins only after code validity, certificate proof and replay protection succeed. Activating the same code again does not extend its lifetime. A bridge session lasts at most 24 hours and never outlives the code.

## Signed requests

Add these headers to every protected request:

```text
Authorization: Bearer BRIDGE_TOKEN
X-Bridge-Timestamp: UNIX_SECONDS
X-Bridge-Nonce: FRESH_32_HEX
X-Bridge-Signature: BASE64_DER_SIGNATURE
```

Sign the following bytes with ECDSA SHA-256, LF separators, no trailing LF:

```text
BRIDGE-REQUEST-V1
SHA256_ASCII_HEX_OF_BRIDGE_TOKEN
HTTP_METHOD_UPPERCASE
EXACT_REQUEST_TARGET
TIMESTAMP
NONCE
SHA256_HEX_OF_RAW_BODY_BYTES
```

The target includes the path and, when present, `?query`, exactly as sent in the HTTP request line. The body hash is over transmitted bytes, before JSON parsing. GET uses an empty body. Timestamps must be within ±90 seconds of server time. Nonces must be fresh per session; even a legitimate repeated request must receive a new nonce and signature. Do not forward local certificate-trust credentials in unrelated headers.

Example existing routes: `POST /api/v1/auth/challenge`, `/auth/validate`, `/payload/bootstrap`, `/identity-profile/resolve`, `/hwid-backup/status`, `/release/manifest/v2`, `/driver/fetch`, `/filter/fetch`. Their JSON/binary response formats remain those of the previous local engine. Native `session_token` inside a client body is separate from the HTTP bridge_token. Each native session is restricted to the license that created it.

`GET /bridge/v1/status` returns the code/session expiry and the registered certificate fingerprint.

`POST /bridge/v1/refresh` with a signed `{}` body returns a new bridge_token. Refresh before the session expires. The old token remains valid for up to 5 minutes to allow in-flight requests to finish. Code and certificate revocation are still checked on each request. If the bridge was offline until its token expired, activate again with the same unexpired code and a new signed registration request.

`GET /bridge/v1/info` returns the public P-256 response-signing key and its key ID. This is not the bridge TLS certificate and not a private signing key.

## Errors and persistence

Envelope errors have JSON `{"status":"error","reason_code":"..."}`. Common statuses: 400 invalid message; 401 missing/expired bridge session; 403 invalid proof, expired/revoked code or certificate; 409 replay; 413 body limit; 429 activation rate limit. Invalid proofs do not consume activation time. Native API errors retain their original response format.

Request JSON bodies may be up to 16 MiB; certificate registration is limited to 32 KiB. Individual native profile and backup size limits remain enforced by the existing engine. Activation is limited to 60 attempts per minute per source address; failed attempts count too.

All durable state is stored in the host's `/data` Volume: `host.sqlite`, signing keys, lease key and encrypted native-session state key. The future bridge must not store profile or backup databases locally. The original executable's own behavior is outside this host implementation.

Use `protocol.py` as the reference implementation of canonicalization and signature verification. `tests/test_host.py` includes an in-memory test signer, not a production bridge or a Windows certificate installer.
