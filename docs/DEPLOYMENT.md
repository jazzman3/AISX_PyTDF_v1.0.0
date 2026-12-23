# Deployment and production acceptance

## 1. Local prerequisites
Python 3.12, 2 CPU cores and 2 GiB memory as a starting estimate (not load-tested), sufficient local disk, administrative control of the host, and an external IdP for real deployment. Runtime dependencies are PyCryptodome and Gunicorn; no Rust toolchain needed. The local HTTP demo is not a production configuration. Never expose it to a network.

Linux/macOS: create virtual environment, install requirements, run scripts/demo.sh. Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install pycryptodome==3.23.0
$env:PYTDF_DEMO='1'
$env:PYTDF_STATE="$PWD\state"
$env:PYTDF_KAS_PASSPHRASE=(.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))")
$env:PYTDF_ISSUER='https://demo.local'
$env:PYTDF_AUDIENCE='pytdf'
.\.venv\Scripts\python.exe -m pytdf demo-init
.\.venv\Scripts\python.exe -m pytdf serve-dev
```

Use a second PowerShell terminal with the same private environment settings, default URL overridden via PYTDF_URL=http://127.0.0.1:8080. Mint a token with `python -m pytdf demo-token admin --role policy-admin`; assign output to PYTDF_TOKEN. Follow policy and protection commands in OPERATIONS; use --loopback-http before subcommand. Prefer running demo.sh under WSL with self-contained ephemeral credentials. Never carry demo identity keys into production.

## 2. Provision production trust

1. Create a dedicated service user and an empty private persistent directory (mode 0700, owner only). Set PYTDF_STATE to that directory. Use encrypted storage.
2. Set PYTDF_KAS_PASSPHRASE from secret manager (at least 24 characters, generated high entropy). Do not place it in repo, image, Docker args, shell history or shared logs. This implementation reads an environment variable; restrict process inspection. Rotate the passphrase only through controlled offline key re-encryption, which is not automated.
3. Set PYTDF_ISSUER to the exact HTTPS issuer and PYTDF_AUDIENCE to the dedicated access-token audience. Do not set PYTDF_DEMO. Configure the external IdP to issue signed RS256 access tokens, with kid, issuer, audience, subject, iat, exp (max 3600 sec), optional nbf, tenant, roles array and attributes array. Subject and tenant must match identifier syntax. Prefer short lifetimes. Only trusted IdP administrators may assign privileged roles or attributes; no self-service edits.
4. Obtain the IdP signing JWKS from independently verified issuer discovery and HTTPS endpoint. Validate ownership, key IDs, RSA keys and signing use. Save as PYTDF_STATE/jwks.json with restrictive permissions. This is a manually managed snapshot, not live discovery. Use atomic file replacement and overlapping signing keys for rotation; remove compromised keys promptly. Service reads the file on each verification.
5. Run `python -m pytdf rotate-key kas-v1` with production state/passphrase configured. This writes encrypted PKCS#8 private key, active pointer, and initializes DB. Keep an offline encrypted backup. Do not generate a local demo issuer.
6. Verify role/tenant mapping and denial tests against actual tokens. Reject ID tokens; use a dedicated audience exclusively for access tokens. The profile does not enforce token_use claim. Set IdP policies accordingly.

## 3. Start service and TLS

```bash
gunicorn --bind 127.0.0.1:8080 --workers 2 --threads 2 --timeout 60 pytdf.wsgi:application
curl --fail http://127.0.0.1:8080/health
```

Use a service manager or container. Install the reverse proxy configuration in deploy/nginx.conf.example, replace hostname/certificate paths, test config and enable TLS. Block direct access to the backend. Configure rate limiting, trusted firewall, certificate rotation, secret injection, central metrics/logging, and access-log redaction. HTTPS clients validate certificates and do not follow redirects or proxies. For a private CA, configure host trust appropriately.

## 4. Container deployment

Build with `docker compose build`. Provision state as above *before* startup, with UID/GID 10001 ownership. Set PYTDF_HOST_STATE to the absolute directory, PYTDF_ISSUER, PYTDF_AUDIENCE, PYTDF_KAS_PASSPHRASE via the deployment secret facility. Run `docker compose up -d`; verify logs and localhost health. Only localhost host port is mapped. Terminate TLS at the host reverse proxy; do not publicize port 8080. Container has read-only root, writable state and tmpfs, no capabilities, non-root user. This is a single-host pilot; actual Docker/Compose launch must be validated in the target environment.

## 5. Acceptance
- Test exact configured issuer/audience, expiry, mismatched tenant, unauthorized role, missing attributes, explicit deny, token tampering and key rotation.
- Encrypt and recover representative non-sensitive fixtures, compare SHA-256 and verify corrupted manifests/payloads fail. Confirm no plaintext files on server.
- Revoke policy and verify further recovery fails; already released plaintext is not revocable.
- Verify backups with SQLite online backup API (not file copy while live) and encrypted private keys, active pointer, JWKS and secret reference; restore on isolated system and compare audit anchor.
- Confirm TLS certificate chain, private backend, protocol settings, rate limits, storage permissions, API request size and timeout behavior.
- Scan dependencies and container for vulnerabilities; use hash-pinned supply chain lock, signed images and independent penetration test. Audit source and cryptographic protocol with qualified reviewer.
- Load test worst-case RSA operations, SQLite write locks and disk growth; establish SLOs. Do not scale SQLite on shared network volume. High availability, cloud KMS/HSM, PostgreSQL migration and automatic JWKS refresh are future engineering work.
- Obtain security officer approval before handling regulated or sensitive production data.

## 6. Rollback and restore
Stop traffic and writers; preserve current audit chain and take backup. Restore only a consistent set of policy DB/keyring/JWKS and secret. Do not restore old policies to silently undo a revocation: reconcile security changes first and require approval. Older images must understand the format and policy schema. Retest authorization before returning to service. For key compromise, stop affected KAS, rotate key material and re-encrypt affected data via authorized migration; revoking future requests cannot claw back already decrypted copies.
