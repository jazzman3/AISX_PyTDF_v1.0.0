# AISX PyTDF — Python-native data-centric security framework

Version 1.0.0 | Production-oriented reference implementation

AISX PyTDF implements the main architectural ideas of OpenTDF: client-side envelope encryption, policy administration (PAP), attribute-based authorization (PDP), identity/entity resolution (PIP), a key access service (KAS), and auditable access. It uses an **independent, versioned AISX package and REST protocol**, not the official TDF 3/NanoTDF wire format. Official OpenTDF SDKs cannot open these containers. No affiliation or conformance claim. For actual cross-vendor TDF interoperability, use the upstream platform or implement and verify its specifications and protocol vectors separately.

## Quickstart

Python 3.12; no Rust toolchain or Rust runtime dependency is required by the listed application dependencies. PyCryptodome provides native C cryptographic primitives; the application and API are Python. The platform runs as a Python WSGI service; optional Gunicorn production server runs on Linux. Both dependencies are pinned; resolve and verify hashes for the target environment before release.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
bash scripts/demo.sh
python -m unittest discover -s tests -v
```

Demo: fresh temporary key and identity material; local HTTP only, simulated signed identities, one policy, authorized encrypted file roundtrip and unauthorized denial. No plaintext leaves the client. Demo deletes its temporary state on exit. Windows: see [Deployment](docs/DEPLOYMENT.md) for PowerShell steps; use WSL/Linux for Gunicorn.

## Components

```mermaid
flowchart TD
  IDP[External OIDC issuer] -->|Signed RS256 token| SDK[Python client / CLI]
  IDP -->|Trusted JWKS snapshot| PIP[Identity resolver]
  SDK -->|TLS: policy and public KAS key| API[WSGI API]
  SDK -->|AES-256-GCM encrypt locally| TDF[Protected ZIP container]
  SDK -->|TLS: manifest + ephemeral RSA public key| API
  API --> PIP
  API --> PAP[Policy administration]
  API --> PDP[ABAC authorization]
  PAP --> DB[(SQLite policy revisions)]
  PDP --> DB
  PDP -->|Allow| KAS[Key access service]
  KAS --> KEYS[(Encrypted RSA keys)]
  KAS -->|Recipient-wrapped DEK| SDK
  API --> AUD[(Hash-chained audit)]
  SDK -->|Authenticate + decrypt locally| OUT[Plaintext on authorized endpoint]
```

All logical server components run in one process; separation into microservices is not included. SQLite and local key files intentionally target single-host deployments. No distributed consistency claim.

## Feature matrix

| Capability | Implementation |
|---|---|
| Envelope encryption | Random AES-256 key per object, GCM with 96-bit nonce/128-bit tag |
| Key wrapping | RSA-OAEP SHA-256, 3072-bit keys, fixed domain label |
| Policy binding | HMAC-SHA256 binding all manifest fields; authenticated header as AES AAD |
| Access control | Signed tenant, role and attribute claims, all/any/deny checks |
| Policy lifecycle | Versioned immutable rules, latest publication revokes old revisions |
| Key access | Unwrap only after authorization, rewrap to client-generated ephemeral public key |
| Identity | RS256 access token verification against locally provisioned trusted JWKS, issuer/audience/time validation |
| Encryption SDK | Client-side protection/recovery, bounded archive parser, no overwrite |
| Audit | Tenant-filtered latest 200 records, local chain verification and head export |
| Key rotation | Offline administrative generation, atomic active-key pointer, retain old keys |
| Deployment | Linux Gunicorn, Docker, reverse proxy sample, GitHub Actions |
| Integration | REST endpoints, importable Python SDK, CLI |

## REST endpoints

All endpoints except health require a valid Bearer access token. Requests and responses are JSON; no plaintext payload is accepted by the service.

| Verb/path | Role | Purpose |
|---|---|---|
| GET /health | public | Basic storage/key readiness |
| GET /v1/kas/public-key | encrypt | Active KAS key id and PEM |
| GET /v1/policies/{id} | encrypt | Active policy id/revision/tenant |
| POST /v1/policies | policy-admin | Publish rules and revoke previous versions |
| POST /v1/policies/revoke | policy-admin | Revoke exact revision |
| POST /v1/authorization/decision | decrypt | Advisory decision for caller, does not issue key |
| POST /v1/kas/rewrap | decrypt | Evaluate policy and rewrap key |
| GET /v1/audit | auditor | Latest 200 tenant-scoped security events |

Policy publication JSON: `{"id":"confidential","rules":{"all":["department:engineering"],"any":["clearance:secret","clearance:top-secret"],"deny":["suspended"]}}`.
All positive all attributes required, at least one any attribute if specified, any denial attribute overrides. Empty positive conditions are rejected. Attribute strings are exact case-sensitive matches (mapping is the IdP's responsibility).

## Python integration

```python
import os
from pytdf.client import Client
client = Client("https://tdf.example.com", os.environ["PYTDF_TOKEN"])
client.protect("design.pdf", "design.tdf", "confidential")
client.recover("design.tdf", "authorized-copy.pdf")
```

Do not expose tokens in shell history or logs. The output pathname must not exist. 32 MiB limit. Package metadata (tenant, policy, document id, key id, revision and cryptographic metadata) is not secret. Use authorized endpoints and secured local disks.

## Documentation

- [Deployment and production acceptance](docs/DEPLOYMENT.md)
- [Operations and enterprise use cases](docs/OPERATIONS.md)
- [Security, format and threat model](docs/SECURITY.md)
- [Upstream OpenTDF references and differences](docs/INTEROPERABILITY.md)

A production deployment requires an external security review, real identity-provider integration tests, dependency and image scanning, TLS ingress validation, encrypted backup recovery and load/availability testing. This reference is not a certified security product or a replacement for official OpenTDF where interoperability is mandatory.
