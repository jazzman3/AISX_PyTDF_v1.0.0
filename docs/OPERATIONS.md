# Operations manual

## Roles
- policy-admin: publish/revoke rules; cannot recover without explicit decrypt role and matching attributes.
- encrypt: retrieve active policy references and KAS public key.
- decrypt: evaluate own entitlements and request key rewrap.
- auditor: view last 200 events in own tenant.
- host operator: controls encrypted keyring, issuer trust, backups and full audit verification; highly privileged.

## Workflow: protect and share
1. Administrator defines classification/department/project attributes and IdP assignments.
2. Publish policy for a tenant:
```bash
export PYTDF_URL=https://tdf.example.com
# PYTDF_TOKEN provided by approved OAuth client / secret facility
python -m pytdf publish-policy engineering '{"all":["department:engineering"],"any":["clearance:secret","clearance:top-secret"],"deny":["suspended"]}'
```
3. As an encrypt role, run `python -m pytdf protect design.pdf design.tdf engineering`. Retrieve public key and active revision. Client creates random DEK, encrypts with authenticated AES, wraps DEK and binds the manifest. Store/send only protected file. Use content classification, legal and data handling processes as applicable.
4. Receiver obtains own access token, runs `python -m pytdf recover design.tdf authorized.pdf`. Client verifies container layout and ciphertext digest; KAS checks role, trusted attributes, current policy and binding. Allowed DEK is rewrapped to ephemeral client key. Client verifies authenticated encryption before atomic no-overwrite output.
5. `python -m pytdf inspect design.tdf` shows public metadata, not plaintext or proof of authenticity. Do not trust displayed metadata before decrypt validation.
6. Auditor runs `python -m pytdf audit`. Operator runs `python -m pytdf verify-audit` and sends seq/hash head to external immutable audit storage. Full event ingestion/export service is not included; implement retention and external anchoring.

```mermaid
sequenceDiagram
 participant Sender
 participant KAS
 participant ObjectStore
 participant Receiver
 Sender->>KAS: Bearer, get policy and public key
 Sender->>Sender: Encrypt locally + wrap key + bind manifest
 Sender->>ObjectStore: Protected container
 ObjectStore->>Receiver: Protected container
 Receiver->>KAS: Bearer + manifest + ephemeral public key
 KAS->>KAS: Identity, tenant, role, ABAC, policy binding
 alt Allowed
 KAS-->>Receiver: Wrapped key
 Receiver->>Receiver: Verify/decrypt locally
 else Denied
 KAS-->>Receiver: 403, no key
 end
```

## Use cases
- Federal research documents: confine decryption to explicit project and clearance claims; system is not FedRAMP/FIPS certified and must not handle classified data absent approvals.
- Enterprise RAG: store protected source docs outside the retrieval index; trusted ingestion service gets least privilege token. Never embed sensitive plaintext into a globally accessible index. Apply equivalent policy to derived text, embeddings, model caches and output. No native RAG connector is provided.
- Engineering collaboration: share protected CAD exports/csv under project policy. A recipient requesting access from a different tenant receives denial.
- Finance/commercial: protect reports at rest/in transit; authorized recipients still can copy plaintext. This tool does not enforce downstream usage controls.
- Agent and MCP security: give agent service identity narrowly scoped roles/attributes; human approval and tool policies remain separate controls. Do not pass raw keys or decrypted files to arbitrary tools.

## Advisory access checks
A caller with the decrypt role may POST {"id":"engineering","revision":1} to /v1/authorization/decision. This is a point-in-time prediction of authorization only. It neither checks the cryptographic binding of a specific object nor releases a key. The KAS always performs its own complete policy and integrity evaluation.

## Revocation and changes
`python -m pytdf revoke-policy engineering 1` with policy administrator token. Revocation immediately prevents new authorized key issuance after commit. Publishing a new revision automatically revokes every prior revision; old files cannot be recovered using new rules. Plan migration BEFORE change or retain authorized plaintext in protected temporary custody per approved procedures. There is no policy-mutation-in-place feature or automatic migration. Already issued DEKs and plaintext cannot be revoked.

Rotate KAS public keys with `python -m pytdf rotate-key kas-v2`. Keep old private keys for access to old packages; remove only after inventory and approved migration. Never reuse key IDs. Rotate signer JWKS with overlapping keys and short-lived tokens. Compromised issuer keys require immediate trust removal.

## Troubleshooting
401: token expiry, issuer/audience mismatch, missing kid, incompatible signing algorithm; inspect claims in a trusted local environment, do not send JWTs to online decoders.
403: unauthorized role, tenant mismatch, revoked policy, denied attributes, invalid binding or unknown key. Do not bypass checks. Verify correct policy revision and request identity.
404: unknown/revoked policy, absent route. Verify exact ID and tenant.
400/413: invalid JSON, header or archive schema, body limit. Do not extract untrusted archives.
503: failing storage, filesystem permissions, SQLite locks, secret or key problem. Stop requests if necessary, check service logs without exposing secrets, restore safe state. Do not downgrade TLS or authorization.
FileExistsError: choose a new output filename; protected/recovered files are never silently overwritten.
