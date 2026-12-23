# OpenTDF relationship
OpenTDF is an open-source data-centric security specification and platform. Its architecture describes policy administration, authorization, entity resolution and key access, and its security specification includes cryptographic policy binding. Relevant official sources:
- https://opentdf.io/architecture
- https://opentdf.io/spec/concepts/security
- https://opentdf.io/getting-started/oidc
- https://opentdf.io/components/authorization
- https://opentdf.io/

AISX PyTDF is original Python implementation inspired by these concepts. It does not copy proprietary UI or upstream source. Official TDF3 manifests, segmented integrity, split/multi-KAS, OpenTDF ConnectRPC/gRPC protocol, assertions, NanoTDF, hierarchical attribute definitions, subject mapping APIs, obligations and interop test vectors are not implemented. Custom ZIP is intentionally versioned aisx-pytdf/1 and must not be advertised as standard OpenTDF. For interop, target specific upstream spec release, implement full manifest/key-access/segment integrity and SDK compatibility, run independent conformance fixtures and security review. This reference can serve as a teaching and portfolio implementation of zero-trust data-centric security concepts.
