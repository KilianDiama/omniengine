⚡ Engineered by Kiliandiama | The Diama Protocol [10/10] | All rights reserved.
OmniEngine

OmniEngine is a secure, signed, and conflict-resistant distributed storage engine designed for P2P applications, multi-device setups, or any system that demands absolute integrity and confidentiality.

With OmniEngine, your data is always:

Encrypted: XChaCha20Poly1305 with AAD tied to ID and schema.

Signed: Every node is signed with Ed25519 to guarantee authenticity.

Traceable and syncable: Vector clocks and deterministic merging resolve conflicts.

Secure in memory: Sensitive payloads are zeroized after use.

Key Features

✅ Authenticated encryption (XChaCha20Poly1305)

✅ Ed25519 signatures on domain-derived BLAKE3 digests

✅ Conflict resolution via vector clocks

✅ Deterministic node preference: causality → timestamp → signature

✅ Secure reading with schema validation

✅ Automatic zeroization of sensitive payloads

✅ Concurrency optimized (DashMap, Arc)
