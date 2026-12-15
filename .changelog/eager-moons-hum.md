---
pympp: minor
---

Added support for TIP-1165 pre-authorized proof signatures, allowing access keys that have not yet been registered on-chain to verify proofs. Implemented `_pre_authorized` module for decoding and validating pre-authorized signature bundles, and updated `ChargeIntent` to verify them via on-chain reads (`SignatureVerifier`, `AccountKeychain`, block timestamp).
