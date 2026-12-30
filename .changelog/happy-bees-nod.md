---
pympp: patch
---

Added a `credential_grace_ms` option to `ServerMethod`, so a custom method can accept a Credential for a payment made in time but presented after its Challenge expires.
