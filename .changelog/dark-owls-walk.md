---
pympp: patch
---

Fixed proof Credential replay protection to use the fallback store when no store is configured. Proof Credentials were reusable until Challenge expiry and became single use per Challenge by default.
