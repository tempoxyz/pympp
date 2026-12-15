---
pympp: patch
---

Fixed proof credential replay protection to apply even when no explicit store is configured, using the fallback store instead. Previously, proof credentials without an explicitly configured store remained reusable until challenge expiry; now they are claimed once per challenge by default.
