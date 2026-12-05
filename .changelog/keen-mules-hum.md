---
pympp: minor
---

Added support for recovering a Tempo charge whose response was lost. When the same `Credential` is sent again for the same request (e.g., after a network failure), the original `Receipt` is returned once without settling again, using a new `_settled` store and `_payment_replay` module to manage per-credential recovery records atomically.
