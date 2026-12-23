---
pympp: minor
---

Tempo ID's `create()` required an API-specific `audience` and raised `TypeError` when it was missing, blank, or the issuer's origin or userinfo endpoint.
