---
pympp: major
---

Required an API-specific `audience` for Tempo ID verification in `create()`, refusing `None`, blank strings, or the issuer's own origin/userinfo endpoint. Existing callers that omitted `audience` or relied on it defaulting to the issuer's origin will now receive a `TypeError`.
