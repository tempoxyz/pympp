---
pympp: minor
---

Added `credential_grace_ms` option to `ServerMethod`, allowing custom methods to accept credentials for a configurable window after their challenge expires. Introduced bound-grace markers in challenge opaque metadata and `prefer_grace` routing so credentials are directed to the method that issued their grace.
