---
pympp: minor
---

Added `rebuild_challenge_on_failure` option to `ServerMethod`, which re-runs `resolve_request` without the credential to build a fresh retry challenge after verification fails. Falls back to the original challenge if the rebuild raises or exceeds the 2-second timeout.
