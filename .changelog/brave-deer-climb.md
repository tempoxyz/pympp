---
pympp: patch
---

Added `ServerMethod.rebuild_challenge_on_failure`, which builds the retry Challenge after a failed verification from a fresh `resolve_request` call, as mppx's `rebuildChallengeOnFailure` does.
