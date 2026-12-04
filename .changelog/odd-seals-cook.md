---
pympp: patch
---

Fixed memo handling for Tempo sponsored pull charges: the client now uses `methodDetails.memo` as the primary transfer memo when it is a valid 32-byte hex string, falling back to challenge-bound attribution otherwise. Validation was updated to only require a challenge-bound memo for unsponsored pulls and body-bound challenges, allowing sponsored pulls without a digest to carry a server-specified memo.
