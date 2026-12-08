---
pympp: minor
---

Added a requirement that push (hash, Zone) and proof credentials must present a challenge carrying a per-issuance nonce; without one, `InvalidChallengeError` is raised, matching mppx's `challengeNonce: false` behavior. Changed the nonce format to 16 random bytes encoded as base64url, and updated misbound-memo errors on push payments to raise `VerificationError` instead of `CredentialReplayedError`.
