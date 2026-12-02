---
pympp: minor
---

Added support for secret key rotation on the server: `Mpp` and `verify_or_challenge` now accept a sequence of strings for `secret_key`, where the first key is used to issue new challenges and all keys are tried during verification. This allows previously-issued challenges to remain valid after rotating the HMAC secret.
