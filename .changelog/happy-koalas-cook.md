---
pympp: minor
---

Added a new `replaced` field to `AttemptOutcome` to indicate when a transport sends another credential in place of the current one. Fixed the Tempo session client to raise `PaymentOutcomeUnknownError` instead of signing a second open when an unacknowledged session open is replaced by another challenge, preventing duplicate channel opens.
