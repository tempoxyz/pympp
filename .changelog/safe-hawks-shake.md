---
pympp: patch
---

Fixed 402 responses to include the specific reason a credential was rejected (e.g. `malformed-credential`, `invalid-challenge`, `payment-expired`) rather than always returning the generic `payment-required` problem type. The internal `verify_or_challenge` logic was refactored to propagate rejection errors through a private `_verify_or_challenge` helper, with no changes to the public API.
