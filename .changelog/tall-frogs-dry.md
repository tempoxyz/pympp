---
pympp: patch
---

Fixed challenge parsing to match mppx parity: `parse_www_authenticate` now locates the first `Payment` challenge within a multi-scheme `WWW-Authenticate` value (RFC 9110 §11.6.1), accepts an empty `realm` string as valid, and validates that optional echo fields (`expires`, `digest`, `description`, `opaque`) are strings when present rather than silently coercing them. Extracted `split_payment_challenges` from `_payment_challenges` in the transport layer to share the scheme-aware splitting logic.
