---
pympp: minor
---

Changed body digest issuance to use the RFC 9530 byte-sequence form (`sha-256=:<base64>:`) instead of the previous colonless form, aligning with mppx. Added support for routes that bind no body to verify a credential's digest against the HTTP request's own body, and updated `validate_credential` / `pay` to enforce this when `http_request` is provided without `body`.
