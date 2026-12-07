---
pympp: minor
---

Changed routes that bind no body to check a Credential's digest against the HTTP request's own body, as mppx does, instead of refusing every digest; `validate_credential` and `pay` do this when given `http_request` without `body`, so a route that binds another value with `body=` must pass it to `validate_credential`. Servers keep issuing colonless digests and accept the RFC 9530 form (`sha-256=:<base64>:`) that mppx issues, in Challenges and x402 bindings.
