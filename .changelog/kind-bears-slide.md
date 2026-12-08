---
pympp: minor
---

`BodyDigest.compute` and server Challenges now issue body digests in the RFC 9530 byte-sequence form (`sha-256=:<base64>:`), matching mppx. Compare digests with `BodyDigest.verify` or `BodyDigest.canonical` rather than as strings.
