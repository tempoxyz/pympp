---
pympp: patch
---

Fixed the `_body_digest.compute` function to issue digests in the RFC 9530 byte-sequence form (`sha-256=:<base64>:`) instead of the colonless form, aligning with how mppx issues digests. Updated the server's `_verify_or_challenge` to pass the digest through `canonical` before use, and updated tests to reflect the new format.
