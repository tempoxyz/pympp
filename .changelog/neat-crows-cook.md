---
pympp: patch
---

Fixed the client to refuse Challenges whose `digest` field does not match the request body being sent. Added digest normalization to handle both RFC 9530 byte-sequence form and legacy colonless forms, and added tests covering various body types and digest formats.
