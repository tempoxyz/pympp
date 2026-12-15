---
pympp: major
---

Tightened `parse_authorization` and `parse_payment_receipt` to reject padded base64url tokens, breaking callers that previously relied on the lenient behavior. Added a new `parse_received_authorization` function for server-side use that still accepts legacy padded credentials from older clients while emitting a one-time warning.
