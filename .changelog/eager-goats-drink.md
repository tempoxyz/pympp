---
pympp: patch
---

Fixed a bug where a `payment-expired` response answering a sent credential could incorrectly trigger payment of a new Challenge, risking double payment. Now, once `payment-expired` answers a sent credential, only that same credential may be resent for the same Challenge for the remainder of the request.
