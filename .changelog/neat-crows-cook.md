---
pympp: patch
---

Fixed the client paying a Challenge whose `digest` does not match the request body: it now skips the offer, or raises `PaymentError` when no offer matches.
