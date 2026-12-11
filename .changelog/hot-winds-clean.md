---
pympp: patch
---

Fixed key set fetching to skip payment when using an mpp `PaymentTransport` client, ensuring JWKS requests are never paid for by passing the `mpp.payment_attempted` extension flag.
