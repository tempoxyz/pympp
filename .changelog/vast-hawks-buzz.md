---
pympp: patch
---

Fixed handling of mixed digest settings in composed x402 routes: instead of raising a `TypeError`, the server now keeps native challenges for all offers and returns a partial header with only the compatible offer, including an error message indicating the digest settings conflict.
