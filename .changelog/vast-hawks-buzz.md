---
pympp: patch
---

Fixed composed x402 routes whose offers differ in `digest`: requests with a body now get a 402 that keeps every Payment Challenge, not a `TypeError`.
