---
pympp: patch
---

Fixed a bug where a `PaymentTransport` nested inside another `PaymentTransport`'s inner transport chain could attempt to pay a 402 before the outer transport had a chance to handle it. Now raises `ValueError` if a `PaymentTransport` is passed directly as `inner`, and raises `PaymentError` at request time if one is reached through the inner transport chain via context variable tracking.
