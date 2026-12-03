---
pympp: patch
---

Fixed `format_www_authenticate` to raise `ValueError` when given a non-RFC 3339 `expires` value, and fixed `format_payment_receipt` to raise `ValueError` when the receipt status is not `"success"`. A settled payment's `Payment-Receipt` is still sent with the status its method returned, as in mppx.
