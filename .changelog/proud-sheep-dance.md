---
pympp: patch
---

Fixed a bug where a legacy x402 `X-PAYMENT` credential on a `HEAD` request was not treated as an already-sent credential, causing the client to incorrectly attempt payment again. Moved `LEGACY_PAYMENT_SIGNATURE_HEADER` from `_negotiator.py` to `_types.py` to allow shared access across modules.
