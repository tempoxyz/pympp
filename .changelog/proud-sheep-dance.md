---
pympp: patch
---

Fixed the client treating a legacy x402 `X-PAYMENT` Credential on a `HEAD` request as unsent, which made it try to pay again.
