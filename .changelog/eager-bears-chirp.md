---
pympp: patch
---

Added `response_headers` and `challenge` to `PaymentCheck`, so payment checks can add headers, such as proof requests, to 402 responses. Each header the `challenge` callback returns must be listed in `response_headers`.
