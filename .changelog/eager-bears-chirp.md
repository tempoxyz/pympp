---
pympp: minor
---

Added `response_headers` and `challenge` fields to `PaymentCheck`, allowing payment checks to inject custom headers (e.g. proof requests) into 402 responses. The `challenge` callback receives all `Challenge` objects from the 402 and may return headers, each of which must be declared in `response_headers` to prevent overwriting protected payment headers.
