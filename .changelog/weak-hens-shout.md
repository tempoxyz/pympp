---
pympp: patch
---

Added `settle='after-handler'` route option for EVM charges settled by an x402 facilitator, which checks the Credential without spending it, runs the handler, and only settles (via `await result.with_receipt(response)`) when the handler's response status is under 400. Includes process-local Credential claim tracking to prevent duplicate charges across concurrent or replayed requests.
