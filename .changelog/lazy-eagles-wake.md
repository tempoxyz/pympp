---
pympp: patch
---

Tempo RPC errors for an HTTP error status no longer include the RPC URL in the error message, preventing potential API key leakage from URLs that carry credentials in their path or query string.
