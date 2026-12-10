---
pympp: patch
---

Tempo RPC errors for an HTTP error status, including those from Zone payments, charge verification and hosted fee payers, no longer include the request URL, which may carry an API key in its path or query.
