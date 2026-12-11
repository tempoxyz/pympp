---
pympp: patch
---

Fixed a bug where the 402 response connection was not released before quoting a Zone fee, which could deadlock when the fee quote shared the same connection pool. The 402 response body is now buffered and the connection freed prior to any fee quote call.
