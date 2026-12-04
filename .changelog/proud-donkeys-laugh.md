---
pympp: minor
---

Changed `CredentialReplayedError` to respond with 402 `invalid-challenge` and a fresh challenge instead of 403 `verification-failed`, as mppx does. The HTTP and MCP clients now treat an `invalid-challenge` answer to a credential they sent as final and never pay again, and a request whose `Authorization` header carries a payment credential beside another scheme is never paid again either. Clients from earlier pympp releases pay that fresh challenge, so upgrade clients before servers.
