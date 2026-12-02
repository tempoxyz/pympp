---
pympp: patch
---

Added HTTPS-only mode to both the server and client. The server can now be configured (via `require_https` parameter or the `MPP_REQUIRE_HTTPS` environment variable) to return a 400 error instead of a payment challenge for non-HTTPS requests, and the client can be configured to refuse sending credentials to non-HTTPS URLs on non-loopback hosts.
