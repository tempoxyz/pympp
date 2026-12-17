---
pympp: patch
---

Fixed the HTTP and MCP clients paying a fresh Challenge after a server answered a sent Credential with `payment-expired`, which could pay twice. They now return that answer and only send the same Credential again when the server offers its Challenge again.
