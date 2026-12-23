---
pympp: patch
---

Fixed the Tempo session client signing a second open when the server answers an unacknowledged open with another Challenge: it now raises `PaymentOutcomeUnknownError`, over HTTP and MCP. Added `AttemptOutcome.replaced`, which tells a method that another Credential would replace the one it sent.
