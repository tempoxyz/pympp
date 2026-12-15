---
pympp: patch
---

Fixed facilitator error text from leaking into 402 responses. Added a `failure_reason` helper that uses short reason codes (`invalidReason`/`errorReason`) for client-facing errors and falls back to a generic message, ensuring raw upstream contract revert messages are never exposed to clients.
