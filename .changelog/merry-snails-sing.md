---
pympp: minor
---

Added proxy environment variable support (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`) across all internal httpx clients, with graceful skipping of unparseable `NO_PROXY` entries. Added `rejection_reason` callback to `ClientMethod` and a `reasons` attribute to `NoMethodFoundError` to explain why each offered challenge was declined, and added `format_units` as a new public utility function.
