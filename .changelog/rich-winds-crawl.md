---
pympp: minor
---

Added per-call payment limits to `McpClient`: new `max_payments` and `max_resends` parameters on both `__init__` and `call_tool` control how many new credentials a single tool call may create or resend, raising `PaymentLimitExceededError` when exceeded. Extended `PaymentLimitExceededError` with a new `credential` field and `count` reason to surface the last-sent credential when a call hits its limit.
