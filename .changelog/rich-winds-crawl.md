---
pympp: patch
---

Added per-call payment limits to `McpClient`: new `max_payments` and `max_resends` parameters on both `__init__` and `call_tool` control how many Credentials a single tool call may create or send again, raising `PaymentLimitExceededError` when exceeded. Extended `PaymentLimitExceededError` with a new `credential` field and `count` reason to surface the last-sent Credential when a call hits its limit.
