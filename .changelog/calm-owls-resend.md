---
pympp: patch
---

Changed servers to answer a payment whose outcome is unknown, including a Tempo charge whose broadcast got no receipt, with a 402 `payment-outcome-unknown` problem and no Challenge, instead of an error. The HTTP and MCP clients now send the same Credential again on `payment-outcome-unknown`, and when they stop without a settled payment `PaymentTransport` emits `payment.failed` with a `PaymentOutcomeUnknownError` and `McpClient` raises one carrying the Credential.
