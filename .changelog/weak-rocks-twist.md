---
pympp: minor
---

Added top-level `mpp.Client` (async HTTPX client with payment transport), `mpp.Server`, and a new `mpp.tempo` convenience module exposing a `charge()` shortcut for both payer and recipient sides. Also added a `PaymentRequired.response` property and improved `Decimal` amount handling with validation in server route options.
