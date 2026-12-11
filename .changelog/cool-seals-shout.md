---
pympp: minor
---

Added `TempoPayments.charges()` to return one Stripe Tempo charge method per supported currency in offer order, and updated `TempoPayments.charge()` to accept an optional `currency` keyword argument (defaulting to OUSD). The Stripe Tempo rail now offers OUSD first, followed by USDC.e in live mode or pathUSD in test mode.
