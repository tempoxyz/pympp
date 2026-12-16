---
pympp: minor
---

Added `TempoPayments.charges()`, which returns one Stripe Tempo charge method per currency in offer order, and a `currency` argument to `TempoPayments.charge()`. Changed the Stripe Tempo rail to offer OUSD first, followed by USDC.e in live mode or pathUSD in test mode.
