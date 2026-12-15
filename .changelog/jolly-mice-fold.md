---
pympp: minor
---

Added support for the Tempo facilitator's `nonce-v1` recipient binding in x402 payments. Introduced a new `tempoSettlementSalt` optional field on `AuthorizationPayload` and a new internal `_tempo_settlement` module that computes the EIP-3009 nonce committing to the Tempo payout address, salt, and chain; the salt is forwarded through verify and settle calls to the facilitator. Also fixed `model_dump` to use `exclude_none=True` when converting credentials to their wire representation.
