---
pympp: minor
---

Added OUSD as a supported Tempo fee token, now prioritized first in `FEE_TOKENS` and `AUTO_SWAP_CURRENCIES` for both mainnet and testnet. OUSD can now fund both swap payments and transaction fees directly. An OUSD charge pays gas in OUSD only when the balance covers the payment plus the fee, otherwise in the first supported fee token that covers the fee. Access-key payers prefer fee tokens and swap currencies their key's spending limits cover. Local fee payers pick the first allowed token covering the gas budget, then one they hold any of, then pathUSD.
