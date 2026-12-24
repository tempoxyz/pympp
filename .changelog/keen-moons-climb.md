---
pympp: patch
---

Fixed hex EVM address comparison to be case-insensitive when binding Challenges, so a Challenge issued with a checksummed address still matches a request carrying it in lowercase. Added pre-broadcast receipt lookup to refuse charge transactions already included onchain unless this server broadcast them for the same Challenge. The server records each broadcast before sending it, and sends nothing if that record can't be written.
