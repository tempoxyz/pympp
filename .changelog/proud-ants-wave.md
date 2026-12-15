---
pympp: patch
---

Changed the default Tempo token order to OUSD, then USDC.e, then pathUSD, so auto-swap and fee-token selection now spend and pay gas in OUSD first. Fee-token selection now matches mppx: payers pay gas in the charge currency only when it covers the amount plus gas, access keys pay gas in the charge currency, swap from currencies their spending limits cover and pay MACH fees in pathUSD first, and fee sponsors fall back to pathUSD when balances cannot be read and pathUSD is not empty.
