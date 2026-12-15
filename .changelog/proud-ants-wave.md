---
pympp: patch
---

Changed the default Tempo token order to OUSD, then USDC.e, then pathUSD, so auto-swap and fee-token selection now spend and pay gas in OUSD first. Fee-token selection now matches mppx: payers pay gas in the charge currency only when it covers the amount plus gas, access keys pay gas in the charge currency when it covers the amount plus gas (else in funded pathUSD their spending limits cover, and leave the fee token to the chain when their limits or balances can't be read), swap from currencies their spending limits cover and pay swap and MACH fees in pathUSD first, and fee-token fallbacks never pick pathUSD when its balance reads as zero or a token known to be short when another balance could not be read.
