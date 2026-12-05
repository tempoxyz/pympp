---
pympp: patch
---

Fixed normalization of high-s secp256k1 signatures when signing configurable account vouchers. Signatures from KMS/HSM backends that return the high-s form are now converted to their low-s equivalent (with flipped parity) before submission, matching the behavior expected by Tempo.
