---
pympp: patch
---

Fixed rejection of retired root key signatures in charge proofs and session close authorizations. Added config commitment checks (TIP-1107) so accounts that registered a config are no longer able to sign proofs or close authorizations with their retired root key.
