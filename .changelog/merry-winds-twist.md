---
pympp: patch
---

Fixed an issue where the Tempo client would attempt push or Zone payments even when the resulting Credential would be too large for a server to read. Added a pre-payment size check that raises a `ValueError` instead of moving funds that no server could accept.
