---
pympp: patch
---

Fixed handling of sponsored charges and bound splits in the Tempo method: push mode is now refused for `feePayer` challenges on the client side, hash credentials are rejected for sponsored charges on the server side, and splits count is validated to be between 1 and 10. Also moved `MAX_SPLITS` from `intents.py` to `schemas.py` for shared use.
