---
pympp: patch
---

Fixed Tempo charges that set a server memo: servers no longer offer push for them and reject hash credentials, and clients pay them by pull. Push payments now require the primary transfer to carry the Challenge's attribution memo and skip transfers bound to other Challenges.
