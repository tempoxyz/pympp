---
pympp: patch
---

Answered a 403 identity rejection with an `application/problem+json` Problem Details body that says access was denied, as mppx does. Its detail says no payment was settled only when the request carried no Payment credential.
