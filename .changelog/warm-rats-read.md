---
pympp: patch
---

Fixed the order of mode validation checks in the Tempo client so that an explicit `push` request against a challenge with a memo reports the correct refusal reason regardless of the `supportedModes` list.
