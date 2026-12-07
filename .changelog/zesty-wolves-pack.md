---
pympp: patch
---

Fixed Credential payload and source validation to match mppx's `Credential.deserialize` behavior, rejecting non-object payloads and non-string sources. Updated `format_authorization` to follow mppx's `Credential.serialize` key ordering and truthy-source logic.
