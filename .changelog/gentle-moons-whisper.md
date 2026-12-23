---
pympp: patch
---

Fixed validation of discovery documents to report errors when payment offers are missing required `method`, `intent`, or `amount` fields, supporting both shorthand and nested `offers` array formats.
