---
pympp: minor
---

Changed `Credential.from_authorization` and `Receipt.from_payment_receipt` to reject padded base64url tokens. Kept legacy padded Credentials working in server verification and custom payment methods with a one-time warning.
