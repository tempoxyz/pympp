---
pympp: minor
---

Added `ChannelOpening` dataclass and `on_channel_opening` callback to `SessionMethod` and `session()`, allowing callers to inspect and persist a signed open credential before it is sent. Added `valid_before` field to `SessionContext` to bound channel open transactions to a caller-specified deadline.
