"""TIP-1034 session client (mppx src/tempo/session/client).

``session(...)`` is the client method for :class:`mpp.client.PaymentClient`;
``session_manager(...)`` drives one channel with fetch, top-up and close.
"""

from mpp.methods.tempo.session._configurable import (
    ConfigurableAccount,
    ConfigurableAccountConfig,
    ConfigurableAccountOwner,
    ConfigurableVouchersUnsupportedError,
    SignerConfigChangedError,
)
from mpp.methods.tempo.session._snapshot import (
    SessionSnapshot,
    deserialize_snapshot,
    serialize_snapshot,
)
from mpp.methods.tempo.session.client._manager import (
    PaymentResponse,
    SessionManager,
    session_manager,
)
from mpp.methods.tempo.session.client._session import ChannelOpening, SessionMethod, session
from mpp.methods.tempo.session.client._state import SessionContext
from mpp.methods.tempo.session.client._store import (
    ChannelEntry,
    ChannelStore,
    JsonChannelKv,
    JsonChannelStore,
    MemoryChannelStore,
    UncertainFundingError,
    create_channel_store,
    create_json_channel_store,
)

__all__ = [
    "ChannelEntry",
    "ChannelOpening",
    "ChannelStore",
    "ConfigurableAccount",
    "ConfigurableAccountConfig",
    "ConfigurableAccountOwner",
    "ConfigurableVouchersUnsupportedError",
    "JsonChannelKv",
    "JsonChannelStore",
    "MemoryChannelStore",
    "PaymentResponse",
    "SessionContext",
    "SessionManager",
    "SessionMethod",
    "SessionSnapshot",
    "SignerConfigChangedError",
    "UncertainFundingError",
    "create_channel_store",
    "create_json_channel_store",
    "deserialize_snapshot",
    "serialize_snapshot",
    "session",
    "session_manager",
]
