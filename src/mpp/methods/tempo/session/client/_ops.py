"""Client-side TIP-1034 channel operations (mppx session/client/ChannelOps.ts).

Builds the open, top-up, voucher and close credential payloads that
``tempo.session()`` and the session manager send, and serializes them as
credentials bound to the payer.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any

from mpp import Challenge, Credential
from mpp._typing import is_dict
from mpp.methods.tempo.session import _chain as chain
from mpp.methods.tempo.session._channel import compute_channel_id
from mpp.methods.tempo.session._channel import (
    resolve_authorized_signer as resolve_channel_signer,
)
from mpp.methods.tempo.session._configurable import (
    ConfigurableAccount,
    ConfigurableVouchersUnsupportedError,
)
from mpp.methods.tempo.session._protocol import (
    ESCROW_ADDRESS,
    ZERO_ADDRESS,
    ChannelDescriptor,
    ClosePayload,
    OpenPayload,
    TopUpPayload,
    VoucherPayload,
    uint96,
)
from mpp.methods.tempo.session._voucher import sign_close_authorization, sign_voucher

if TYPE_CHECKING:
    import httpx

    from mpp.methods.tempo.account import TempoAccount

SessionCredentialPayload = OpenPayload | TopUpPayload | VoucherPayload | ClosePayload


def is_same_address(a: str, b: str) -> bool:
    """Case-insensitive EVM address equality."""
    return a.lower() == b.lower()


def _is_address(value: object) -> bool:
    if not isinstance(value, str) or len(value) != 42 or not value.startswith("0x"):
        return False
    try:
        int(value[2:], 16)
    except ValueError:
        return False
    return True


def read_optional_address(value: object) -> str | None:
    """``value`` when it is a 0x-prefixed 20-byte hex address."""
    return value if isinstance(value, str) and _is_address(value) else None


def resolve_authorized_signer(account: TempoAccount, voucher_signer: Any = None) -> str:
    """The voucher authority address: ``voucher_signer``'s when given, else the account's."""
    return str(voucher_signer.address) if voucher_signer is not None else account.address


def voucher_authorities(account: TempoAccount, voucher_signer: Any = None) -> list[str]:
    """Addresses whose channels the client signs: ``voucher_signer``'s and ``account``'s.

    ``account`` keeps signing channels it opened as their voucher signer before a
    ``voucher_signer`` was configured.
    """
    if voucher_signer is None:
        return [account.address]
    return [str(voucher_signer.address), account.address]


def channel_voucher_signer(
    account: TempoAccount, voucher_signer: Any, descriptor: ChannelDescriptor
) -> Any:
    """Who signs ``descriptor``'s vouchers: ``account``, or ``voucher_signer`` for its channel."""
    if voucher_signer is None:
        return account
    signer = resolve_channel_signer(descriptor)
    if not is_same_address(signer, str(voucher_signer.address)) and is_same_address(
        signer, account.address
    ):
        return account
    if isinstance(voucher_signer, ConfigurableAccount):
        # An EOA that adopted a configuration (TIP-1113) signs its earlier channels itself.
        return voucher_signer.channel_signer(descriptor.salt, root_key=account)
    return voucher_signer


def assert_configurable_vouchers_supported(
    voucher_signer: Any, configurable_vouchers: bool | None
) -> None:
    """Fail before opening a channel the server would refuse vouchers for (TIP-1166).

    A configurable account voucher signer signs ``0x05`` vouchers, which only servers that
    advertise ``methodDetails.configurableVouchers`` accept. Checking first keeps the client
    from locking a deposit in a channel it could not pay through.
    """
    if isinstance(voucher_signer, ConfigurableAccount) and configurable_vouchers is not True:
        raise ConfigurableVouchersUnsupportedError(signer=voucher_signer.address)


def resolve_escrow(
    request: Mapping[str, Any],
    escrow_override: str | None = None,
    allow_custom_escrow: bool = False,
) -> str:
    """Resolve the server-advertised escrow against the client's trust policy.

    The canonical precompile is trusted unless ``escrow_override`` pins another
    address. A different escrow in the challenge is rejected unless
    ``allow_custom_escrow`` is set and no override is pinned.
    """
    details = request.get("methodDetails")
    challenge_escrow = (
        read_optional_address(details.get("escrowContract"))
        or read_optional_address(details.get("escrow"))
        if is_dict(details)
        else None
    )
    expected = escrow_override or ESCROW_ADDRESS
    if challenge_escrow and not is_same_address(challenge_escrow, expected):
        if not allow_custom_escrow or escrow_override is not None:
            raise ValueError(
                f"Tempo session escrow {challenge_escrow} does not match client escrow {expected}."
            )
        return challenge_escrow
    return expected


def serialize_credential(
    challenge: Challenge,
    payload: SessionCredentialPayload,
    chain_id: int,
    account: TempoAccount,
) -> str:
    """Serialize a session credential with a DID source bound to the channel's funding payer.

    The source names the payer from the payload's channel descriptor, falling back to
    ``account``, so a delegated voucher signer still identifies the funding account.
    """
    descriptor = payload.channel_descriptor()
    payer = descriptor.payer if descriptor is not None else account.address
    return Credential(
        challenge=challenge.to_echo(),
        payload=payload.to_wire(),
        source=f"did:pkh:eip155:{chain_id}:{payer}",
    ).to_authorization()


def create_voucher_payload(
    account: TempoAccount,
    descriptor: ChannelDescriptor,
    cumulative_amount: int,
    chain_id: int,
    escrow: str = ESCROW_ADDRESS,
    *,
    voucher_signer: Any = None,
) -> VoucherPayload:
    """Sign a voucher credential payload for an existing channel.

    ``voucher_signer`` (such as a TIP-1166 ``ConfigurableAccount``) signs in place of
    ``account`` when the channel names it as the authorized signer.
    """
    channel_id = compute_channel_id(descriptor, chain_id=chain_id, escrow=escrow)
    amount = uint96(cumulative_amount)
    signature = sign_voucher(
        channel_voucher_signer(account, voucher_signer, descriptor),
        channel_id=channel_id,
        cumulative_amount=amount,
        chain_id=chain_id,
        escrow=escrow,
    )
    return VoucherPayload.model_validate(
        {
            "channelId": channel_id,
            "descriptor": descriptor.to_wire(),
            "cumulativeAmount": str(amount),
            "signature": signature,
        }
    )


def create_close_payload(
    account: TempoAccount,
    descriptor: ChannelDescriptor,
    cumulative_amount: int,
    chain_id: int,
    escrow: str = ESCROW_ADDRESS,
    *,
    voucher_signer: Any = None,
) -> ClosePayload:
    """Sign a cooperative close credential payload: a voucher plus a close authorization."""
    voucher = create_voucher_payload(
        account, descriptor, cumulative_amount, chain_id, escrow, voucher_signer=voucher_signer
    )
    close_signature = sign_close_authorization(
        channel_voucher_signer(account, voucher_signer, descriptor),
        channel_id=voucher.channel_id,
        cumulative_amount=int(voucher.cumulative_amount),
        chain_id=chain_id,
        escrow=escrow,
    )
    return ClosePayload.model_validate(
        {
            "channelId": voucher.channel_id,
            "descriptor": descriptor.to_wire(),
            "cumulativeAmount": voucher.cumulative_amount,
            "signature": voucher.signature,
            "closeSignature": close_signature,
        }
    )


def resolve_open_valid_before(deadline: int | None) -> int | None:
    """Bound an open transaction's ``valid_before`` by a caller deadline in Unix seconds.

    Keeps the default expiring-nonce window when it ends sooner, and raises when the deadline
    has already passed (mppx ``resolveOpenValidBefore``).
    """
    if deadline is None:
        return None
    if isinstance(deadline, bool) or not isinstance(deadline, int):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise ValueError("valid_before must be whole Unix seconds.")
    now = int(time.time())
    if deadline <= now:
        raise ValueError("Channel open valid_before has already passed.")
    return min(deadline, now + chain.EXPIRING_NONCE_VALID_BEFORE_SECS)


async def create_open_payload(
    account: TempoAccount,
    *,
    rpc_url: str,
    chain_id: int,
    deposit: int,
    initial_amount: int,
    payee: str,
    token: str,
    escrow: str = ESCROW_ADDRESS,
    operator: str | None = None,
    fee_payer: bool | None = None,
    fee_token: str | None = None,
    prefix_calls: Sequence[tuple[str, str]] = (),
    client: httpx.AsyncClient | None = None,
    voucher_signer: Any = None,
    configurable_vouchers: bool | None = None,
    valid_before: int | None = None,
) -> OpenPayload:
    """Sign an expiring-nonce ``open`` transaction and the initial voucher.

    ``valid_before`` is the latest time, in Unix seconds, at which the open may land; it
    defaults to the expiring-nonce window, and a later value keeps the default.

    The descriptor binds the signed transaction's expiring nonce hash, as TIP-1034 requires.
    A TIP-1166 ``ConfigurableAccount`` ``voucher_signer`` becomes the channel's authorized
    signer and its salt defaults to the account's config commitment; it needs the server to
    advertise ``configurable_vouchers``, else this raises
    ``ConfigurableVouchersUnsupportedError`` before signing anything.
    """
    open_valid_before = resolve_open_valid_before(valid_before)
    assert_configurable_vouchers_supported(voucher_signer, configurable_vouchers)
    raw_tx, descriptor, channel_id = await chain.build_open_transaction(
        account,
        rpc_url=rpc_url,
        payee=payee,
        token=token,
        deposit=uint96(deposit),
        chain_id=chain_id,
        escrow=escrow,
        operator=operator or ZERO_ADDRESS,
        authorized_signer=resolve_authorized_signer(account, voucher_signer),
        fee_payer=bool(fee_payer),
        fee_token=fee_token,
        prefix_calls=prefix_calls,
        valid_before=open_valid_before,
        client=client,
        voucher_signer=voucher_signer,
    )
    amount = uint96(initial_amount)
    signature = sign_voucher(
        channel_voucher_signer(account, voucher_signer, descriptor),
        channel_id=channel_id,
        cumulative_amount=amount,
        chain_id=chain_id,
        escrow=escrow,
    )
    return OpenPayload.model_validate(
        {
            "channelId": channel_id,
            "transaction": raw_tx,
            "signature": signature,
            "descriptor": descriptor.to_wire(),
            "cumulativeAmount": str(amount),
            "authorizedSigner": descriptor.authorized_signer,
        }
    )


async def create_top_up_payload(
    account: TempoAccount,
    descriptor: ChannelDescriptor,
    additional_deposit: int,
    *,
    rpc_url: str,
    chain_id: int,
    fee_payer: bool | None = None,
    escrow: str = ESCROW_ADDRESS,
    prefix_calls: Sequence[tuple[str, str]] = (),
    fee_token: str | None = None,
    client: httpx.AsyncClient | None = None,
) -> TopUpPayload:
    """Sign an expiring-nonce ``topUp`` transaction adding ``additional_deposit``."""
    channel_id = compute_channel_id(descriptor, chain_id=chain_id, escrow=escrow)
    deposit = uint96(additional_deposit)
    raw_tx = await chain.build_top_up_transaction(
        account,
        descriptor,
        deposit,
        rpc_url=rpc_url,
        chain_id=chain_id,
        escrow=escrow,
        fee_payer=bool(fee_payer),
        fee_token=fee_token or descriptor.token,
        prefix_calls=prefix_calls,
        client=client,
    )
    return TopUpPayload.model_validate(
        {
            "channelId": channel_id,
            "transaction": raw_tx,
            "descriptor": descriptor.to_wire(),
            "additionalDeposit": str(deposit),
        }
    )
