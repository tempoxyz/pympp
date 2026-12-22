"""Tempo charge transactions for the client: fee tokens, access-key limits and swap
routes, then building, signing and submitting the transfer.

:mod:`mpp.methods.tempo.client` imports this module and binds the functions that
take ``self`` as ``TempoMethod`` methods.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from mpp import Challenge, Credential
from mpp._parsing import MAX_AUTHORIZATION_SIZE
from mpp._typing import is_dict
from mpp.errors import PaymentExpiredError, PaymentOutcomeUnknownError
from mpp.methods.tempo import _machine_token
from mpp.methods.tempo._client_policy import _ADDRESS_RE
from mpp.methods.tempo._defaults import MACH, fee_tokens_for_chain
from mpp.methods.tempo._fee_token import (
    DEFAULT_FEE_BUDGET,
    access_key_fee_token,
    access_key_fee_tokens,
    decode_user_token,
    default_fee_tokens,
    payer_fee_token,
    resolve_fee_token,
    user_token_call,
)
from mpp.methods.tempo._simulation import simulation_error
from mpp.methods.tempo.fee_payer_policy import (
    MIN_REMAINING_VALIDITY_SECONDS,
    _get_payer_policy,
    get_policy,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from mpp.methods.tempo.client import TempoMethod

__all__ = [
    "_ACCOUNT_KEYCHAIN",
    "_GET_KEY_SELECTOR",
    "_GET_REMAINING_LIMIT_SELECTOR",
    "_PLACEHOLDER_HASH",
    "_abi_address",
    "_abi_uint256",
    "_abi_words",
    "_access_key_limits",
    "_assert_credential_fits",
    "_assert_rpc_chain_id",
    "_assert_sponsored_challenge_time_left",
    "_build_tempo_transfer",
    "_encode_transfer",
    "_encode_transfer_with_memo",
    "_expiring_valid_before",
    "_find_machine_token_route",
    "_find_swap_calls",
    "_push_transaction_expiry",
    "_resolve_supported_fee_token",
    "_send_raw_transaction_sync",
    "_supported_fee_tokens",
]


# The AccountKeychain precompile, which holds access keys and their spending limits.
_ACCOUNT_KEYCHAIN = "0xaAAAaaAA00000000000000000000000000000000"


# keccak256("getKey(address,address)")[:4]
_GET_KEY_SELECTOR = "bc298553"


# keccak256("getRemainingLimit(address,address,address)")[:4]
_GET_REMAINING_LIMIT_SELECTOR = "63b4290d"


def _assert_rpc_chain_id(chain_id: int, expected_chain_id: int | None) -> None:
    """Reject a Tempo RPC that serves another chain than the client's policy pins."""
    if expected_chain_id is not None and chain_id != expected_chain_id:
        raise _client.TransactionError(
            f"Chain ID mismatch: RPC returned {chain_id}, "
            f"expected {expected_chain_id} from client policy"
        )


def _supported_fee_tokens(self: TempoMethod, chain_id: int) -> tuple[str, ...]:
    """Fee tokens a swapping payer may pay gas in, in preference order."""
    if self.root_account:
        return access_key_fee_tokens(chain_id)
    return fee_tokens_for_chain(chain_id)


async def _resolve_supported_fee_token(
    self: TempoMethod,
    *,
    account: str,
    chain_id: int,
    rpc_url: str,
    required_balance: int,
    reserved: dict[str, int] | None = None,
) -> str:
    """Return a stablecoin that can cover the transaction fee.

    ``reserved`` maps lowercase token addresses to balance the transaction's
    calls already spend, which is not available for fees. An access key
    tries only :func:`access_key_fee_tokens`, since its spending limits may
    not cover OUSD.
    """
    for token in self._supported_fee_tokens(chain_id):
        spent = (reserved or {}).get(token.lower(), 0)
        try:
            balance = await _client._tip20_balance(rpc_url, token, account, **self._rpc)
            if balance - spent >= required_balance:
                return token
        except Exception:
            continue
    raise _client.TransactionError(
        "Charges require a funded supported stablecoin for transaction fees"
    )


async def _access_key_limits(
    self: TempoMethod, rpc_url: str, tokens: Sequence[str], *, strict: bool = False
) -> dict[str, int] | None:
    """Return the signing access key's remaining spending limit per lowercase token.

    Returns ``None`` without an access key, when the key does not enforce
    limits, or when the key cannot be read and ``strict`` is false. Leaves
    out tokens whose limit cannot be read.

    Raises:
        Exception: When ``strict`` and the key cannot be read.
    """
    if self.root_account is None or self.account is None:
        return None
    owner, key_id = self.root_account, self.account.address
    try:
        info = await _client._rpc_call(
            rpc_url,
            "eth_call",
            [
                {
                    "to": _ACCOUNT_KEYCHAIN,
                    "data": "0x" + _GET_KEY_SELECTOR + _abi_words(owner, key_id),
                },
                "latest",
            ],
            **self._rpc,
        )
        # KeyInfo(signatureType, keyId, expiry, enforceLimits, isRevoked)
        words = str(info).removeprefix("0x")
        if len(words) < 320:
            raise ValueError("getKey returned a malformed result")
        if int(words[192:256], 16) == 0:
            return None
    except Exception:
        if strict:
            raise
        return None
    unique = list(dict.fromkeys(token.lower() for token in tokens))
    limits = await asyncio.gather(
        *(
            _client._rpc_call(
                rpc_url,
                "eth_call",
                [
                    {
                        "to": _ACCOUNT_KEYCHAIN,
                        "data": "0x"
                        + _GET_REMAINING_LIMIT_SELECTOR
                        + _abi_words(owner, key_id, token),
                    },
                    "latest",
                ],
                **self._rpc,
            )
            for token in unique
        ),
        return_exceptions=True,
    )
    result: dict[str, int] = {}
    for token, limit in zip(unique, limits, strict=True):
        try:
            result[token] = int(str(limit), 16)
        except ValueError:
            continue
    return result


async def _find_machine_token_route(
    self: TempoMethod,
    *,
    account: str,
    amount: int,
    currency: str,
    recipient: str,
    memo: str | None,
    rpc_url: str,
) -> _machine_token.Route | None:
    """Return the machine-token route when ``account`` holds enough MACH and it simulates.

    As mppx's ``findRoute``, the route is optional: any failure falls back to the
    direct payment.
    """
    try:
        route = _machine_token.get_route(
            chain_id=await self._get_chain_id(rpc_url),
            currency=currency,
            amount=amount,
            recipient=recipient,
            memo=memo,
        )
        if route is None:
            return None
        token = route.calls[0][0]
        if await _client._tip20_balance(rpc_url, token, account, **self._rpc) < amount:
            return None
        batch = [{"to": to, "value": "0x0", "data": data} for to, data in route.calls]
        await _client._rpc_call(
            rpc_url,
            "eth_estimateGas",
            [{"from": account, "calls": batch}, "latest"],
            **self._rpc,
        )
    except Exception:
        return None
    return route


async def _find_swap_calls(
    self: TempoMethod,
    *,
    account: str,
    amount_out: int,
    token_out: str,
    rpc_url: str,
    fee_headroom: int = 0,
    token_in: str | None = None,
    key_limits: Mapping[str, int] | None = None,
) -> tuple[list[tuple[str, str]], dict[str, int]]:
    """Return ``(to, data)`` approve and swap calls that top ``token_out`` up to ``amount_out``.

    See :func:`_find_auto_swap_calls`. With ``expected_recipients``, only buys
    a currency the client pinned or listed as a fallback.
    """
    assert self.auto_swap is not None
    trusted = (
        None
        if self.expected_recipients is None
        else (*self._pinned_currencies(), *self.auto_swap.currencies())
    )
    return await _client._find_auto_swap_calls(
        self.auto_swap,
        account=account,
        amount_out=amount_out,
        token_out=token_out,
        rpc_url=rpc_url,
        fee_headroom=fee_headroom,
        token_in=token_in,
        trusted_currencies=trusted,
        client=self.http_client,
        key_limits=key_limits,
    )


async def _build_tempo_transfer(
    self: TempoMethod,
    amount: str,
    currency: str,
    recipient: str,
    memo: str | None = None,
    rpc_url: str | None = None,
    expected_chain_id: int | None = None,
    awaiting_fee_payer: bool = False,
    splits: list[dict[str, Any]] | None = None,
    expires: str | None = None,
    machine_token_enabled: bool = False,
) -> tuple[str, int]:
    """Build a client-signed Tempo transaction.

    Creates a TempoTransaction (type 0x76). As mppx, an ordinary charge
    pays its fee in the payer's fee-token preference, else in the charge
    currency when it is a supported fee token whose balance covers the
    payment plus the default gas budget, else in the first other supported
    fee token covering that budget; any other currency leaves the fee token
    to the chain. An access key pays the fee in the charge currency when it
    is a supported fee token, else leaves it to the chain. MACH charges pay
    the fee in the first supported stablecoin whose balance left after any
    swap covers the gas (pathUSD first for an access key), because MACH
    cannot pay transaction fees.

    Always uses an expiring nonce (nonce_key=U256::MAX, nonce=0) with a
    short ``valid_before`` window for replay protection, so concurrent
    charges from one key never contend for a sequential nonce.

    When ``awaiting_fee_payer`` is True, the transaction is built with
    a fee payer placeholder so a sponsoring service can co-sign it
    before broadcast.

    Args:
        amount: Transfer amount as string.
        currency: TIP-20 token contract address.
        recipient: Recipient address.
        memo: Optional 32-byte memo (hex string) for transferWithMemo.
        rpc_url: RPC URL to use. Defaults to ``self.rpc_url``.
        expected_chain_id: If set, verify the RPC reports this chain ID.
        awaiting_fee_payer: If True, build for fee payer sponsorship.
        expires: Challenge expiry (ISO 8601). Caps ``valid_before``.
        machine_token_enabled: The challenge enables machine-token payments: a payer
            holding enough MACH pays through the first-party swapper instead.

    Returns:
        Tuple of (raw signed transaction hex, chain ID).

    Raises:
        TransactionError: If the RPC's chain ID doesn't match expected.
    """
    # pytempo ships no type information.
    from pytempo import Call, TempoTransaction  # pyright: ignore[reportMissingTypeStubs]

    if self.account is None:
        raise ValueError("No account configured")

    resolved_rpc = rpc_url or self.rpc_url

    gas_estimate_data: str | None = None

    if splits:
        from mpp.methods.tempo.intents import get_transfers
        from mpp.methods.tempo.schemas import Split as SplitModel

        parsed_splits = [SplitModel(**s) for s in splits]
        transfer_list = get_transfers(int(amount), recipient, memo, parsed_splits)
        call_list: list[Call] = []
        for t in transfer_list:
            transfer_memo = "0x" + t.memo.hex() if t.memo is not None else None
            if transfer_memo is not None:
                td = self._encode_transfer_with_memo(t.recipient, t.amount, transfer_memo)
            else:
                td = self._encode_transfer(t.recipient, t.amount)
            call_list.append(Call.create(to=currency, value=0, data=td))
        calls_tuple = tuple(call_list)
    else:
        if memo:
            transfer_data = self._encode_transfer_with_memo(recipient, int(amount), memo)
        else:
            transfer_data = self._encode_transfer(recipient, int(amount))
        calls_tuple = (Call.create(to=currency, value=0, data=transfer_data),)
        gas_estimate_data = transfer_data

    # When using an access key, the root account (smart wallet) is the
    # sender, not the access key address.
    sender = self.root_account if self.root_account else self.account.address

    # An access key's spending limit may not cover a swap the root's balance
    # does: prefer swap currencies its limits cover.
    key_limits_read: list[dict[str, int] | None] = []

    async def find_swap_calls(**kwargs: Any) -> tuple[list[tuple[str, str]], dict[str, int]]:
        if self.root_account and self.auto_swap is not None:
            if not key_limits_read:
                key_limits_read.append(
                    await self._access_key_limits(resolved_rpc, self.auto_swap.currencies())
                )
            if key_limits_read[0] is not None:
                kwargs["key_limits"] = key_limits_read[0]
        return await self._find_swap_calls(**kwargs)

    transfer_calls = calls_tuple
    swapping = False
    swap_calls: list[tuple[str, str]] = []
    swap_spent: dict[str, int] = {}
    # As mppx, try the machine-token route before any other funding.
    machine_route = (
        await self._find_machine_token_route(
            account=sender,
            amount=int(amount),
            currency=currency,
            recipient=recipient,
            memo=memo,
            rpc_url=resolved_rpc,
        )
        if machine_token_enabled and not splits
        else None
    )
    if machine_route is not None:
        calls_tuple = tuple(
            Call.create(to=to, value=0, data=data) for to, data in machine_route.calls
        )
    elif self.auto_swap is not None:
        swap_calls, swap_spent = await find_swap_calls(
            account=sender, amount_out=int(amount), token_out=currency, rpc_url=resolved_rpc
        )
        swapping = bool(swap_calls)
        calls_tuple = (
            *(Call.create(to=to, value=0, data=data) for to, data in swap_calls),
            *transfer_calls,
        )

    chain_id = await self._get_chain_id(resolved_rpc)
    gas_price = int(await _client._rpc_call(resolved_rpc, "eth_gasPrice", [], **self._rpc), 16)
    max_priority_fee_per_gas = gas_price
    payer_policy = _get_payer_policy(chain_id, self.payer_fee_policy)
    if not awaiting_fee_payer:
        if gas_price < 0 or gas_price > payer_policy.max_fee_per_gas:
            raise _client.TransactionError("RPC gas-price quote exceeds payer fee policy")
        max_priority_fee_per_gas = min(gas_price, payer_policy.max_priority_fee_per_gas)

    _assert_rpc_chain_id(chain_id, expected_chain_id)

    if awaiting_fee_payer:
        # Keep sponsored envelopes inside the server's default policy.
        max_priority_fee_per_gas = min(gas_price, get_policy(chain_id).max_priority_fee_per_gas)

    # Name the signing access key so the node checks its spending limits, as viem does.
    key_id = self.account.address if self.root_account else None

    async def estimate_gas_limit(calls: tuple[Call, ...], swapping: bool) -> int:
        gas_limit = _client.DEFAULT_GAS_LIMIT
        try:
            if swapping:
                # Estimate the whole batch: the transfers alone run before the swap funds them.
                batch = [
                    {
                        "to": "0x" + bytes(c.to).hex(),
                        "value": hex(c.value),
                        "data": "0x" + c.data.hex(),
                    }
                    for c in calls
                ]
                request: dict[str, Any] = {"from": sender, "calls": batch}
                if key_id is not None:
                    request["keyId"] = key_id
                estimated = int(
                    await _client._rpc_call(
                        resolved_rpc, "eth_estimateGas", [request, "latest"], **self._rpc
                    ),
                    16,
                )
                gas_limit = max(gas_limit, estimated + 5_000)
            elif splits:
                total_estimated = 0
                for c in calls:
                    total_estimated += await _client.estimate_gas(
                        resolved_rpc, sender, currency, c.data.hex(), key_id=key_id, **self._rpc
                    )
                gas_limit = max(gas_limit, total_estimated + 5_000 * len(calls))
            elif gas_estimate_data is not None:
                estimated = await _client.estimate_gas(
                    resolved_rpc,
                    sender,
                    currency,
                    gas_estimate_data,
                    key_id=key_id,
                    **self._rpc,
                )
                gas_limit = max(gas_limit, estimated + 5_000)
        except Exception as error:
            # The estimate simulates the calls as the signing key. A spending-limit or
            # balance revert there would also revert on chain, at the fee payer's cost when
            # sponsored, so stop before signing (mppx#1293). Other failures keep the default.
            mapped = simulation_error(error, account=sender, access_key=key_id, chain_id=chain_id)
            if mapped is not None:
                raise mapped from error
        return gas_limit

    def fee_requirement(gas_limit: int) -> int:
        return max(
            1,
            (gas_limit * gas_price + _client.ATTODOLLARS_PER_MICRODOLLAR - 1)
            // _client.ATTODOLLARS_PER_MICRODOLLAR,
        )

    gas_limit = await estimate_gas_limit(calls_tuple, swapping or machine_route is not None)

    fee_token: str | None = None
    if not awaiting_fee_payer and self.payer_fee_token is not None:
        # An explicit fee token, such as one an access key's spending limits
        # cover (mppx#1149). Sponsored transactions leave it to the fee payer.
        fee_token = self.payer_fee_token
        explicit = fee_token.lower()
        if swapping and (explicit == currency.lower() or swap_spent.get(explicit, 0) > 0):
            # The batch spends the fee token: keep the fee out of what it spends.
            required_balance = fee_requirement(gas_limit)
            fee_balance = await _client._tip20_balance(resolved_rpc, fee_token, sender, **self._rpc)
            if fee_balance - swap_spent.get(explicit, 0) < required_balance:
                rebuilt: tuple[list[tuple[str, str]], dict[str, int]] | None = None
                if explicit == currency.lower():
                    # The payment spends all the fee token the payer holds: buy the fee too.
                    rebuilt = await find_swap_calls(
                        account=sender,
                        amount_out=int(amount),
                        token_out=currency,
                        rpc_url=resolved_rpc,
                        fee_headroom=required_balance,
                    )
                else:
                    # The fee token funds the swap: swap from another currency instead.
                    assert self.auto_swap is not None
                    for token_in in self.auto_swap.currencies():
                        if token_in.lower() in (explicit, currency.lower()):
                            continue
                        try:
                            rebuilt = await find_swap_calls(
                                account=sender,
                                amount_out=int(amount),
                                token_out=currency,
                                rpc_url=resolved_rpc,
                                token_in=token_in,
                            )
                        except _client.InsufficientFundsError:
                            continue
                        break
                if rebuilt is None:
                    raise _client.TransactionError(
                        "Charges require a funded fee token for transaction fees"
                    )
                swap_calls, swap_spent = rebuilt
                if not swap_calls:
                    # The currency balance rose since the first read: no swap is needed.
                    swap_spent = {currency.lower(): int(amount)}
                calls_tuple = (
                    *(Call.create(to=to, value=0, data=data) for to, data in swap_calls),
                    *transfer_calls,
                )
                # The calls changed: size gas and the fee for the batch that is signed.
                gas_limit = await estimate_gas_limit(calls_tuple, bool(swap_calls))
                required_balance = fee_requirement(gas_limit)
                fee_balance = await _client._tip20_balance(
                    resolved_rpc, fee_token, sender, **self._rpc
                )
                if fee_balance - swap_spent.get(explicit, 0) < required_balance:
                    raise _client.TransactionError(
                        "Charges require a funded fee token for transaction fees"
                    )
    elif not awaiting_fee_payer:

        async def balance_of(token: str) -> int:
            return await _client._tip20_balance(resolved_rpc, token, sender, **self._rpc)

        async def user_token() -> str | None:
            return decode_user_token(
                await _client._rpc_call(
                    resolved_rpc, "eth_call", [user_token_call(sender), "latest"], **self._rpc
                )
            )

        if machine_route is not None or currency.lower() == MACH.lower():
            # As mppx: MACH cannot pay fees, so pay them in the first supported
            # stablecoin whose balance covers the gas. An access key's spending
            # limits may not cover OUSD, so it keeps the earlier order.

            async def unspent_balance_of(token: str) -> int:
                # An auto-swap into MACH spends part of the balance: keep it out.
                return await balance_of(token) - swap_spent.get(token.lower(), 0)

            fee_token = await resolve_fee_token(
                access_key_fee_tokens(chain_id)
                if self.root_account
                else default_fee_tokens(chain_id),
                unspent_balance_of,
                fee_requirement(gas_limit) if gas_limit else DEFAULT_FEE_BUDGET,
                min_balance_is_estimate=not gas_limit,
            )
        elif not swapping:
            # As mppx, a payer pays in the token the chain would pick, or in
            # another default fee token when the currency cannot also cover gas.
            # An access key pays gas in the charge currency when that covers the
            # amount plus gas, else in a funded access-key fee token its spending
            # limits cover, else in the currency.
            fee_token = (
                await access_key_fee_token(
                    amount=int(amount),
                    balance_of=balance_of,
                    chain_id=chain_id,
                    currency=currency,
                    limits=lambda: self._access_key_limits(
                        resolved_rpc,
                        [currency, *access_key_fee_tokens(chain_id)],
                        strict=True,
                    ),
                )
                if self.root_account
                else await payer_fee_token(
                    amount=int(amount),
                    balance_of=balance_of,
                    chain_id=chain_id,
                    currency=currency,
                    user_token=user_token,
                )
            )
        else:
            # A swapping payer may not hold the currency before the swap, so
            # it pays fees in a funded supported stablecoin.
            fee_token = currency
            required_balance = fee_requirement(gas_limit)
            try:
                fee_token = await self._resolve_supported_fee_token(
                    account=sender,
                    chain_id=chain_id,
                    rpc_url=resolved_rpc,
                    required_balance=required_balance,
                    reserved=swap_spent,
                )
            except _client.TransactionError:
                supported = self._supported_fee_tokens(chain_id)
                if currency.lower() not in (t.lower() for t in supported):
                    raise
                # The payment spends all the currency the payer holds: buy the fee too.
                swap_calls, swap_spent = await find_swap_calls(
                    account=sender,
                    amount_out=int(amount),
                    token_out=currency,
                    rpc_url=resolved_rpc,
                    fee_headroom=required_balance,
                )
                calls_tuple = (
                    *(Call.create(to=to, value=0, data=data) for to, data in swap_calls),
                    *transfer_calls,
                )
                if not swap_calls:
                    # The currency balance rose since the first read: no swap is needed.
                    swap_spent = {currency.lower(): int(amount)}
                else:
                    fee_token = await self._resolve_supported_fee_token(
                        account=sender,
                        chain_id=chain_id,
                        rpc_url=resolved_rpc,
                        required_balance=required_balance,
                        reserved=swap_spent,
                    )
                    if fee_token.lower() != currency.lower():
                        # The rebuild freed another fee token: buy only the payment from
                        # the same token_in, since the swap may not exceed the charge.
                        swap_calls, swap_spent = await find_swap_calls(
                            account=sender,
                            amount_out=int(amount),
                            token_out=currency,
                            rpc_url=resolved_rpc,
                            token_in=swap_calls[0][0],
                        )
                        if not swap_calls:
                            swap_spent = {currency.lower(): int(amount)}
                        calls_tuple = (
                            *(Call.create(to=to, value=0, data=data) for to, data in swap_calls),
                            *transfer_calls,
                        )
                # The calls changed: size gas and the fee for the batch that is signed.
                gas_limit = await estimate_gas_limit(calls_tuple, bool(swap_calls))
                required_balance = fee_requirement(gas_limit)
                fee_token = await self._resolve_supported_fee_token(
                    account=sender,
                    chain_id=chain_id,
                    rpc_url=resolved_rpc,
                    required_balance=required_balance,
                    reserved=swap_spent,
                )

    # The swap's amountOut is its third word. The server rejects an output above
    # the charge, so a fee the held currency cannot pay fails before signing.
    if swap_calls and int(swap_calls[-1][1][138:202], 16) > int(amount):
        raise _client.TransactionError(
            "Charges require a funded supported stablecoin for transaction fees"
        )

    if awaiting_fee_payer:
        # The RPC round trips above take time: check again immediately before
        # signing (mppx#1131). valid_before is set from the current time below,
        # capped at the challenge expiry, so it keeps at least as much validity
        # as the challenge and needs no separate check (mppx#1137).
        _assert_sponsored_challenge_time_left(expires)

    if not awaiting_fee_payer and gas_limit * gas_price > payer_policy.max_total_fee:
        raise _client.TransactionError("Transaction exceeds payer total-fee budget")

    tx = TempoTransaction.create(
        chain_id=chain_id,
        gas_limit=gas_limit,
        max_fee_per_gas=gas_price,
        max_priority_fee_per_gas=max_priority_fee_per_gas,
        nonce=0,
        nonce_key=_client.EXPIRING_NONCE_KEY,
        fee_token=fee_token,
        awaiting_fee_payer=awaiting_fee_payer,
        # Set after the RPC round trips above, just before signing.
        valid_before=_expiring_valid_before(expires),
        calls=calls_tuple,
    )

    if self.root_account:
        # pytempo ships no type information.
        from pytempo import sign_tx_access_key  # pyright: ignore[reportMissingTypeStubs]

        signed_tx = sign_tx_access_key(tx, self.account.private_key, self.root_account)
    else:
        signed_tx = tx.sign(self.account.private_key)

    if awaiting_fee_payer:
        from mpp.methods.tempo.fee_payer_envelope import encode_fee_payer_envelope

        return "0x" + encode_fee_payer_envelope(signed_tx).hex(), chain_id

    return "0x" + signed_tx.encode().hex(), chain_id


def _encode_transfer(self: TempoMethod, to: str, amount: int) -> str:
    """Encode a TIP-20 transfer call.

    Selector: 0xa9059cbb = keccak256("transfer(address,uint256)")[:4]
    """
    selector = "a9059cbb"
    return f"0x{selector}{_abi_address(to)}{_abi_uint256(amount)}"


def _encode_transfer_with_memo(self: TempoMethod, to: str, amount: int, memo: str) -> str:
    """Encode a TIP-20 transferWithMemo call.

    Selector: 0x95777d59 = keccak256(
        "transferWithMemo(address,uint256,bytes32)"
    )[:4]
    """
    selector = "95777d59"
    to_padded = _abi_address(to)
    amount_padded = _abi_uint256(amount)
    memo_clean = memo[2:] if memo.startswith("0x") else memo
    if len(memo_clean) != 64:
        raise ValueError(f"memo must be exactly 32 bytes (64 hex chars), got {len(memo_clean)}")
    if not all(c in "0123456789abcdefABCDEF" for c in memo_clean):
        raise ValueError("memo must be hex-encoded")
    return f"0x{selector}{to_padded}{amount_padded}{memo_clean.lower()}"


# A 32-byte value standing in for a transaction hash or sender tag not known yet.
_PLACEHOLDER_HASH = "0x" + "00" * 32


def _assert_credential_fits(credential: Credential) -> None:
    """Refuse a payment the client sends itself when the credential naming it would be too
    large for a server to read (mppx tempo/client/Charge.ts).

    Its server could not redeem it, and a 402 for it could not be told apart from one for an
    unpaid request, so paying would only move funds no server accepts.
    """
    if len(credential.to_authorization()) > MAX_AUTHORIZATION_SIZE:
        raise ValueError(
            f"Credential for challenge {credential.challenge.id} would be too large to send, "
            "so it was not paid."
        )


async def _send_raw_transaction_sync(
    rpc_url: str,
    raw_tx: str,
    challenge: Challenge | None = None,
    *,
    client: Any | None = None,
) -> str:
    """Broadcast a signed transaction, wait for its receipt and return its hash.

    A node that answers with a definitive JSON-RPC error refused the
    transaction. Any other failure (a timeout, a lost response, EIP-7966's
    code 4 for a pooled but unconfirmed transaction, or "already known") may
    come after the node accepted it, so it raises ``PaymentOutcomeUnknownError``
    with the transaction's hash rather than an error the caller could take as
    "nothing was paid". This classifies errors as the server's broadcast does.
    """
    import httpx
    from eth_hash.auto import keccak

    from mpp.methods.tempo._rpc import RpcError
    from mpp.methods.tempo.intents import _is_ambiguous_broadcast_error

    def unknown(error: BaseException) -> PaymentOutcomeUnknownError:
        tx_hash = "0x" + keccak(bytes.fromhex(raw_tx.removeprefix("0x"))).hex()
        return PaymentOutcomeUnknownError(challenge, error, transaction_hash=tx_hash)

    if challenge is not None:
        _push_transaction_expiry(challenge.expires)
    try:
        receipt = await _client._rpc_call(
            rpc_url, "eth_sendRawTransactionSync", [raw_tx], client=client
        )
    except RpcError as error:
        # A replay of the payer's own transaction means it may already be
        # paid, never that nothing was, so it is an unknown outcome here.
        if _is_ambiguous_broadcast_error(error.response, resubmitted=True):
            raise unknown(error) from error
        raise _client.TransactionError(f"Transaction submission failed: {error}") from error
    except RuntimeError as error:
        raise _client.TransactionError(f"Transaction submission failed: {error}") from error
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as error:
        raise unknown(error) from error
    tx_hash = receipt.get("transactionHash") if is_dict(receipt) else None
    if (
        not isinstance(tx_hash, str)
        or re.fullmatch(r"0x[0-9a-fA-F]{64}", tx_hash) is None
        or receipt.get("status") not in ("0x0", "0x1")
    ):
        raise unknown(_client.TransactionError("Incomplete transaction receipt returned"))
    if receipt.get("status") == "0x0":
        raise _client.TransactionError(f"Transaction {tx_hash} reverted")
    return tx_hash


def _abi_address(address: str) -> str:
    """ABI-encode a 20-byte hex address as one 32-byte word (64 hex chars)."""
    if not isinstance(address, str) or _ADDRESS_RE.fullmatch(address) is None:
        raise ValueError(f"Invalid recipient address: {address!r}")
    return address[2:].lower().zfill(64)


def _abi_uint256(value: int) -> str:
    """ABI-encode a uint256 as one 32-byte word (64 hex chars)."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 1 << 256:
        raise ValueError("Transfer amount must be a uint256")
    return f"{value:064x}"


def _assert_sponsored_challenge_time_left(expires: str | None) -> None:
    """Refuse a sponsored challenge too close to expiry for the server to cosign.

    The client caps ``valid_before`` at the challenge expiry, and a sponsoring
    server rejects transactions with less than
    ``MIN_REMAINING_VALIDITY_SECONDS`` of validity left, so signing such a
    challenge could only produce a rejected payment. Raises
    ``PaymentExpiredError`` before signing, so the HTTP transport returns the
    402 for the caller to retry, as it does for an already-expired challenge.
    """
    if not expires:
        return
    try:
        challenge_expiry = datetime.fromisoformat(expires.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return
    if challenge_expiry - _client.time.time() < MIN_REMAINING_VALIDITY_SECONDS:
        raise PaymentExpiredError(expires) from ValueError(
            "Sponsored challenge expires in less than "
            f"{MIN_REMAINING_VALIDITY_SECONDS} seconds; request a new challenge"
        )


def _push_transaction_expiry(expires: str | None) -> str | None:
    """Leave time after inclusion to deliver a hash credential to the merchant."""
    if expires is None:
        return None
    try:
        deadline = datetime.fromisoformat(expires.replace("Z", "+00:00"))
        if deadline.tzinfo is None:
            raise ValueError("missing timezone")
    except ValueError as error:
        raise PaymentExpiredError(expires) from error
    if deadline.timestamp() - _client.time.time() <= MIN_REMAINING_VALIDITY_SECONDS:
        raise PaymentExpiredError(expires)
    # _expiring_valid_before adds one second to the supplied expiry.
    return (deadline - timedelta(seconds=MIN_REMAINING_VALIDITY_SECONDS + 1)).isoformat()


def _expiring_valid_before(expires: str | None) -> int:
    """Return an expiring-nonce ``valid_before`` capped at the challenge expiry.

    ``valid_before`` is an exclusive whole-second bound, so the cap is the
    second after the (possibly fractional) expiry. The transaction then stays
    valid for as long as the challenge does.
    """
    valid_before = int(_client.time.time()) + _client.EXPIRING_NONCE_VALID_BEFORE_SECS
    if not expires:
        return valid_before
    try:
        challenge_expiry = datetime.fromisoformat(expires.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return valid_before
    return min(valid_before, int(challenge_expiry) + 1)


def _abi_words(*args: str | int) -> str:
    """ABI-encode static address and uint arguments as hex words."""
    return "".join(
        (arg.removeprefix("0x").lower() if isinstance(arg, str) else f"{arg:x}").zfill(64)
        for arg in args
    )


# Imported last: mpp.methods.tempo.client imports this module while it loads, so
# these resolve whichever module Python loads first.
from mpp.methods.tempo import client as _client  # noqa: E402
