"""Session server: verification, settlement, request state, the channel store and the method.

Ports mppx server/CredentialVerification.test.ts, Settlement.test.ts, RequestState.test.ts and
Session.test.ts. Channels run through the real verification and chain code against a fake node
(tests/session_helpers.py).
"""

from __future__ import annotations

import asyncio
import base64
import gc
import importlib
import json
import logging
import weakref
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from mpp.errors import BadRequestError, VerificationFailedError
from mpp.events import PAYMENT_SUCCESS
from mpp.methods.tempo import server as tempo_server
from mpp.methods.tempo.session import _chain as chain
from mpp.methods.tempo.session._channel import compute_channel_id
from mpp.methods.tempo.session._configurable import encode_get_config_commitment
from mpp.methods.tempo.session._protocol import (
    ESCROW_ADDRESS,
    ZERO_ADDRESS,
    ChannelDescriptor,
    ClosePayload,
    OpenPayload,
    SessionReceipt,
    SignedVoucher,
    TopUpPayload,
    VoucherPayload,
)
from mpp.methods.tempo.session.server import _request_state as request_state
from mpp.methods.tempo.session.server import _settlement as settlement
from mpp.methods.tempo.session.server import _store as store_module
from mpp.methods.tempo.session.server import _verification as verification
from mpp.methods.tempo.session.server import charge, credit
from mpp.methods.tempo.session.server._schedule import (
    ResolvedSettlementSchedule,
    SettlementSchedule,
    claim_scheduled_settlement,
    mark_settlement_complete,
    release_scheduled_settlement,
    renew_scheduled_settlement,
    resolve_settlement_progress,
)
from mpp.methods.tempo.session.server._store import (
    AmountExceedsDepositError,
    ChannelClosedError,
    ChannelNotFoundError,
    ChannelState,
    DeltaTooSmallError,
    IdempotencyKeyConflictError,
    InsufficientBalanceError,
    InvalidSignatureError,
    PendingSettlement,
    RetainedVoucher,
    StoreChannelStore,
    check_atomic_update,
    from_store,
    resolve_settleable_voucher,
)
from mpp.server import Mpp, PaymentRequired, PaymentVerified, Request, Response
from mpp.store import MemoryStore
from tests.session_helpers import (
    SOURCE,
    Lifecycle,
    authorize,
    challenge_for,
    closed_log,
    make_challenge,
    settled_log,
    sign,
)
from tests.test_session_chain import (
    CHAIN_ID,
    CURRENCY,
    DEPOSIT,
    OTHER_TOKEN,
    PAYEE,
    PAYER,
    RPC,
    SPONSOR,
    fail,
    opened_log,
    top_up_log,
)

# The package exports the session() factory under the module's name.
session = importlib.import_module("mpp.methods.tempo.session.server._session")

DESCRIPTOR = ChannelDescriptor(
    payer=PAYER.address,
    payee=PAYEE.address,
    operator=ZERO_ADDRESS,
    token=CURRENCY,
    salt="0x" + "01" * 32,
    authorized_signer=ZERO_ADDRESS,
    expiring_nonce_hash="0x" + "ab" * 32,
)
CHANNEL_ID = compute_channel_id(DESCRIPTOR, chain_id=CHAIN_ID)


def bare_channel(**overrides: Any) -> ChannelState:
    fields: dict[str, Any] = {
        "channel_id": CHANNEL_ID,
        "authorized_signer": PAYER.address,
        "chain_id": CHAIN_ID,
        "escrow_contract": ESCROW_ADDRESS,
        "payer": PAYER.address,
        "payee": PAYEE.address,
        "token": CURRENCY,
        "deposit": 1_000,
        "settled_on_chain": 0,
        "highest_voucher_amount": 0,
        "highest_voucher": None,
        "spent": 0,
        "units": 0,
        "close_requested_at": 0,
        "finalized": False,
        "created_at": "t",
    }
    fields.update(overrides)
    return ChannelState(**fields)


@pytest.fixture
async def life() -> Lifecycle:
    return await Lifecycle().build()


async def opened(life: Lifecycle, amount: int = 300, **fields: Any) -> Lifecycle:
    await life.open(amount)
    if fields:
        await life.update(**fields)
    return life


# --------------------------------------------------------------------------------------------
# Open, voucher, top-up and close through the chain layer (CredentialVerification.test.ts)
# --------------------------------------------------------------------------------------------


class TestLifecycle:
    async def test_open_voucher_top_up_and_close(self, life: Lifecycle) -> None:
        settlements: list[settlement.SessionSettlementContext] = []
        validation = await verification.validate_credential_payload(
            life.context(life.open_payload())
        )
        assert (validation.action, validation.channel_id) == ("open", life.channel_id)
        # Validation simulates the open without sending it.
        assert not life.rpc.sent and life.rpc.methods("eth_call")

        opened = await life.open()
        assert opened.tx_hash == "0x" + f"{1:064x}"
        assert opened.accepted_cumulative == "100" and life.last_verified[life.channel_id] > 0
        channel = await life.channel()
        assert channel.deposit == DEPOSIT and channel.descriptor == life.descriptor

        receipt = await life.accept(life.voucher_payload(300))
        assert receipt.accepted_cumulative == "300" and receipt.tx_hash is None
        assert (receipt.channel_id, receipt.challenge_id) == (life.channel_id, "challenge-1")
        assert (await life.channel()).on_chain_verified_at is not None

        top_up = await life.top_up_payload()
        await verification.validate_credential_payload(life.context(top_up))
        life.rpc.logs = [top_up_log(life.descriptor, life.channel_id, 500, DEPOSIT + 500)]
        life.rpc.states[life.channel_id] = (0, DEPOSIT + 500, 0)
        topped = await life.accept(top_up)
        assert topped.accepted_cumulative == "300" and topped.tx_hash is not None
        assert (await life.channel()).deposit == DEPOSIT + 500

        await life.update(spent=250)
        close = life.close_payload(300)
        await verification.validate_credential_payload(life.context(close))
        life.rpc.logs = [closed_log(life.descriptor, life.channel_id, 250, DEPOSIT + 250)]
        closed = await life.accept(close, on_session_settlement=settlements.append)
        assert closed.accepted_cumulative == "300" and closed.spent == "250"
        channel = await life.channel()
        assert channel.finalized and channel.settled_on_chain == 250
        assert [(s.trigger, s.amount, s.delta) for s in settlements] == [("close", 250, 250)]

    async def test_open_rejects_a_mismatched_authorized_signer(self, life: Lifecycle) -> None:
        payload = life.open_payload(authorizedSigner=PAYEE.address)
        with pytest.raises(VerificationFailedError, match="authorizedSigner"):
            await verification.validate_credential_payload(life.context(payload))
        with pytest.raises(VerificationFailedError, match="authorizedSigner"):
            await life.accept(payload)
        matching = life.open_payload(authorizedSigner=PAYER.address)
        await verification.validate_credential_payload(life.context(matching))

    @pytest.mark.parametrize(
        ("amount", "signer", "challenge_amount", "error", "match"),
        [
            (DEPOSIT + 1, PAYER, "100", AmountExceedsDepositError, "open deposit"),
            (100, PAYEE, "100", InvalidSignatureError, "voucher signature"),
            (100, PAYER, str(DEPOSIT + 1), VerificationFailedError, "less than request"),
            (50, PAYER, "100", VerificationFailedError, "voucher amount is less"),
        ],
    )
    async def test_open_voucher_must_cover_and_be_signed(
        self,
        life: Lifecycle,
        amount: int,
        signer: Any,
        challenge_amount: str,
        error: type[Exception],
        match: str,
    ) -> None:
        payload = life.open_payload(amount, signature=sign(life.channel_id, amount, signer))
        context = life.context(payload, challenge=make_challenge(challenge_amount))
        with pytest.raises(error, match=match):
            await verification.validate_credential_payload(context)
        life.rpc.logs = [opened_log(life.descriptor, life.channel_id)]
        with pytest.raises(error, match=match):
            await verification.broadcast_credential_payload(context)
        # The voucher is checked before the open is sent.
        assert not life.rpc.sent
        assert await life.store.get_channel(life.channel_id) is None

    async def test_open_replay_must_advance_for_content(self, life: Lifecycle) -> None:
        await life.open(300)
        with pytest.raises(DeltaTooSmallError):
            await life.open(300, require_voucher_advance=True)
        # A higher replayed open keeps the superseded voucher for settlement.
        await life.open(500)
        channel = await life.channel()
        assert channel.highest_voucher_amount == 500
        assert [v.cumulative_amount for v in channel.retained_vouchers or ()] == [300]

    async def test_sponsored_open_advertises_both_fee_tokens(self) -> None:
        life = await Lifecycle().build(fee_payer=True, fee_token=OTHER_TOKEN)
        life.rpc.logs = [opened_log(life.descriptor, life.channel_id)]
        receipt = await life.accept(life.open_payload(), fee_payer=SPONSOR, fee_token=OTHER_TOKEN)
        assert receipt.tx_hash is not None
        assert life.rpc.sent[0].startswith("0x76")

    async def test_top_up_needs_an_open_channel_on_chain(self, life: Lifecycle) -> None:
        await life.open()
        top_up = await life.top_up_payload()
        life.rpc.states[life.channel_id] = (0, DEPOSIT, 1_700_000_000)
        with pytest.raises(ChannelClosedError, match="pending close"):
            await verification.validate_credential_payload(life.context(top_up))
        life.rpc.states[life.channel_id] = (0, 0, 0)
        with pytest.raises(ChannelNotFoundError, match="not funded"):
            await verification.validate_credential_payload(life.context(top_up))

    @pytest.mark.parametrize(
        ("source", "match"),
        [
            (f"did:pkh:eip155:{CHAIN_ID}:{PAYEE.address}", "does not match channel payer"),
            (f"did:pkh:eip155:{CHAIN_ID + 1}:{PAYER.address}", "does not match channel"),
            (f"did:pkh:eip155:{CHAIN_ID}:0x12", "invalid credential source"),
        ],
    )
    async def test_top_up_and_close_reject_a_source_other_than_the_payer(
        self, life: Lifecycle, source: str, match: str
    ) -> None:
        await life.open(300)
        sent = len(life.rpc.sent)
        top_up = await life.top_up_payload()
        close = life.close_payload(300)
        for payload in (top_up, close):
            context = life.context(payload, credential_source=source)
            with pytest.raises(VerificationFailedError, match=match):
                await verification.validate_credential_payload(context)
            with pytest.raises(VerificationFailedError, match=match):
                await verification.broadcast_credential_payload(context)
        # Nothing was sent and the channel is unchanged.
        assert len(life.rpc.sent) == sent
        channel = await life.channel()
        assert channel.deposit == DEPOSIT and not channel.finalized

    async def test_top_up_and_close_accept_the_payer_or_no_source(self, life: Lifecycle) -> None:
        await life.open(300)
        top_up = await life.top_up_payload()
        close = life.close_payload(300)
        for source in (SOURCE.lower(), None):
            await verification.validate_credential_payload(
                life.context(top_up, credential_source=source)
            )
            await verification.validate_credential_payload(
                life.context(close, credential_source=source)
            )


class TestVoucher:
    @pytest.mark.parametrize(
        ("case", "error", "match"),
        [
            ({"opened": 500, "amount": 400}, VerificationFailedError, "strictly greater"),
            ({"amount": DEPOSIT + 1}, AmountExceedsDepositError, "exceeds"),
            ({"state": (500, DEPOSIT, 0), "amount": 500}, VerificationFailedError, "settled"),
            ({"amount": 149, "options": {"min_voucher_delta": 50}}, DeltaTooSmallError, "50"),
            ({"signer": PAYEE}, InvalidSignatureError, "signature"),
            (
                {"opened": 200, "amount": 200, "options": {"require_voucher_advance": True}},
                DeltaTooSmallError,
                None,
            ),
            ({"descriptor": True}, VerificationFailedError, "does not match channelId"),
            ({"fields": {"finalized": True}}, ChannelClosedError, "finalized"),
            ({"fields": {"backend": "contract"}}, VerificationFailedError, "not precompile"),
        ],
    )
    async def test_rejects(
        self, life: Lifecycle, case: dict[str, Any], error: type[Exception], match: str | None
    ) -> None:
        await opened(life, case.get("opened", 100), **case.get("fields", {}))
        if "state" in case:
            life.rpc.states[life.channel_id] = case["state"]
        amount = case.get("amount", 300)
        overrides: dict[str, Any] = {}
        if "signer" in case:
            overrides["signature"] = sign(life.channel_id, amount, case["signer"])
        if "descriptor" in case:
            other = replace(life.descriptor, salt="0x" + "02" * 32)
            overrides["descriptor"] = other.to_wire()
        payload = life.voucher_payload(amount, **overrides)
        # Validation reads the chain again rather than trusting the open's read.
        context = life.context(payload, last_on_chain_verified={}, **case.get("options", {}))
        if match is not None:  # A content request's advance is checked on acceptance only.
            with pytest.raises(error, match=match):
                await verification.validate_credential_payload(context)
        with pytest.raises(error, match=match):
            await verification.broadcast_credential_payload(context)

    async def test_accepts_a_resent_voucher_and_the_minimum_delta(self, life: Lifecycle) -> None:
        await life.open(200)
        # A management request may resend the accepted voucher: nothing changes.
        assert (await life.accept(life.voucher_payload(200))).accepted_cumulative == "200"
        receipt = await life.accept(life.voucher_payload(250), min_voucher_delta=50)
        assert receipt.accepted_cumulative == "250"

    async def test_expired_local_close_marker_is_cleared_by_a_voucher(
        self, life: Lifecycle
    ) -> None:
        await opened(life, 100, close_requested_at=1_000)
        assert (await life.accept(life.voucher_payload(200))).accepted_cumulative == "200"
        assert (await life.channel()).close_requested_at == 0

    async def test_pending_close_on_chain_settles_the_spend_and_is_recorded(
        self, life: Lifecycle, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await opened(life, 100, spent=100)
        settled: list[str] = []

        async def fake_settle(*args: Any, **kwargs: Any) -> str:
            settled.append("settle")
            return "0x" + "ee" * 32

        monkeypatch.setattr(settlement, "settle", fake_settle)
        life.rpc.states[life.channel_id] = (0, DEPOSIT, 1_700_000_000)
        with pytest.raises(ChannelClosedError, match="pending close"):
            await life.accept(life.voucher_payload(300))
        assert (await life.channel()).close_requested_at == 1_700_000_000
        # The accepted spend is settled while the payee still can.
        assert settled == ["settle"]
        with pytest.raises(ChannelClosedError):
            await settlement.charge_session_channel(life.store, life.channel_id, 1)
        # Without a deposit left nothing is settled.
        life.rpc.states[life.channel_id] = (40, 0, 1_700_000_000)
        with pytest.raises(ChannelClosedError, match="pending close"):
            await life.accept(life.voucher_payload(300))
        assert settled == ["settle"] and (await life.channel()).settled_on_chain == 40

    async def test_validation_caches_chain_state_and_may_allow_a_pending_close(
        self, life: Lifecycle
    ) -> None:
        await life.open()
        reads = len(life.rpc.methods("eth_call"))
        for amount in (200, 300):
            await verification.validate_credential_payload(
                life.context(life.voucher_payload(amount))
            )
        # The open's read is still fresh.
        assert len(life.rpc.methods("eth_call")) == reads
        # Acceptance always reads chain state first.
        await life.accept(life.voucher_payload(300))
        assert len(life.rpc.methods("eth_call")) == reads + 1
        life.rpc.states[life.channel_id] = (0, DEPOSIT, 5)
        payload = life.voucher_payload(400)
        with pytest.raises(ChannelClosedError):
            await verification.validate_credential_payload(
                life.context(payload, last_on_chain_verified={})
            )
        result = await verification.validate_credential_payload(
            life.context(payload, last_on_chain_verified={}, allow_pending_close=True)
        )
        assert result.action == "voucher"

    async def test_concurrent_vouchers_never_lose_the_highest(self, life: Lifecycle) -> None:
        await life.open()
        amounts = list(range(200, 2_000, 100))
        results = await asyncio.gather(
            *(life.accept(life.voucher_payload(a)) for a in amounts), return_exceptions=True
        )
        assert all(
            not isinstance(r, Exception) or isinstance(r, VerificationFailedError) for r in results
        )
        assert (await life.channel()).highest_voucher_amount == amounts[-1]

    async def test_store_errors_win_over_the_chain_read(self, life: Lifecycle) -> None:
        with pytest.raises(ChannelNotFoundError):
            await life.accept(life.voucher_payload(200))

    async def test_voucher_for_a_vanished_channel(self, life: Lifecycle) -> None:
        await life.open()
        channel = await life.channel()
        await life.store.update_channel(life.channel_id, lambda c: None)
        with pytest.raises(ChannelNotFoundError):
            await verification.verify_and_accept_voucher(
                store=life.store,
                challenge_id="c",
                channel=channel,
                voucher=SignedVoucher(
                    channel_id=life.channel_id,
                    cumulative_amount=200,
                    signature=sign(life.channel_id, 200),
                ),
                channel_state=chain.ChannelState(0, DEPOSIT, 0),
                chain_id=CHAIN_ID,
                escrow=ESCROW_ADDRESS,
                min_voucher_delta=0,
            )

    async def test_amounts_beyond_uint96_are_verification_failures(self, life: Lifecycle) -> None:
        await life.open()
        payload = life.voucher_payload(200, cumulativeAmount=str(1 << 96))
        with pytest.raises(VerificationFailedError, match="uint96"):
            await verification.validate_credential_payload(life.context(payload))
        close = life.close_payload(200).model_copy(update={"cumulative_amount": str(1 << 96)})
        with pytest.raises(VerificationFailedError, match="uint96"):
            await verification.validate_credential_payload(life.context(close))

    async def test_a_payload_without_descriptor_is_refused(self, life: Lifecycle) -> None:
        payload = life.voucher_payload(200).model_copy(update={"descriptor": None})
        with pytest.raises(VerificationFailedError, match="descriptor required"):
            await verification.validate_credential_payload(life.context(payload))


class TestClose:
    async def test_rejects_a_finalized_channel(self, life: Lifecycle) -> None:
        await opened(life, finalized=True)
        with pytest.raises(ChannelClosedError, match="already finalized"):
            await verification.validate_credential_payload(life.context(life.close_payload(300)))

    @pytest.mark.parametrize(
        ("state", "error", "match"),
        [
            ((0, DEPOSIT, 1_700_000_000), ChannelClosedError, "pending close"),
            ((0, 0, 0), ChannelClosedError, "deposit is zero"),
            ((400, DEPOSIT, 0), VerificationFailedError, "on-chain settled"),
            ((0, 200, 0), AmountExceedsDepositError, "exceeds on-chain deposit"),
        ],
    )
    async def test_checks_on_chain_state(
        self, life: Lifecycle, state: tuple[int, int, int], error: type[Exception], match: str
    ) -> None:
        await opened(life, spent=250)
        life.rpc.states[life.channel_id] = state
        with pytest.raises(error, match=match):
            await verification.validate_credential_payload(life.context(life.close_payload(300)))

    async def test_rejects_bad_signatures_amounts_and_senders(self, life: Lifecycle) -> None:
        await opened(life, spent=250)
        close = life.close_payload(300).model_copy(
            update={"signature": sign(life.channel_id, 300, PAYEE)}
        )
        with pytest.raises(InvalidSignatureError, match="invalid voucher signature"):
            await verification.validate_credential_payload(life.context(close))
        with pytest.raises(VerificationFailedError, match="spent"):
            await life.accept(life.close_payload(200))
        with pytest.raises(InvalidSignatureError, match="close authorization"):
            await life.accept(life.close_payload(300, close_signer=SPONSOR))
        with pytest.raises(BadRequestError, match="not the channel payee"):
            await life.accept(life.close_payload(300), account=SPONSOR)

    @staticmethod
    async def delegated() -> Lifecycle:
        """A channel whose vouchers SPONSOR signs on PAYER's behalf."""
        life = await Lifecycle().build(authorized_signer=SPONSOR.address)
        life.rpc.logs = [opened_log(life.descriptor, life.channel_id)]
        await verification.broadcast_credential_payload(
            life.context(life.open_payload(300, signature=sign(life.channel_id, 300, SPONSOR)))
        )
        return life

    @staticmethod
    def delegated_close(life: Lifecycle, close_signer: Any) -> ClosePayload:
        return life.close_payload(300, close_signer=close_signer).model_copy(
            update={"signature": sign(life.channel_id, 300, SPONSOR)}
        )

    async def test_a_distinct_payer_may_authorize_the_close(self) -> None:
        life = await self.delegated()
        await verification.validate_credential_payload(
            life.context(self.delegated_close(life, PAYER))
        )
        # The payer's config commitment is read to check its root key is still active.
        assert [
            p
            for p in life.rpc.methods("eth_call")
            if p[0]["data"] == encode_get_config_commitment(PAYER.address)
        ]

    async def test_a_payer_that_retired_its_root_key_cannot_authorize_the_close(self) -> None:
        # An account with a config commitment has retired the root key a payer close
        # authorization is signed with.
        life = await self.delegated()
        life.rpc.commitments[PAYER.address.lower()] = "0x" + "00" * 31 + "01"
        with pytest.raises(InvalidSignatureError, match="close authorization"):
            await verification.validate_credential_payload(
                life.context(self.delegated_close(life, PAYER))
            )
        # The voucher signer's own close authorization is unaffected.
        await verification.validate_credential_payload(
            life.context(self.delegated_close(life, SPONSOR))
        )

    async def test_an_unreadable_payer_commitment_rejects_the_close_as_a_server_error(
        self,
    ) -> None:
        # A failed read is not a bad signature: the payer can retry the same close.
        life = await self.delegated()
        life.rpc.commitments[PAYER.address.lower()] = "0x1234"
        with pytest.raises(ValueError, match="getConfigCommitment"):
            await verification.validate_credential_payload(
                life.context(self.delegated_close(life, PAYER))
            )
        # The voucher signer's own close authorization is unaffected.
        await verification.validate_credential_payload(
            life.context(self.delegated_close(life, SPONSOR))
        )

    async def test_capture_is_at_least_settled(self, life: Lifecycle) -> None:
        await opened(life, spent=100, settled_on_chain=200)
        life.rpc.states[life.channel_id] = (200, DEPOSIT, 0)
        # The event would contradict a capture below 200.
        life.rpc.logs = [closed_log(life.descriptor, life.channel_id, 200, DEPOSIT - 200)]
        await life.accept(life.close_payload(300))
        assert (await life.channel()).settled_on_chain == 200

    async def test_rejects_close_amounts_the_event_contradicts(self, life: Lifecycle) -> None:
        await opened(life, spent=250)
        life.rpc.logs = [closed_log(life.descriptor, life.channel_id, 260, 0)]
        with pytest.raises(VerificationFailedError, match="ChannelClosed amounts"):
            await life.accept(life.close_payload(300))

    async def test_reverted_close_clears_its_pending_marker(self, life: Lifecycle) -> None:
        await opened(life, spent=250)
        life.rpc.receipt_status = "0x0"
        failures: list[settlement.SessionSettlementFailureContext] = []
        with pytest.raises(VerificationFailedError, match="reverted"):
            await life.accept(
                life.close_payload(300), on_session_settlement_failure=failures.append
            )
        assert (await life.channel()).close_requested_at == 0
        assert [f.trigger for f in failures] == ["close"]

    async def test_unknown_outcome_after_send_keeps_the_pending_marker(
        self, life: Lifecycle
    ) -> None:
        await opened(life, spent=250)
        life.rpc.overrides["eth_getTransactionReceipt"] = fail("node lost")
        with pytest.raises(Exception, match="node lost"):
            await life.accept(life.close_payload(300))
        # The close may still land: charges stop until it expires and is reconciled.
        assert (await life.channel()).close_requested_at != 0
        with pytest.raises(ChannelClosedError):
            await settlement.charge_session_channel(life.store, life.channel_id, 1)

    async def test_close_that_would_revert_is_never_sent(self, life: Lifecycle) -> None:
        # A withdrawn channel (deposit 0, nothing spent) passes validation with a zero close,
        # as in mppx; its gas estimate fails, so like viem nothing is broadcast.
        await opened(life)
        life.rpc.states[life.channel_id] = (0, 0, 0)
        life.rpc.overrides["eth_estimateGas"] = fail("execution reverted")
        sent = len(life.rpc.sent)
        for _ in range(2):
            with pytest.raises(RuntimeError, match="execution reverted"):
                await life.accept(life.close_payload(0))
            assert (await life.channel()).close_requested_at == 0
        assert len(life.rpc.sent) == sent

    async def test_close_without_a_caller_client(
        self, life: Lifecycle, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await opened(life, spent=250)
        real_client = httpx.AsyncClient
        transport = httpx.MockTransport(life.rpc._handle)
        monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: real_client(transport=transport))
        life.rpc.logs = [closed_log(life.descriptor, life.channel_id, 250, DEPOSIT - 250)]
        receipt = await life.accept(life.close_payload(300), http_client=None)
        assert receipt.tx_hash is not None and (await life.channel()).finalized


# --------------------------------------------------------------------------------------------
# Payload and descriptor checks
# --------------------------------------------------------------------------------------------


class TestDescriptorAndStateChecks:
    def test_assert_same_descriptor(self) -> None:
        verification.assert_same_descriptor(
            DESCRIPTOR, replace(DESCRIPTOR, payer=PAYER.address.lower())
        )
        with pytest.raises(VerificationFailedError, match="does not match stored"):
            verification.assert_same_descriptor(
                DESCRIPTOR, replace(DESCRIPTOR, salt="0x" + "02" * 32)
            )

    @pytest.mark.parametrize(
        ("recipient", "currency", "operator", "match"),
        [
            (PAYER.address, CURRENCY, None, "payee does not match"),
            (PAYEE.address, OTHER_TOKEN, None, "token does not match"),
            (PAYEE.address, CURRENCY, PAYEE.address, "operator does not match"),
        ],
    )
    def test_validate_channel_descriptor(
        self, recipient: str, currency: str, operator: str | None, match: str
    ) -> None:
        verification.validate_channel_descriptor(
            DESCRIPTOR, CHANNEL_ID, CHAIN_ID, ESCROW_ADDRESS, PAYEE.address, CURRENCY, ZERO_ADDRESS
        )
        with pytest.raises(VerificationFailedError, match=match):
            verification.validate_channel_descriptor(
                DESCRIPTOR, CHANNEL_ID, CHAIN_ID, ESCROW_ADDRESS, recipient, currency, operator
            )

    def test_validate_channel_state(self) -> None:
        verification.validate_channel_state(chain.ChannelState(10, 100, 0), 90)
        with pytest.raises(InsufficientBalanceError):
            verification.validate_channel_state(chain.ChannelState(10, 100, 0), 91)

    @pytest.mark.parametrize(
        ("source", "match"),
        [
            (f"did:pkh:eip155:{CHAIN_ID}:0x12", "invalid credential source"),
            (f"did:pkh:eip155:{CHAIN_ID}:{PAYEE.address}", "does not match channel"),
            (None, "does not match channel"),
        ],
    )
    def test_credential_source_must_be_the_payer(self, source: str | None, match: str) -> None:
        channel = bare_channel(deposit=1)
        verification.assert_credential_source_can_spend(
            chain_id=CHAIN_ID, channel=channel, source=SOURCE.lower()
        )
        with pytest.raises(VerificationFailedError, match=match):
            verification.assert_credential_source_can_spend(
                chain_id=CHAIN_ID, channel=channel, source=source
            )

    def test_credential_source_rejects_the_authorized_signer(self) -> None:
        channel = bare_channel(deposit=1, authorized_signer=PAYEE.address)
        with pytest.raises(VerificationFailedError, match="does not match channel payer"):
            verification.assert_credential_source_can_spend(
                chain_id=CHAIN_ID,
                channel=channel,
                source=f"did:pkh:eip155:{CHAIN_ID}:{PAYEE.address}",
            )

    def test_allowed_fee_tokens(self) -> None:
        assert verification._allowed_fee_tokens(CURRENCY, None) == [CURRENCY]
        assert verification._allowed_fee_tokens(CURRENCY, CURRENCY.lower()) == [CURRENCY]
        assert verification._allowed_fee_tokens(CURRENCY, OTHER_TOKEN) == [OTHER_TOKEN, CURRENCY]


def wire(action: str, **fields: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "action": action,
        "channelId": CHANNEL_ID.upper().replace("0X", "0x"),
        "descriptor": DESCRIPTOR.to_wire(),
        "cumulativeAmount": "10",
        "signature": "0x01",
        "closeSignature": "0x02",
        "transaction": "0x76",
        "type": "transaction",
        "additionalDeposit": "5",
    }
    base.update(fields)
    return base


class TestRequirePayload:
    @pytest.mark.parametrize(
        ("payload", "kind"),
        [
            (wire("open", authorizedSigner=PAYER.address), OpenPayload),
            (wire("topUp"), TopUpPayload),
            (wire("voucher"), VoucherPayload),
            (wire("close"), ClosePayload),
        ],
    )
    def test_accepts_each_action(self, payload: dict[str, Any], kind: type) -> None:
        parsed = verification.require_session_credential_payload(payload)
        assert isinstance(parsed, kind)
        assert parsed.channel_id == CHANNEL_ID.lower()
        # The parsed model is accepted too.
        assert verification.require_session_credential_payload(parsed) == parsed

    @pytest.mark.parametrize(
        ("payload", "match"),
        [
            ("voucher", "invalid session credential payload"),
            (wire("settle"), "action"),
            (wire("open", type="hash"), "transaction type"),
            (wire("topUp", type="hash"), "transaction type"),
            (wire("open", authorizedSigner="0x12"), "authorizedSigner"),
            (wire("voucher", descriptor=None), "descriptor required"),
            (wire("voucher", descriptor="payer"), "invalid session credential payload"),
            (wire("voucher", descriptor={**DESCRIPTOR.to_wire(), "salt": "0x01"}), "salt"),
            (wire("voucher", cumulativeAmount="1.5"), "cumulativeAmount"),
            (wire("close", closeSignature="nope"), "closeSignature"),
        ],
    )
    def test_rejects(self, payload: Any, match: str) -> None:
        with pytest.raises(VerificationFailedError, match=match):
            verification.require_session_credential_payload(payload)

    @pytest.mark.parametrize("action", ["open", "topUp", "voucher", "close"])
    def test_checks_the_uint96_boundary(self, action: str) -> None:
        field = "additionalDeposit" if action == "topUp" else "cumulativeAmount"

        def parse(value: str) -> Any:
            parsed = verification.require_session_credential_payload(wire(action, **{field: value}))
            return parsed.model_dump(by_alias=True)[field]

        maximum = str(2**96 - 1)
        assert parse(maximum) == maximum
        # The wire spelling is kept; only significant digits count toward the limit.
        assert parse("0" + maximum) == "0" + maximum
        with pytest.raises(VerificationFailedError, match=f"{field} outside uint96 bounds"):
            parse(str(2**96))


# --------------------------------------------------------------------------------------------
# Request state (RequestState.test.ts)
# --------------------------------------------------------------------------------------------


class TestRequestState:
    @pytest.mark.parametrize(
        ("method", "url", "headers", "body", "content"),
        [
            ("GET", "http://x/paid", {}, None, True),
            ("HEAD", "http://x/paid", {}, None, False),
            ("POST", "http://x/paid", {}, None, False),
            ("POST", "http://x/paid", {"content-length": "0"}, None, False),
            ("POST", "http://x/paid?q=1", {}, None, True),
            ("POST", "http://x/paid", {"content-length": "12"}, None, True),
            ("POST", "http://x/paid", {"transfer-encoding": "chunked"}, None, True),
            ("POST", "http://x/paid", {}, b"{}", True),
        ],
    )
    def test_content_request_classifier(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None, content: bool
    ) -> None:
        probe = request_state.capture_request_probe(
            Request(method, url, headers=headers, body=body)
        )
        assert request_state.is_session_content_request(probe) is content
        respond = request_state.respond_to_session_credential
        assert (respond(payload_action="voucher", request=probe) is None) is content
        top_up = respond(payload_action="topUp", request=probe)
        assert top_up is not None and top_up.status == 204

    @pytest.mark.parametrize(
        ("headers", "has_body", "expected"),
        [
            ({"content-length": "5"}, False, True),
            ({"transfer-encoding": "chunked"}, False, True),
            ({"content-length": "0", "transfer-encoding": "chunked"}, False, True),
            ({}, True, True),
            ({}, None, False),
        ],
    )
    def test_has_captured_request_body(
        self, headers: dict[str, str], has_body: bool | None, expected: bool
    ) -> None:
        probe = request_state.RequestProbe("POST", httpx.Headers(headers), has_body)
        assert request_state.has_captured_request_body(probe) is expected

    def test_respond_to_session_credential(self) -> None:
        respond = request_state.respond_to_session_credential
        with pytest.raises(VerificationFailedError, match="action"):
            respond(payload_action="settle", request=None)
        assert respond(payload_action="open", request=None) is None
        close = respond(payload_action="close", request=None)
        assert close is not None and close.status == 204
        # A bare POST without a URL is management.
        probe = request_state.RequestProbe("POST", httpx.Headers())
        assert not request_state.is_session_content_request(probe)

    def test_fee_payer_resolution(self) -> None:
        resolve = request_state.resolve_request_fee_payer
        assert resolve(default_fee_payer=SPONSOR, request_fee_payer=False) is None
        # A route's own account is kept for verification; the wire advertises it as true.
        assert resolve(default_fee_payer=None, request_fee_payer=SPONSOR) is SPONSOR
        assert resolve(default_fee_payer=None, request_fee_payer=True) is None
        assert resolve(default_fee_payer=SPONSOR) is True
        assert resolve(default_fee_payer=None) is None
        credential = request_state.resolve_credential_fee_payer
        sponsored = {"feePayer": True}
        assert credential(method_details=sponsored, fee_payer=SPONSOR) is SPONSOR
        assert credential(method_details={"feePayer": "true"}, fee_payer=SPONSOR) is None
        assert (
            credential(method_details=sponsored, fee_payer=None, request_fee_payer=PAYEE) is PAYEE
        )
        assert (
            credential(method_details=sponsored, fee_payer=SPONSOR, request_fee_payer=True)
            is SPONSOR
        )
        assert (
            credential(method_details=sponsored, fee_payer=SPONSOR, request_fee_payer=False) is None
        )

    def test_normalize_session_channel_id(self) -> None:
        assert request_state.normalize_session_channel_id(CHANNEL_ID.upper()[2:]) is None
        assert request_state.normalize_session_channel_id(42) is None
        assert request_state.normalize_session_channel_id("0x" + CHANNEL_ID[2:].upper()) == (
            CHANNEL_ID.lower()
        )

    @pytest.mark.parametrize(
        ("request_fields", "match"),
        [
            ({"amount": "1.5"}, "amount"),
            ({"amount": 10}, "amount"),
            ({"currency": "usd"}, "currency"),
            ({"recipient": None}, "recipient"),
        ],
    )
    def test_challenge_payment_fields(self, request_fields: dict[str, Any], match: str) -> None:
        challenge = make_challenge()
        fields = request_state.get_challenge_payment_fields(challenge)
        assert (fields.amount, fields.currency, fields.recipient) == (100, CURRENCY, PAYEE.address)
        broken = replace(challenge, request={**challenge.request, **request_fields})
        with pytest.raises(VerificationFailedError, match=match):
            request_state.get_challenge_payment_fields(broken)

    @pytest.mark.parametrize(
        "change",
        [
            {"chainId": True},
            {"chainId": "1337"},
            {"escrowContract": "0x12"},
            {"feePayer": "yes"},
            {"feeToken": "usd"},
            {"minVoucherDelta": 5},
            {"operator": "0x12"},
            {"sessionProtocol": "v1"},
            {"methodDetails": None},
            {"unitType": 1},
        ],
    )
    def test_method_details_are_checked(self, change: dict[str, Any]) -> None:
        top = {k: v for k, v in change.items() if k in ("methodDetails", "unitType")}
        details = {k: v for k, v in change.items() if k not in top}
        with pytest.raises(VerificationFailedError, match="invalid session request"):
            request_state.read_method_details({**make_challenge(**details).request, **top})

    def test_method_details_are_read(self) -> None:
        details = request_state.read_method_details(
            make_challenge(
                feePayer=True, feeToken=CURRENCY, minVoucherDelta="5", operator=PAYEE.address
            ).request
        )
        assert details == request_state.SessionMethodDetails(
            chain_id=CHAIN_ID,
            escrow_contract=ESCROW_ADDRESS,
            fee_payer=True,
            fee_token=CURRENCY,
            min_voucher_delta="5",
            operator=PAYEE.address,
            session_protocol="v2",
        )

    def test_verification_context_resolves_the_minimum_delta(self) -> None:
        resolve = request_state.resolve_credential_verification_context
        context = resolve(
            challenge=make_challenge(minVoucherDelta="7", feePayer=True),
            decimals=6,
            fee_payer=SPONSOR,
            min_voucher_delta="1",
        )
        assert context.min_voucher_delta == 7 and context.fee_payer is SPONSOR
        fallback = resolve(
            challenge=make_challenge(), decimals=6, fee_payer=SPONSOR, min_voucher_delta="0.01"
        )
        assert fallback.min_voucher_delta == 10_000 and fallback.fee_payer is None
        with pytest.raises(VerificationFailedError, match="invalid session request"):
            resolve(
                challenge=make_challenge(minVoucherDelta="0.5"),
                decimals=6,
                fee_payer=None,
                min_voucher_delta=None,
            )

    def test_payment_request_resolution(self) -> None:
        def resolve(request: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            options: dict[str, Any] = {
                "chain_id": CHAIN_ID,
                "default_fee_payer": None,
                "parameter_escrow_contract": None,
                "fee_token": None,
            }
            options.update(kwargs)
            return request_state.resolve_session_payment_request(request=request, **options)

        resolved = resolve(
            {"amount": "1", "chainId": 4217, "operator": PAYEE.address, "feePayer": False},
            default_fee_payer=SPONSOR,
            fee_token=CURRENCY,
        )
        assert resolved == {
            "amount": "1",
            "chain_id": 4217,
            "escrow_contract": ESCROW_ADDRESS,
            "operator": PAYEE.address,
            "fee_token": CURRENCY,
            "session_protocol": "v2",
            # The opt-out stays off the wire but reaches verification.
            "_fee_payer_disabled": True,
        }
        custom = resolve({"escrowContract": PAYER.address})
        assert custom["escrow_contract"] == PAYER.address and "fee_payer" not in custom
        with pytest.raises(ValueError, match="escrow_contract"):
            resolve({"escrow_contract": "0x12"})
        with pytest.raises(ValueError, match="operator"):
            resolve({"operator": "0x12"})


# --------------------------------------------------------------------------------------------
# Settlement (Settlement.test.ts)
# --------------------------------------------------------------------------------------------


def scheduled(life: Lifecycle, channel: ChannelState, **kwargs: Any) -> Any:
    options: dict[str, Any] = {
        "channel": channel,
        "schedule": ResolvedSettlementSchedule(units=1),
        "store": life.store,
        "account": PAYEE,
        "rpc_url": RPC,
        "http_client": life.rpc.client,
    }
    options.update(kwargs)
    return settlement.maybe_settle_scheduled(**options)


class TestSettle:
    async def _ready(self, life: Lifecycle, *, settled: int | None = 300) -> None:
        await opened(life, spent=300, units=3)
        if settled is not None:
            life.rpc.logs = [settled_log(life.descriptor, life.channel_id, settled, settled)]
            life.rpc.states[life.channel_id] = (settled, DEPOSIT, 0)

    async def test_settles_through_the_chain_and_records_it(self, life: Lifecycle) -> None:
        await self._ready(life)
        events: list[settlement.SessionSettlementContext] = []

        async def on_settlement(context: settlement.SessionSettlementContext) -> None:
            events.append(context)

        tx_hash = await settlement.settle(
            life.raw,
            life.channel_id,
            account=PAYEE,
            rpc_url=RPC,
            http_client=life.rpc.client,
            on_session_settlement=on_settlement,
        )
        assert tx_hash == "0x" + f"{2:064x}"
        channel = await life.channel()
        assert channel.settled_on_chain == 300 and channel.last_settlement_units == 3
        assert channel.last_settlement_spent == 300 and channel.pending_settlement is None
        assert [(e.trigger, e.amount, e.delta) for e in events] == [("settle", 300, 300)]
        # Settlement reads back at the receipt's block.
        assert life.rpc.methods("eth_call")[-1][1] == "0x10"
        with pytest.raises(VerificationFailedError, match="nothing to settle"):
            await settlement.settle(life.raw, life.channel_id, account=PAYEE, rpc_url=RPC)

    @pytest.mark.parametrize(
        "policy", [{"max_fee_per_gas": 0}, {"max_total_fee": 0}, {"max_gas": 0}]
    )
    async def test_fee_refusal_releases_credit_floor(
        self, life: Lifecycle, policy: dict[str, int]
    ) -> None:
        await self._ready(life, settled=None)
        broadcasts = len(life.rpc.methods("eth_sendRawTransaction"))
        with pytest.raises(chain.FeePolicyError):
            await settlement.settle(
                life.store,
                life.channel_id,
                account=PAYEE,
                rpc_url=RPC,
                http_client=life.rpc.client,
                fee_payer_policy=policy,
            )
        assert len(life.rpc.methods("eth_sendRawTransaction")) == broadcasts
        assert (await life.channel()).pending_settlement is None
        result = await credit(life.raw, life.channel_id, 100, idempotency_key="after-refusal")
        assert result.status == "credited"

    async def test_overlapping_settle_preserves_inflight_credit_floor(
        self, life: Lifecycle, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await self._ready(life)
        waiting, resume = asyncio.Event(), asyncio.Event()
        original = chain.wait_for_successful_receipt

        async def paused(*args: Any, **kwargs: Any) -> Any:
            waiting.set()
            await resume.wait()
            return await original(*args, **kwargs)

        monkeypatch.setattr(chain, "wait_for_successful_receipt", paused)
        first = asyncio.create_task(
            settlement.settle(
                life.store,
                life.channel_id,
                account=PAYEE,
                rpc_url=RPC,
                http_client=life.rpc.client,
            )
        )
        await waiting.wait()
        try:
            reserved = (await life.channel()).pending_settlement
            broadcasts = len(life.rpc.methods("eth_sendRawTransaction"))
            with pytest.raises(settlement.SettlementLeaseError):
                await settlement.settle(
                    life.store,
                    life.channel_id,
                    account=PAYEE,
                    rpc_url=RPC,
                    http_client=life.rpc.client,
                    fee_payer_policy={"max_fee_per_gas": 0},
                )
            assert (await life.channel()).pending_settlement == reserved
            assert len(life.rpc.methods("eth_sendRawTransaction")) == broadcasts
            result = await credit(life.raw, life.channel_id, 100, idempotency_key="while-inflight")
            assert result.status == "declined"
        finally:
            resume.set()
            await first
        assert (await life.channel()).settled_on_chain == 300

    async def test_settle_batch(self, life: Lifecycle) -> None:
        await self._ready(life)
        hashes = await settlement.settle_batch(
            life.store, [life.channel_id], account=PAYEE, rpc_url=RPC, http_client=life.rpc.client
        )
        assert len(hashes) == 1

    @pytest.mark.parametrize(
        ("state", "logged", "match"),
        [
            ((300, DEPOSIT, 0), 299, "below voucher amount"),
            ((299, DEPOSIT, 0), 300, "does not match settle receipt"),
            ((300, DEPOSIT, 0), None, "reverted"),
        ],
    )
    async def test_rejects_failed_or_inconsistent_results(
        self, life: Lifecycle, state: tuple[int, int, int], logged: int | None, match: str
    ) -> None:
        await self._ready(life, settled=logged)
        life.rpc.states[life.channel_id] = state
        if logged is None:
            life.rpc.receipt_status = "0x0"
        with pytest.raises(VerificationFailedError, match=match):
            await settlement.settle(
                life.store, life.channel_id, account=PAYEE, rpc_url=RPC, http_client=life.rpc.client
            )
        if logged is None:  # A reverted settlement releases its credit floor.
            assert (await life.channel()).pending_settlement is None

    async def test_requires_a_settleable_precompile_channel(self, life: Lifecycle) -> None:
        kwargs: dict[str, Any] = {"account": PAYEE, "rpc_url": RPC}
        with pytest.raises(ChannelNotFoundError):
            await settlement.settle(life.store, life.channel_id, **kwargs)
        await self._ready(life)
        await life.update(highest_voucher=None)
        with pytest.raises(VerificationFailedError, match="no voucher to settle"):
            await settlement.settle(life.store, life.channel_id, **kwargs)
        await life.update(backend="contract")
        with pytest.raises(VerificationFailedError, match="not precompile-backed"):
            await settlement.settle(life.store, life.channel_id, **kwargs)

    async def test_settle_replaces_an_expired_credit_floor(self, life: Lifecycle) -> None:
        await self._ready(life)
        await life.update(pending_settlement=PendingSettlement(amount=900, expires_at=1))
        await settlement.settle(
            life.store, life.channel_id, account=PAYEE, rpc_url=RPC, http_client=life.rpc.client
        )
        # The expired floor was dropped rather than kept at 900.
        assert (await life.channel()).pending_settlement is None

    async def test_checkpoint_failure_still_reports_the_settlement(
        self, life: Lifecycle, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await self._ready(life)
        real = StoreChannelStore.update_channel
        calls: list[int] = []

        async def flaky(self: StoreChannelStore, channel_id: str, fn: Any) -> Any:
            calls.append(1)
            if len(calls) == 2:  # the record after the transaction confirmed
                raise RuntimeError("store down")
            return await real(self, channel_id, fn)

        monkeypatch.setattr(StoreChannelStore, "update_channel", flaky)
        events: list[settlement.SessionSettlementContext] = []
        with pytest.raises(settlement.SettlementCheckpointError) as raised:
            await settlement.settle(
                life.store,
                life.channel_id,
                account=PAYEE,
                rpc_url=RPC,
                http_client=life.rpc.client,
                on_session_settlement=events.append,
            )
        assert raised.value.tx_hash.startswith("0x")
        assert len(events) == 1

    async def test_scheduled_settlement_runs_once_under_lease(
        self, life: Lifecycle, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await self._ready(life)
        channel = await life.channel()
        real = chain.settle_on_chain

        async def slow(*args: Any, **kwargs: Any) -> str:
            await asyncio.sleep(0.05)
            return await real(*args, **kwargs)

        monkeypatch.setattr(chain, "settle_on_chain", slow)
        schedule = ResolvedSettlementSchedule(units=2)
        results = await asyncio.gather(
            *(scheduled(life, channel, schedule=schedule) for _ in "abc")
        )
        assert sorted(r is not None for r in results) == [False, False, True]
        assert len(life.rpc.sent) == 2  # the open and one settlement
        done = await life.channel()
        assert done.scheduled_settlement_lease is None and done.last_settlement_at is not None
        # Not due again until two more units are paid.
        assert await scheduled(life, done, schedule=schedule) is None

    async def test_scheduled_failures_are_reported_and_release_the_lease(
        self, life: Lifecycle, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await self._ready(life, settled=None)

        async def unreachable(*args: Any, **kwargs: Any) -> str:
            raise httpx.ConnectError("down")

        monkeypatch.setattr(chain, "settle_on_chain", unreachable)
        failures: list[Any] = []
        with pytest.raises(Exception) as raised:
            await scheduled(
                life, await life.channel(), on_session_settlement_failure=failures.append
            )
        assert [f.trigger for f in failures] == ["scheduled"]
        # Transport failures keep the charged request served; the next settlement retries.
        assert settlement.ignore_retryable_settlement_failure(raised.value) is None
        with pytest.raises(BadRequestError):
            settlement.ignore_retryable_settlement_failure(BadRequestError("nope"))
        assert (await life.channel()).scheduled_settlement_lease is None

    async def test_scheduled_checkpoint_failure_returns_the_hash(
        self, life: Lifecycle, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await self._ready(life, settled=None)

        async def confirmed_unrecorded(*args: Any, **kwargs: Any) -> str:
            raise settlement.SettlementCheckpointError(tx_hash="0xabc", cause=RuntimeError())

        monkeypatch.setattr(settlement, "settle", confirmed_unrecorded)
        failures: list[settlement.SessionSettlementFailureContext] = []
        channel = await life.channel()
        tx_hash = await scheduled(life, channel, on_session_settlement_failure=failures.append)
        assert tx_hash == "0xabc" and len(failures) == 1
        assert (await life.channel()).scheduled_settlement_lease is None

    async def test_scheduled_settles_charges_a_close_made_due_during_settlement(
        self, life: Lifecycle, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await self._ready(life, settled=None)
        calls: list[int] = []

        async def settled(*args: Any, **kwargs: Any) -> str:
            calls.append(len(calls))
            first = len(calls) == 1

            def record(current: ChannelState | None) -> ChannelState | None:
                assert current is not None and current.highest_voucher is not None
                settled_state = replace(
                    current,
                    settled_on_chain=current.spent,
                    last_settlement_spent=current.spent,
                    last_settlement_units=current.units,
                )
                if not first:
                    return settled_state
                # A newer charge lands, then the payer requests a close, which stops charges.
                return replace(
                    settled_state,
                    close_requested_at=1_700,
                    highest_voucher=replace(current.highest_voucher, cumulative_amount=450),
                    highest_voucher_amount=450,
                    spent=450,
                    units=4,
                )

            await life.store.update_channel(life.channel_id, record)
            return "0x01" if first else "0x02"

        monkeypatch.setattr(settlement, "settle", settled)
        tx_hash = await scheduled(life, await life.channel())
        assert tx_hash == "0x02" and len(calls) == 2
        done = await life.channel()
        assert done.settled_on_chain == 450 and done.scheduled_settlement_lease is None

    async def test_scheduled_settlement_returns_its_hash_when_the_follow_up_read_fails(
        self, life: Lifecycle, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await self._ready(life, settled=None)

        async def unreadable(channel_id: str) -> ChannelState | None:
            raise RuntimeError("down")

        async def settled(*args: Any, **kwargs: Any) -> str:
            monkeypatch.setattr(life.store, "get_channel", unreadable)
            return "0x01"

        monkeypatch.setattr(settlement, "settle", settled)
        assert await scheduled(life, await life.channel()) == "0x01"

    async def test_scheduled_settlement_needs_an_account(self, life: Lifecycle) -> None:
        await self._ready(life, settled=None)
        with pytest.raises(ValueError, match="no account available"):
            await scheduled(life, await life.channel(), account=None)

    async def test_scheduled_lease_failure_is_retryable(
        self, life: Lifecycle, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await self._ready(life, settled=None)

        async def broken(**kwargs: Any) -> str:
            raise RuntimeError("store down")

        monkeypatch.setattr(settlement, "claim_scheduled_settlement", broken)
        failures: list[settlement.SessionSettlementFailureContext] = []

        def boom(context: settlement.SessionSettlementFailureContext) -> None:
            failures.append(context)
            raise RuntimeError("observer errors are swallowed")

        with pytest.raises(settlement.SettlementLeaseError) as raised:
            await scheduled(life, await life.channel(), on_session_settlement_failure=boom)
        assert len(failures) == 1
        assert settlement.ignore_retryable_settlement_failure(raised.value) is None

    async def test_scheduled_settlement_survives_a_failed_completion_mark(
        self, life: Lifecycle, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await self._ready(life, settled=None)

        async def settled(*args: Any, **kwargs: Any) -> str:
            await kwargs["on_session_settlement"](
                settlement.SessionSettlementContext(
                    tx_hash="0xdef", channel_id=life.channel_id, trigger="settle", amount=1, delta=1
                )
            )
            return "0xdef"

        async def broken(**kwargs: Any) -> None:
            raise RuntimeError("store down")

        monkeypatch.setattr(settlement, "settle", settled)
        monkeypatch.setattr(settlement, "mark_settlement_complete", broken)
        events: list[settlement.SessionSettlementContext] = []
        channel = await life.channel()
        tx_hash = await scheduled(life, channel, on_session_settlement=events.append)
        assert tx_hash == "0xdef"
        assert [e.trigger for e in events] == ["scheduled"]
        assert (await life.channel()).scheduled_settlement_lease is None

    async def test_long_settlements_renew_their_lease(
        self, life: Lifecycle, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await self._ready(life, settled=None)
        renewals: list[str] = []

        async def renew(**kwargs: Any) -> None:
            renewals.append(kwargs["lease_owner"])
            raise RuntimeError("renewal errors are ignored")

        async def slow(*args: Any, **kwargs: Any) -> str:
            await asyncio.sleep(0.05)
            return "0x01"

        monkeypatch.setattr(settlement, "renew_scheduled_settlement", renew)
        monkeypatch.setattr(settlement, "settle", slow)
        tx_hash = await scheduled(life, await life.channel(), lease_ms=20)
        assert tx_hash == "0x01" and renewals

    def test_settlement_sender(self) -> None:
        def check(operator: str, sender: str | None) -> None:
            settlement.assert_settlement_sender(
                operation="settle",
                channel_id="0x1",
                operator=operator,
                payee=PAYEE.address,
                sender=sender,
            )

        check(PAYER.address, PAYER.address)
        with pytest.raises(ValueError, match="no account available"):
            check(ZERO_ADDRESS, None)
        with pytest.raises(BadRequestError, match="or operator"):
            check(PAYER.address, SPONSOR.address)

    @pytest.mark.parametrize(
        ("error", "retryable"),
        [
            *(
                (
                    httpx.HTTPStatusError(
                        "x", request=httpx.Request("POST", RPC), response=httpx.Response(status)
                    ),
                    status != 400,
                )
                for status in (503, 429, 400)
            ),
            (TimeoutError(), True),
            (chain.FeePolicyError("budget"), True),
            (RuntimeError("RPC error: {'code': -32603, 'message': 'internal'}"), True),
            (RuntimeError("RPC error: {'code': -32000, 'message': 'nonce too low'}"), False),
            (RuntimeError("RPC error: no code"), False),
            (RuntimeError("execution reverted"), False),
        ],
    )
    def test_retryable_failures(self, error: BaseException, retryable: bool) -> None:
        assert settlement.is_retryable_settlement_failure(error) is retryable

    async def test_charge_reports_why_a_channel_cannot_pay(self, life: Lifecycle) -> None:
        await opened(life, finalized=True)
        with pytest.raises(ChannelClosedError, match="finalized"):
            await settlement.charge_session_channel(life.store, life.channel_id, 1)
        await life.update(finalized=False, close_requested_at=5)
        with pytest.raises(ChannelClosedError, match="pending close"):
            await settlement.charge_session_channel(life.store, life.channel_id, 1)
        await life.update(close_requested_at=0)
        with pytest.raises(InsufficientBalanceError, match="available 300"):
            await settlement.charge_session_channel(life.store, life.channel_id, 301)
        with pytest.raises(ChannelClosedError, match="not found"):
            await settlement.charge_session_channel(life.store, "0x" + "ff" * 32, 1)

    async def test_public_charge_and_credit_are_idempotent(self, life: Lifecycle) -> None:
        await opened(life, 500)
        first = await charge(life.raw, life.channel_id, 200, idempotency_key="job-1")
        again = await charge(life.raw, life.channel_id, 200, idempotency_key="job-1")
        assert first.spent == again.spent == 200
        with pytest.raises(IdempotencyKeyConflictError):
            await charge(life.raw, life.channel_id, 300, idempotency_key="job-1")
        await life.update(spent=400, settled_on_chain=100)
        result = await credit(life.raw, life.channel_id, 100, idempotency_key="refund-1")
        assert result.status == "credited" and result.channel is not None
        assert result.channel.spent == 300
        replay = await credit(life.raw, life.channel_id, 100, idempotency_key="refund-1")
        assert replay.status == "credited" and replay.replayed
        declined = await credit(life.raw, life.channel_id, 250, idempotency_key="refund-2")
        assert declined.status == "declined" and declined.reason == "belowSettled"
        with pytest.raises(ValueError, match="idempotency_key"):
            await credit(life.store, life.channel_id, 1, idempotency_key=None)  # type: ignore[arg-type]

    def test_accounting_applies_only_to_content_requests(self) -> None:
        apply = settlement.should_apply_verified_http_accounting
        get = request_state.RequestProbe("GET", httpx.Headers())
        assert apply(request=get, payload_action="open")
        assert not apply(request=None, payload_action="voucher")
        assert not apply(request=get, payload_action="close")

    async def test_accounting_keeps_the_receipt_hash_without_a_settlement(self) -> None:
        receipt = SessionReceipt(
            timestamp="t",
            reference="r",
            challenge_id="c",
            channel_id=CHANNEL_ID,
            accepted_cumulative="10",
            spent="0",
            tx_hash="0xopen",
        )
        charged = bare_channel(deposit=10, highest_voucher_amount=10, spent=5, units=1)

        async def charge_channel(channel_id: str, amount: int) -> ChannelState:
            return charged

        async def no_settlement(channel: ChannelState) -> str | None:
            return None

        async def account(action: str) -> SessionReceipt:
            return await settlement.apply_verified_http_accounting(
                receipt=receipt,
                request=request_state.RequestProbe("GET", httpx.Headers()),
                payload_action=action,
                request_amount=lambda: 5,
                charge=charge_channel,
                settle_charged=no_settlement,
            )

        result = await account("voucher")
        assert (result.spent, result.units, result.tx_hash) == ("5", 1, "0xopen")
        assert await account("topUp") is receipt

    def test_resolve_channel_store(self) -> None:
        wrapped = settlement.resolve_channel_store(MemoryStore())
        assert isinstance(wrapped, StoreChannelStore)
        assert settlement.resolve_channel_store(wrapped) is wrapped


class TestScheduleLeases:
    async def test_lease_helpers_ignore_missing_channels_and_other_owners(
        self, life: Lifecycle
    ) -> None:
        store = life.store
        for helper in (mark_settlement_complete, release_scheduled_settlement):
            await helper(channel_id=life.channel_id, lease_owner="me", store=store)
        await renew_scheduled_settlement(channel_id=life.channel_id, lease_owner="me", store=store)
        assert await store.get_channel(life.channel_id) is None

        await opened(life, spent=300, units=3)
        owner = await claim_scheduled_settlement(
            channel_id=life.channel_id, schedule=ResolvedSettlementSchedule(units=1), store=store
        )
        assert owner is not None
        before = (await life.channel()).scheduled_settlement_lease
        for helper in (
            renew_scheduled_settlement,
            release_scheduled_settlement,
            mark_settlement_complete,
        ):
            await helper(channel_id=life.channel_id, lease_owner="other", store=store)
        assert (await life.channel()).scheduled_settlement_lease == before
        await release_scheduled_settlement(
            channel_id=life.channel_id, lease_owner=owner, store=store
        )
        assert (await life.channel()).scheduled_settlement_lease is None

    async def test_progress_without_a_parseable_timestamp(self, life: Lifecycle) -> None:
        await opened(life, spent=300, created_at="yesterday")
        progress = resolve_settlement_progress(await life.channel())
        assert progress is not None and progress.elapsed_ms is None


# --------------------------------------------------------------------------------------------
# The session method through the engine (Session.test.ts)
# --------------------------------------------------------------------------------------------

URL = "http://api.test/paid"


def make_server(life: Lifecycle, **options: Any) -> Mpp:
    method = tempo_server.session(
        account=PAYEE,
        currency=CURRENCY,
        rpc_url=RPC,
        http_client=life.rpc.client,
        store=life.raw,
        **options,
    )
    return Mpp(methods=[method], realm="api.test", secret_key="secret")


def handler_for(life: Lifecycle, amount: str = "0.0001", **options: Any) -> Any:
    return make_server(life, **options).session(amount=amount, unit_type="request")


def decode_header(value: str) -> dict[str, Any]:
    return json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))


async def pay(handler: Any, payload: Any, method: str = "GET", url: str = URL) -> Any:
    challenge = await challenge_for(handler, Request(method, url))
    return await handler(Request(method, url, headers=authorize(challenge, payload.to_wire())))


class TestSessionMethod:
    async def test_decimal_session_price(self, life: Lifecycle) -> None:
        from decimal import Decimal

        server = make_server(life)
        route = server.session(amount=Decimal("1E+2"), unit_type="request")
        challenge = await challenge_for(route, Request("GET", URL))
        assert challenge.request["amount"] == "100000000"

    async def test_chain_id_comes_from_the_rpc_once(self, life: Lifecycle) -> None:
        handler = handler_for(life)
        reads = len(life.rpc.methods("eth_chainId"))
        await challenge_for(handler, Request("GET", URL))
        challenge = await challenge_for(handler, Request("GET", URL))
        assert challenge.request["amount"] == "100"
        assert challenge.request["methodDetails"] == {
            "chainId": CHAIN_ID,
            "escrowContract": ESCROW_ADDRESS,
            "sessionProtocol": "v2",
        }
        assert len(life.rpc.methods("eth_chainId")) == reads + 1

    @pytest.mark.parametrize("engine_store", [False, True])
    async def test_opens_and_charges_through_the_engine(
        self, life: Lifecycle, engine_store: bool
    ) -> None:
        handler = handler_for(life, chain_id=CHAIN_ID)
        if engine_store:
            # Mpp(store=...) reaches a session method configured without its own store.
            method = tempo_server.session(
                account=PAYEE, currency=CURRENCY, rpc_url=RPC, http_client=life.rpc.client
            )
            server = Mpp(methods=[method], realm="api.test", secret_key="secret", store=life.raw)
            handler = server.session(amount="0.0001", unit_type="request")
        life.rpc.logs = [opened_log(life.descriptor, life.channel_id)]
        result = await pay(handler, life.open_payload(100))
        assert isinstance(result, PaymentVerified), result
        assert (await life.channel()).spent == 100

    async def test_charges_content_sends_the_mppx_receipt_and_refuses_a_replay(
        self, life: Lifecycle
    ) -> None:
        await opened(life, 100, spent=100, units=1)
        handler = handler_for(life)
        challenge = await challenge_for(handler, Request("GET", URL))
        headers = authorize(challenge, life.voucher_payload(200).to_wire())
        result = await handler(Request("GET", URL, headers=headers))
        assert isinstance(result, PaymentVerified) and result.response is None
        assert isinstance(result.receipt, session.SessionPaymentReceipt)
        receipt = decode_header(result.with_receipt(Response(200)).headers["payment-receipt"])
        assert list(receipt) == [
            "method",
            "intent",
            "status",
            "timestamp",
            "reference",
            "challengeId",
            "channelId",
            "acceptedCumulative",
            "spent",
            "units",
        ]
        assert receipt["spent"] == "200" and receipt["acceptedCumulative"] == "200"
        assert receipt["challengeId"] == challenge.id and receipt["reference"] == life.channel_id
        assert receipt["units"] == 2
        assert len(receipt["timestamp"]) == len("2026-01-01T00:00:00.000Z")
        replay = await handler(Request("GET", URL, headers=headers))
        assert isinstance(replay, PaymentRequired) and replay.status == 402
        assert json.loads(replay.challenge.body or b"")["type"].endswith("/delta-too-small")
        assert (await life.channel()).spent == 200

    async def test_answers_management_requests_with_204(self, life: Lifecycle) -> None:
        await opened(life, 100, spent=100, units=1)
        result = await pay(handler_for(life), life.voucher_payload(300), method="POST")
        assert isinstance(result, PaymentVerified) and result.response is not None
        assert result.response.status == 204
        assert decode_header(result.response.headers["payment-receipt"])["acceptedCumulative"] == (
            "300"
        )
        # A management voucher is accepted but nothing is charged.
        channel = await life.channel()
        assert channel.spent == 100 and channel.highest_voucher_amount == 300

    async def test_insufficient_voucher_is_refused(self, life: Lifecycle) -> None:
        await opened(life, 100, spent=100, units=1)
        result = await pay(handler_for(life, amount="0.0002"), life.voucher_payload(200))
        assert isinstance(result, PaymentRequired)
        assert json.loads(result.challenge.body or b"")["type"].endswith("/insufficient-balance")

    async def test_fee_payer_is_advertised(self, life: Lifecycle) -> None:
        server = make_server(life, fee_payer=SPONSOR, fee_token=CURRENCY)
        handler = server.session(amount="0.0001", unit_type="request", suggested_deposit="1")
        challenge = await challenge_for(handler, Request("GET", URL))
        assert challenge.request["methodDetails"]["feePayer"] is True
        assert challenge.request["methodDetails"]["feeToken"] == CURRENCY
        assert challenge.request["suggestedDeposit"] == "1000000"
        no_sponsor = server.session(amount="0.0001", unit_type="request", fee_payer=False)
        challenge = await challenge_for(no_sponsor, Request("GET", URL))
        assert "feePayer" not in challenge.request["methodDetails"]

    async def test_route_fee_payer_account_sponsors(self) -> None:
        # A route's fee-payer account co-signs the open its challenge advertised (mppx
        # resolveCredentialFeePayer), even on a method configured without one.
        life = await Lifecycle().build(fee_payer=True)
        server = make_server(life, chain_id=CHAIN_ID)
        handler = server.session(amount="0.0001", unit_type="request", fee_payer=SPONSOR)
        challenge = await challenge_for(handler, Request("GET", URL))
        assert challenge.request["methodDetails"]["feePayer"] is True
        life.rpc.logs = [opened_log(life.descriptor, life.channel_id)]
        result = await handler(
            Request("GET", URL, headers=authorize(challenge, life.open_payload(100).to_wire()))
        )
        assert isinstance(result, PaymentVerified), result
        assert life.rpc.sent[0].startswith("0x76")
        assert (await life.channel()).spent == 100

    async def test_route_opt_out_refuses_an_earlier_sponsored_reusable_challenge(self) -> None:
        # A reusable challenge issued while the route sponsored fees must not be co-signed once
        # the route sets fee_payer=False (mppx passes feePayer false to resolveCredentialFeePayer).
        life = await Lifecycle().build(fee_payer=True)
        server = make_server(life, chain_id=CHAIN_ID, fee_payer=SPONSOR, reusable_challenges=True)
        sponsored = server.session(amount="0.0001", unit_type="request")
        challenge = await challenge_for(sponsored, Request("GET", URL))
        assert challenge.request["methodDetails"]["feePayer"] is True
        opted_out = server.session(amount="0.0001", unit_type="request", fee_payer=False)
        life.rpc.logs = [opened_log(life.descriptor, life.channel_id)]
        await opted_out(
            Request("GET", URL, headers=authorize(challenge, life.open_payload(100).to_wire()))
        )
        # The sponsor never co-signed: nothing sponsored was broadcast.
        assert not any(tx.startswith("0x76") for tx in life.rpc.sent)

    @pytest.mark.parametrize("reusable", [True, False])
    async def test_reusable_challenge_pays_later_price(
        self, life: Lifecycle, reusable: bool
    ) -> None:
        await opened(life, 100, spent=100, units=1)
        server = make_server(life, reusable_challenges=reusable)
        challenge = await challenge_for(
            server.session(amount="0.0001", unit_type="request"), Request("GET", URL)
        )
        reported: list[dict[str, Any]] = []
        server.on(PAYMENT_SUCCESS, reported.append)
        # The route's price changed since the challenge was issued.
        pricier = server.session(amount="0.0003", unit_type="request")
        result = await pricier(
            Request("GET", URL, headers=authorize(challenge, life.voucher_payload(400).to_wire()))
        )
        if not reusable:
            assert isinstance(result, PaymentRequired)
            return
        assert isinstance(result, PaymentVerified)
        # Charged the route's current price, not the challenge's quote.
        assert (await life.channel()).spent == 400
        # The success event reports the price charged; its Challenge keeps the quote.
        assert [p["request"]["amount"] for p in reported] == ["300"]
        assert [p["challenge"].request["amount"] for p in reported] == ["100"]
        # Still bound to the route: another path is refused.
        other = await pricier(
            Request(
                "GET",
                "http://api.test/other",
                headers=authorize(challenge, life.voucher_payload(700).to_wire()),
            )
        )
        assert isinstance(other, PaymentRequired)

    async def test_scheduled_settlement_through_the_method(
        self, life: Lifecycle, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await opened(life, 100, spent=100, units=1)

        async def settled(*args: Any, **kwargs: Any) -> str:
            await kwargs["on_session_settlement"](
                settlement.SessionSettlementContext(
                    tx_hash="0xdef",
                    channel_id=life.channel_id,
                    trigger="settle",
                    amount=200,
                    delta=200,
                )
            )
            return "0xdef"

        monkeypatch.setattr(settlement, "settle", settled)
        settlements: list[dict[str, Any]] = []
        server = make_server(life, settlement_schedule=SettlementSchedule(units=2))
        server.on("settlement.success", settlements.append)
        handler = server.session(amount="0.0001", unit_type="request")
        result = await pay(handler, life.voucher_payload(200))
        assert isinstance(result, PaymentVerified)
        assert decode_header(result.receipt.to_payment_receipt())["txHash"] == "0xdef"
        assert [(s["trigger"], s["amount"]) for s in settlements] == [("scheduled", 200)]

    async def test_scheduled_settlement_failure_keeps_the_request_served(
        self, life: Lifecycle, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await life.open(100)

        async def down(*args: Any, **kwargs: Any) -> str:
            raise httpx.ConnectError("node down")

        monkeypatch.setattr(chain, "settle_on_chain", down)
        handler = handler_for(life, settlement_schedule=SettlementSchedule(units=1))
        result = await pay(handler, life.voucher_payload(200))
        assert isinstance(result, PaymentVerified), result
        assert result.receipt.to_payment_receipt()
        assert (await life.channel()).spent == 100

    @pytest.mark.parametrize(
        "policy", [{"max_fee_per_gas": 0}, {"max_total_fee": 0}, {"max_gas": 0}]
    )
    async def test_scheduled_fee_refusal_keeps_charged_request_served(
        self, life: Lifecycle, policy: dict[str, int]
    ) -> None:
        await life.open(100)
        broadcasts = len(life.rpc.methods("eth_sendRawTransaction"))
        handler = handler_for(
            life, settlement_schedule=SettlementSchedule(units=1), fee_payer_policy=policy
        )
        result = await pay(handler, life.voucher_payload(200))
        assert isinstance(result, PaymentVerified), result
        channel = await life.channel()
        assert channel.spent == 100
        assert channel.pending_settlement is None
        assert len(life.rpc.methods("eth_sendRawTransaction")) == broadcasts

    async def test_needs_a_recipient(self) -> None:
        method = tempo_server.session(chain_id=CHAIN_ID, rpc_url=RPC, store=MemoryStore())
        handler = Mpp(methods=[method], realm="api.test", secret_key="s").session(
            amount="1", unit_type="request"
        )
        with pytest.raises(ValueError, match="needs a recipient"):
            await handler(Request("GET", URL))

    def test_factory_reads_the_request_body_and_is_exported(self) -> None:
        from mpp.methods.tempo.session import server as session_server

        # A POST is content only when it has a body, so adapters must pass the body through.
        method = tempo_server.session(account=PAYEE, rpc_url=RPC, store=MemoryStore())
        assert method.key == "tempo/session" and method.respond is not None
        assert method.stable_binding is not None and method.needs_request_body
        # Only the session snapshot hint is unbound: it moves with every request's spend.
        request = {"amount": "1", "methodDetails": {"chainId": 1, "sessionSnapshot": {"a": 1}}}
        assert method.stable_binding(request) == {"amount": "1", "methodDetails": {"chainId": 1}}
        assert method.stable_binding({"amount": "1"}) == {"amount": "1"}
        handler = Mpp(methods=[method], realm="api.test", secret_key="s").session(
            amount="1", unit_type="request"
        )
        assert handler.needs_request_body
        assert callable(session_server.charge) and callable(session_server.supervise_closes)

    def test_fee_payer_true_needs_an_account(self) -> None:
        with pytest.raises(ValueError, match="requires an account"):
            tempo_server.session(
                fee_payer=True, chain_id=CHAIN_ID, rpc_url=RPC, store=MemoryStore()
            )
        method = tempo_server.session(account=PAYEE, fee_payer=True, store=MemoryStore())
        assert method.key == "tempo/session"

    def test_warns_once_without_a_store(
        self, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(session, "_warned_fallback_store", False)
        with caplog.at_level(logging.WARNING, logger=session.__name__):
            # The fallback is created on first use, after Mpp(store=...) could supply one.
            tempo_server.session(account=PAYEE)
            assert not caplog.records
            session._fallback_store()  # pyright: ignore[reportPrivateUsage]
            session._fallback_store()  # pyright: ignore[reportPrivateUsage]
        assert [r.message.count("in-memory store") for r in caplog.records] == [1]

    def test_receipt_without_session_fields(self) -> None:
        receipt = session.SessionPaymentReceipt(
            status="success", timestamp=datetime.now(UTC), reference="ref", method="tempo"
        )
        assert receipt.to_payment_receipt()

    async def test_mcp_tool_calls_are_charged_and_a_replayed_voucher_rejected(
        self, life: Lifecycle
    ) -> None:
        # An MCP tool call is a billable content request (mppx's MCP transports set hasBody).
        from mpp.extensions.mcp import MCPCredential, verify_or_challenge
        from mpp.extensions.mcp.errors import PaymentVerificationError

        handler = handler_for(life, chain_id=CHAIN_ID)

        async def call(payload: Any) -> Any:
            challenges = await verify_or_challenge(handler, tool="search")
            assert isinstance(challenges, list)
            [challenge] = challenges
            credential = MCPCredential(
                challenge=challenge, payload=payload.to_wire(), source=SOURCE
            )
            return await verify_or_challenge(handler, tool="search", meta=credential.to_meta())

        life.rpc.logs = [opened_log(life.descriptor, life.channel_id)]
        assert isinstance(await call(life.open_payload(100)), tuple)
        for amount in (200, 300):
            assert isinstance(await call(life.voucher_payload(amount)), tuple)
            assert (await life.channel()).spent == amount
        assert (await life.channel()).units == 3
        with pytest.raises(PaymentVerificationError):
            await call(life.voucher_payload(300))
        assert (await life.channel()).spent == 300


class TestEngineHooks:
    def test_server_method_checks_its_hooks(self) -> None:
        from mpp.methods.tempo.session._protocol import definition
        from mpp.server.method import ServerMethod

        async def verify(context: Any) -> Any:
            raise AssertionError

        with pytest.raises(ValueError, match="respond must be callable"):
            ServerMethod(method=definition, broadcast=verify, respond="204")  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="stable_binding must be callable"):
            ServerMethod(method=definition, broadcast=verify, stable_binding={})  # type: ignore[arg-type]

    def test_stable_binding_compares_scope_and_bound_fields(self) -> None:
        from mpp.server.verify import _requests_match

        def binding(request: Any) -> dict[str, Any]:
            return {"recipient": request["recipient"]}

        echoed = {"_mppx_scope": "/paid", "recipient": "a", "amount": "1"}
        assert _requests_match(echoed, {**echoed, "amount": "2"}, binding)
        assert not _requests_match(echoed, {**echoed, "_mppx_scope": "/other"}, binding)
        assert not _requests_match(echoed, {"_mppx_scope": "/paid"}, binding)
        assert not _requests_match(echoed, {**echoed, "amount": "2"}, None)

    def test_padded_split_amounts_match_canonical_ones(self) -> None:
        from mpp.server.verify import _requests_match

        def request(amount: str) -> dict[str, Any]:
            return {
                "amount": "10",
                "methodDetails": {"splits": [{"amount": amount, "recipient": "a"}]},
            }

        assert _requests_match(request("01"), request("1"), None)
        assert not _requests_match(request("01"), request("2"), None)


# --------------------------------------------------------------------------------------------
# Channel store edges
# --------------------------------------------------------------------------------------------


class DictStore:
    """A store without update: updates are serialized in this process only."""

    __slots__ = ("data",)

    def __init__(self) -> None:
        self.data: dict[str, Any] = {}

    async def get(self, key: str) -> Any | None:
        return self.data.get(key)

    async def put(self, key: str, value: Any, *, ttl_ms: float | None = None) -> None:
        self.data[key] = value

    async def delete(self, key: str) -> None:
        self.data.pop(key, None)


class BytesAtomicStore(DictStore):
    """An atomic store that keeps values as bytes."""

    async def update(self, key: str, fn: Any) -> Any:
        change = fn(self.data.get(key))
        self._check(change)
        if change.op == "set" and change.value is not None:
            value = change.value
            self.data[key] = value.encode() if isinstance(value, str) else value
        elif change.op != "noop":
            self.data.pop(key, None)
        return change.result

    def _check(self, change: Any) -> None:
        pass


class RefusingAtomicStore(BytesAtomicStore):
    """A store whose update is refused, like Redis denying EVAL."""

    __slots__ = ("attempts",)

    def __init__(self) -> None:
        super().__init__()
        self.attempts = 0

    async def update(self, key: str, fn: Any) -> Any:
        self.attempts += 1
        raise NotImplementedError("EVAL denied")


class WriteRefusingAtomicStore(BytesAtomicStore):
    """A store whose update refuses only writes."""

    def _check(self, change: Any) -> None:
        if change.op == "set":
            raise NotImplementedError("SET denied")


class DeleteRefusingAtomicStore(BytesAtomicStore):
    """A store that writes but refuses deletes, like a Redis ACL that denies DEL."""

    def _check(self, change: Any) -> None:
        if change.op == "delete":
            raise NotImplementedError("DEL denied")


class TestChannelStore:
    async def test_charges_and_credits_need_an_atomic_store(self, life: Lifecycle) -> None:
        raw = DictStore()
        channel_store = from_store(raw)  # type: ignore[arg-type]
        life.store = channel_store
        await life.open(300)
        with pytest.raises(RuntimeError, match="session charges require an atomic store"):
            await charge(raw, life.channel_id, 100)
        with pytest.raises(RuntimeError, match="session credits require an atomic store"):
            await credit(raw, life.channel_id, 100, idempotency_key="refund-1")
        assert (await life.channel()).spent == 0

    async def test_non_atomic_store_sets_and_deletes(self, life: Lifecycle) -> None:
        raw = DictStore()
        # A store that cannot be weakly referenced still gets one adapter, so its per-key
        # locks serialize every update made through from_store.
        channel_store = from_store(raw)  # type: ignore[arg-type]
        assert channel_store is from_store(raw)  # type: ignore[arg-type]
        assert from_store(DictStore()) is not channel_store  # type: ignore[arg-type]
        assert channel_store.store is raw and not channel_store.atomic
        life.store = channel_store
        await life.open(300)
        assert (await life.channel()).highest_voucher_amount == 300
        for store in (channel_store, from_store(MemoryStore())):
            with pytest.raises(ValueError, match="needs a value"):
                await store.update_channel_result(
                    life.channel_id, lambda c: store_module.StoreChange("set", None)
                )
        deleted = await channel_store.update_channel_result(
            life.channel_id, lambda c: store_module.StoreChange("delete", "gone")
        )
        assert deleted == "gone" and raw.data == {}

    async def test_apply_change_on_a_custom_channel_store(self, life: Lifecycle) -> None:
        await life.open(300)

        class Wrapped:
            """A channel store that is not the pympp adapter."""

            async def get_channel(self, channel_id: str) -> ChannelState | None:
                return await life.store.get_channel(channel_id)

            async def update_channel(self, channel_id: str, fn: Any) -> ChannelState | None:
                return await life.store.update_channel(channel_id, fn)

        result = await store_module._apply_change(
            Wrapped(), life.channel_id, lambda c: store_module.StoreChange("delete", 7)
        )
        assert result == 7 and await life.store.get_channel(life.channel_id) is None
        with pytest.raises(ChannelNotFoundError):
            await store_module.deduct_from_channel(
                Wrapped(), life.channel_id, 1, idempotency_key="k"
            )
        # Session charges report a missing channel as closed.
        with pytest.raises(ChannelClosedError, match="not found"):
            await settlement.charge_session_channel(
                Wrapped(), life.channel_id, 1, idempotency_key="k"
            )

    async def test_state_codec_rejects_malformed_records(self, life: Lifecycle) -> None:
        await life.open(300)
        channel = await life.channel()
        record = store_module.channel_state_to_json(channel)
        assert store_module.channel_state_from_json(record) == channel
        bare = replace(
            channel,
            backend=None,
            descriptor=None,
            expiring_nonce_hash=None,
            operator=None,
            salt=None,
            on_chain_verified_at=None,
        )
        assert (
            store_module.channel_state_from_json(store_module.channel_state_to_json(bare)) == bare
        )
        assert store_module.channel_state_from_json({**record, "deposit": 5.0}).deposit == 5
        markers = {"charge:k": {"amount": "1", "expiresAt": "1", "outcome": "lost"}}
        for broken in (
            {**record, "deposit": True},
            {**record, "deposit": 1.5},
            {**record, "deposit": None},
            {**record, "backend": "magic"},
            {**record, "highestVoucher": "0x"},
            {**record, "idempotencyMarkers": markers},
        ):
            with pytest.raises((ValueError, TypeError)):
                store_module.channel_state_from_json(broken)

    def test_settleable_voucher_prefers_the_largest_within_spent(self) -> None:
        state = bare_channel(
            settled_on_chain=100,
            spent=500,
            retained_vouchers=(
                RetainedVoucher(100, "0x01"),
                RetainedVoucher(400, "0x04"),
                RetainedVoucher(300, "0x03"),
                RetainedVoucher(600, "0x06"),
            ),
        )
        voucher = resolve_settleable_voucher(state)
        assert voucher is not None
        assert (voucher.cumulative_amount, voucher.signature) == (400, "0x04")

    def test_close_helpers_on_missing_or_finalized_channels(self) -> None:
        assert (
            store_module.finalize_closed_channel_state(
                capture_amount=1,
                channel_id=CHANNEL_ID,
                cumulative_amount=1,
                current=None,
                signature="0x",
            )
            is None
        )
        mark = store_module.mark_pending_close
        options: dict[str, Any] = {
            "close_requested_at": 1,
            "cumulative_amount": 1,
            "on_chain_deposit": 1_000,
            "on_chain_settled": 0,
        }
        assert mark(current=None, **options).state is None
        with pytest.raises(ChannelClosedError, match="already finalized"):
            mark(current=bare_channel(finalized=True), **options)

    def test_released_store_and_adapter_are_collected(self) -> None:
        raw = MemoryStore()
        adapter = from_store(raw)
        assert from_store(raw) is adapter
        ref = weakref.ref(raw)
        del raw, adapter
        gc.collect()
        assert ref() is None


class TestAtomicUpdateRefused:
    async def test_open_fails_before_broadcast(self, life: Lifecycle) -> None:
        raw = RefusingAtomicStore()
        channel_store = StoreChannelStore(raw)
        assert channel_store.atomic
        life.store = channel_store
        with pytest.raises(NotImplementedError, match="refused an atomic update"):
            await life.open(300)
        # Nothing was broadcast and nothing was stored: the payer's deposit never moved.
        assert not life.rpc.sent
        assert raw.attempts == 1 and not raw.data
        assert channel_store.atomic

    async def test_top_up_fails_before_broadcast(self, life: Lifecycle) -> None:
        await life.open(300)
        sent = len(life.rpc.sent)
        raw = RefusingAtomicStore()
        raw.data.update(life.raw._data)  # pyright: ignore[reportPrivateUsage]
        payload = await life.top_up_payload(500)
        with pytest.raises(NotImplementedError, match="refused an atomic update"):
            await life.accept(payload, store=StoreChannelStore(raw))
        assert len(life.rpc.sent) == sent

    async def test_updates_raise_instead_of_dropping_atomicity(self, life: Lifecycle) -> None:
        await life.open(300)
        raw = RefusingAtomicStore()
        raw.data.update(life.raw._data)  # pyright: ignore[reportPrivateUsage]
        channel_store = StoreChannelStore(raw)
        for _ in range(2):
            with pytest.raises(NotImplementedError, match="refused an atomic update"):
                await channel_store.update_channel(
                    life.channel_id, lambda c: replace(c, spent=10) if c else c
                )
        assert raw.attempts == 2 and channel_store.atomic
        assert (await channel_store.get_channel(life.channel_id)).spent == 0  # type: ignore[union-attr]

    async def test_probe_exercises_the_write_a_channel_update_makes(self, life: Lifecycle) -> None:
        # An update that only reads or deletes succeeds, a write fails.
        raw = WriteRefusingAtomicStore()
        life.store = StoreChannelStore(raw)
        with pytest.raises(NotImplementedError, match="refused an atomic update"):
            await life.open(300)
        assert not life.rpc.sent and not raw.data

    async def test_probe_runs_once_and_changes_nothing(self, life: Lifecycle) -> None:
        await life.open(300)
        before = dict(life.raw._data)  # pyright: ignore[reportPrivateUsage]
        await check_atomic_update(life.store, life.channel_id)
        await check_atomic_update(life.store, "0x" + "ab" * 32)
        assert life.raw._data == before  # pyright: ignore[reportPrivateUsage]

    async def test_probe_on_bytes_stores(self) -> None:
        raw = BytesAtomicStore()
        channel_store = StoreChannelStore(raw)
        await channel_store.check_atomic_update("0x" + "ab" * 32)
        assert not raw.data
        # Concurrent probes on one adapter never refuse.
        await asyncio.gather(
            *(channel_store.check_atomic_update("0x" + "ab" * 32) for _ in range(20))
        )
        assert not raw.data
        # An earlier probe on this adapter wrote its key, then was interrupted.
        leftover = StoreChannelStore(raw)
        raw.data[leftover._cas_probe_key] = b"1"  # pyright: ignore[reportPrivateUsage]
        await leftover.check_atomic_update("0x" + "ab" * 32)
        assert not raw.data

    async def test_failed_cleanup_leaves_one_key_per_adapter(self) -> None:
        raw = DeleteRefusingAtomicStore()
        for _ in range(3):
            await StoreChannelStore(raw).check_atomic_update("0x" + "ab" * 32)
        assert len(raw.data) == 3
        assert all(key.startswith("mpp:session:cas-probe:") for key in raw.data)


async def test_sponsored_top_ups_stop_before_broadcast_after_allowance(life: Lifecycle):
    from mpp.methods.tempo.session.server import SessionSponsorshipLimit

    await life.open(100)
    limit = SessionSponsorshipLimit(per_payer=1)
    for index, additional in enumerate([500, 501]):
        payload = await life.top_up_payload(additional)
        transaction = await chain.build_top_up_transaction(
            PAYER,
            life.descriptor,
            additional,
            rpc_url=RPC,
            fee_payer=True,
            client=life.rpc.client,
        )
        payload = payload.model_copy(update={"transaction": transaction})
        context = life.context(payload, fee_payer=SPONSOR, top_up_sponsorship_limit=limit)
        if index == 0:
            life.rpc.logs = [
                top_up_log(life.descriptor, life.channel_id, additional, DEPOSIT + additional)
            ]
            life.rpc.states[life.channel_id] = (0, DEPOSIT + additional, 0)
            await verification.broadcast_credential_payload(context)
            assert (await life.channel()).spent == 0
            # A retry of this exact signed transaction retains its original budget slot.
            await verification.broadcast_credential_payload(context)
        else:
            sent = list(life.rpc.sent)
            before = await life.channel()
            daily_sends: list[str] = []
            token = chain.sponsored_sends.set(daily_sends)
            try:
                with pytest.raises(VerificationFailedError, match="allowance"):
                    await verification.broadcast_credential_payload(context)
            finally:
                chain.sponsored_sends.reset(token)
            assert daily_sends == []
            assert life.rpc.sent == sent
            assert await life.channel() == before


@pytest.mark.parametrize("failure", ["wrong_sender", "simulation"])
async def test_invalid_top_up_does_not_consume_sponsorship(life: Lifecycle, monkeypatch, failure):
    from mpp.methods.tempo.session.server import SessionSponsorshipLimit

    await life.open(100)
    budget_store = MemoryStore()
    limit = SessionSponsorshipLimit(per_payer=1, store=budget_store)
    payload = await life.top_up_payload(500)
    transaction = await chain.build_top_up_transaction(
        PAYEE if failure == "wrong_sender" else PAYER,
        life.descriptor,
        500,
        rpc_url=RPC,
        fee_payer=True,
        client=life.rpc.client,
    )
    payload = payload.model_copy(update={"transaction": transaction})
    context = life.context(payload, fee_payer=SPONSOR, top_up_sponsorship_limit=limit)
    if failure == "simulation":

        async def fail_simulation(*args, **kwargs):
            raise VerificationFailedError("preflight simulation reverted")

        monkeypatch.setattr(chain, "_simulate_call", fail_simulation)
    sent = list(life.rpc.sent)
    with pytest.raises(VerificationFailedError, match="channel payer|simulation reverted"):
        await verification.broadcast_credential_payload(context)
    assert life.rpc.sent == sent
    assert not budget_store._data


@pytest.mark.parametrize("failure", ["rpc_error", "transport_error"])
async def test_sponsored_simulation_reserves_before_exposure(life: Lifecycle, failure):
    from mpp.methods.tempo.session.server import SessionSponsorshipLimit
    from tests.test_session_chain import RpcError

    await life.open(100)
    budget = MemoryStore()
    limit = SessionSponsorshipLimit(per_payer=1, store=budget)
    exposed = []

    def simulate(params):
        if params[0].get("feePayerSignature"):
            assert budget._data
            exposed.append(params[0])
            if failure == "transport_error":
                raise httpx.ReadError("response lost")
            raise RpcError("execution reverted")
        return life.rpc._call(params)

    life.rpc.overrides["eth_call"] = simulate
    for additional in [500, 501]:
        payload = await life.top_up_payload(additional)
        transaction = await chain.build_top_up_transaction(
            PAYER,
            life.descriptor,
            additional,
            rpc_url=RPC,
            fee_payer=True,
            client=life.rpc.client,
        )
        payload = payload.model_copy(update={"transaction": transaction})
        context = life.context(
            payload,
            fee_payer=SPONSOR,
            top_up_sponsorship_limit=limit,
            fee_payer_policy={"max_gas": 145_000},
        )
        sends = []
        token = chain.sponsored_sends.set(sends)
        try:
            with pytest.raises((VerificationFailedError, httpx.ReadError)):
                await verification.broadcast_credential_payload(context)
        finally:
            chain.sponsored_sends.reset(token)
        assert bool(sends) is (additional == 500)
        assert len(exposed) == 1
        assert not life.rpc.sent[1:]
    assert int(exposed[0]["gas"], 16) == 145_000


@pytest.mark.parametrize(
    ("method", "headers"),
    [
        ("POST", {}),
        ("POST", {"content-length": "0"}),
        ("HEAD", {}),
    ],
)
async def test_sponsored_open_rejects_non_content_requests(
    method: str, headers: dict[str, str]
) -> None:
    from mpp.methods.tempo.session.server import SessionSponsorshipLimit

    life = await Lifecycle().build(fee_payer=True)
    budget = MemoryStore()
    server = make_server(
        life,
        chain_id=CHAIN_ID,
        fee_payer=SPONSOR,
        top_up_sponsorship_limit=SessionSponsorshipLimit(store=budget),
    )
    handler = server.session(amount="0.0001", unit_type="request")
    challenge = await challenge_for(handler, Request(method, URL, headers=headers))
    life.rpc.logs = [opened_log(life.descriptor, life.channel_id)]
    result = await handler(
        Request(
            method,
            URL,
            headers={**headers, **authorize(challenge, life.open_payload(100).to_wire())},
        )
    )
    assert isinstance(result, PaymentRequired) and result.status == 402
    assert "content request" in json.loads(result.challenge.body or b"")["detail"]
    assert not life.rpc.sent
    assert not life.rpc.methods("eth_call")
    assert not budget._data
    assert await life.store.get_channel(life.channel_id) is None


async def test_sponsored_open_accepts_content_post_and_unsponsored_allows_bare_post() -> None:
    from mpp.methods.tempo.session.server import SessionSponsorshipLimit

    sponsored = await Lifecycle().build(fee_payer=True)
    budget = MemoryStore()
    server = make_server(
        sponsored,
        chain_id=CHAIN_ID,
        fee_payer=SPONSOR,
        top_up_sponsorship_limit=SessionSponsorshipLimit(store=budget),
    )
    handler = server.session(amount="0.0001", unit_type="request")
    challenge = await challenge_for(handler, Request("POST", URL, body=b"{}"))
    sponsored.rpc.logs = [opened_log(sponsored.descriptor, sponsored.channel_id)]
    result = await handler(
        Request(
            "POST",
            URL,
            headers=authorize(challenge, sponsored.open_payload(100).to_wire()),
            body=b"{}",
        )
    )
    assert isinstance(result, PaymentVerified), result
    assert result.response is None
    assert (await sponsored.channel()).spent == 100
    assert budget._data

    unsponsored = await Lifecycle().build(fee_payer=False)
    plain_handler = make_server(unsponsored, chain_id=CHAIN_ID).session(
        amount="0.0001", unit_type="request"
    )
    plain_challenge = await challenge_for(plain_handler, Request("POST", URL))
    unsponsored.rpc.logs = [opened_log(unsponsored.descriptor, unsponsored.channel_id)]
    plain_result = await plain_handler(
        Request(
            "POST", URL, headers=authorize(plain_challenge, unsponsored.open_payload(100).to_wire())
        )
    )
    assert isinstance(plain_result, PaymentVerified), plain_result
    assert plain_result.response is not None and plain_result.response.status == 204
    assert (await unsponsored.channel()).spent == 0


async def test_sponsored_opens_stop_before_broadcast_after_allowance() -> None:
    from mpp.methods.tempo.session.server import SessionSponsorshipLimit

    budget = MemoryStore()
    limit = SessionSponsorshipLimit(per_payer=1, store=budget)
    first = await Lifecycle().build(salt="0x" + "11" * 32, fee_payer=True)
    second = await Lifecycle().build(salt="0x" + "22" * 32, fee_payer=True)
    first.rpc.logs = [opened_log(first.descriptor, first.channel_id)]
    first_handler = make_server(
        first, chain_id=CHAIN_ID, fee_payer=SPONSOR, top_up_sponsorship_limit=limit
    ).session(amount="0.0001", unit_type="request")
    first_challenge = await challenge_for(first_handler, Request("GET", URL))
    opened_first = await first_handler(
        Request("GET", URL, headers=authorize(first_challenge, first.open_payload(100).to_wire()))
    )
    assert isinstance(opened_first, PaymentVerified), opened_first
    assert (await first.channel()).spent == 100

    # Retrying the same signed open transaction reuses its original reservation.
    first.rpc.logs = [opened_log(first.descriptor, first.channel_id)]
    await verification.broadcast_credential_payload(
        first.context(first.open_payload(100), fee_payer=SPONSOR, top_up_sponsorship_limit=limit)
    )

    # A second distinct open from the same payer stops before sponsor exposure or broadcast.
    second.rpc.logs = [opened_log(second.descriptor, second.channel_id)]
    second_handler = make_server(
        second, chain_id=CHAIN_ID, fee_payer=SPONSOR, top_up_sponsorship_limit=limit
    ).session(amount="0.0001", unit_type="request")
    second_challenge = await challenge_for(second_handler, Request("GET", URL))
    sends: list[str] = []
    token = chain.sponsored_sends.set(sends)
    try:
        rejected = await second_handler(
            Request(
                "GET",
                URL,
                headers=authorize(second_challenge, second.open_payload(100).to_wire()),
            )
        )
    finally:
        chain.sponsored_sends.reset(token)
    assert isinstance(rejected, PaymentRequired) and rejected.status == 402
    assert "allowance" in json.loads(rejected.challenge.body or b"")["detail"]
    assert sends == []
    assert not second.rpc.sent
    assert await second.store.get_channel(second.channel_id) is None


def _with_key_authorization(raw: str) -> str:
    """Re-sign a 0x78 envelope's transaction with an inline key authorization."""
    from pytempo.keychain import KeyAuthorization  # pyright: ignore[reportMissingTypeStubs]

    from mpp.methods.tempo import _fee_payer
    from mpp.methods.tempo.fee_payer_envelope import encode_fee_payer_envelope

    decoded, *_ = _fee_payer.decode_sponsored_envelope(raw)
    authorization = KeyAuthorization(key_id=PAYEE.address, chain_id=CHAIN_ID)
    tx = _fee_payer.envelope_transaction(
        decoded, key_authorization=authorization.sign(PAYER.private_key)
    )
    return "0x" + encode_fee_payer_envelope(tx.sign(PAYER.private_key)).hex()


@pytest.mark.parametrize("key_authorization", [False, True])
@pytest.mark.parametrize("override", [None, 7])
async def test_sponsored_session_reservations_book_the_fee_budget_of_the_transaction(
    key_authorization: bool, override: int | None
) -> None:
    from mpp.methods.tempo.fee_payer_policy import get_policy
    from mpp.methods.tempo.session.server import SessionSponsorshipLimit

    overrides = {} if override is None else {"max_total_fee": override * 10**16}
    expected = get_policy(
        CHAIN_ID, overrides, has_key_authorization=key_authorization
    ).max_total_fee
    budget = MemoryStore()
    sponsored: dict[str, Any] = {
        "fee_payer": SPONSOR,
        "fee_payer_policy": overrides or None,
        "top_up_sponsorship_limit": SessionSponsorshipLimit(store=budget),
    }
    life = await Lifecycle().build(fee_payer=True)
    if key_authorization:
        life.transaction = _with_key_authorization(life.transaction)
        nonce_hash = chain.expiring_nonce_hash(life.transaction, PAYER.address, fee_payer=True)
        life.descriptor = replace(life.descriptor, expiring_nonce_hash=nonce_hash)
        life.channel_id = compute_channel_id(
            life.descriptor, chain_id=CHAIN_ID, escrow=ESCROW_ADDRESS
        )
    await life.open(100, **sponsored)

    additional = 500
    payload = await life.top_up_payload(additional)
    transaction = await chain.build_top_up_transaction(
        PAYER, life.descriptor, additional, rpc_url=RPC, fee_payer=True, client=life.rpc.client
    )
    if key_authorization:
        transaction = _with_key_authorization(transaction)
    life.rpc.logs = [top_up_log(life.descriptor, life.channel_id, additional, DEPOSIT + additional)]
    life.rpc.states[life.channel_id] = (0, DEPOSIT + additional, 0)
    await life.accept(payload.model_copy(update={"transaction": transaction}), **sponsored)

    usages = [json.loads(value) for value in budget._data.values()]
    fees = [entry["fee"] for usage in usages for entry in usage["entries"]]
    assert fees == [expected, expected]


async def test_sponsored_open_reserves_before_signed_simulation_exposure() -> None:
    from mpp.methods.tempo.session.server import SessionSponsorshipLimit
    from tests.test_session_chain import RpcError

    budget = MemoryStore()
    limit = SessionSponsorshipLimit(per_payer=1, store=budget)
    exposed: list[dict[str, Any]] = []

    # A sender-only simulation failure does not consume sponsorship allowance.
    sender_fail = await Lifecycle().build(salt="0x" + "31" * 32, fee_payer=True)

    def fail_sender_sim(params: Any) -> Any:
        if params[0].get("calls"):
            raise RpcError("execution reverted")
        return sender_fail.rpc._call(params)

    sender_fail.rpc.overrides["eth_call"] = fail_sender_sim
    with pytest.raises(VerificationFailedError):
        await verification.broadcast_credential_payload(
            sender_fail.context(
                sender_fail.open_payload(100), fee_payer=SPONSOR, top_up_sponsorship_limit=limit
            )
        )
    assert not budget._data

    # Once the signed simulation exposes a sponsor signature, the allowance slot is retained.
    for index, salt in enumerate(["0x" + "32" * 32, "0x" + "33" * 32]):
        life = await Lifecycle().build(salt=salt, fee_payer=True)

        def simulate(params: Any, rpc: Any = life.rpc) -> Any:
            if params[0].get("feePayerSignature"):
                assert budget._data
                exposed.append(params[0])
                raise RpcError("execution reverted")
            return rpc._call(params)

        life.rpc.overrides["eth_call"] = simulate
        sends: list[str] = []
        token = chain.sponsored_sends.set(sends)
        try:
            with pytest.raises(VerificationFailedError):
                await verification.broadcast_credential_payload(
                    life.context(
                        life.open_payload(100), fee_payer=SPONSOR, top_up_sponsorship_limit=limit
                    )
                )
        finally:
            chain.sponsored_sends.reset(token)
        assert bool(sends) is (index == 0)
        assert len(exposed) == 1
        assert not life.rpc.sent


async def test_zero_capture_close_falls_back_when_exhausted_while_spent_stays_sponsored() -> None:
    from mpp.methods.tempo.session.server import SessionSponsorshipLimit
    from tests.test_session_chain import sent_call

    budget = MemoryStore()
    limit = SessionSponsorshipLimit(per_payer=1, store=budget)

    first = await Lifecycle().build(salt="0x" + "41" * 32)
    await opened(first, 100, spent=0, units=0)
    first.rpc.logs = [closed_log(first.descriptor, first.channel_id, 0, DEPOSIT)]
    receipt = await verification.broadcast_credential_payload(
        first.context(first.close_payload(0), fee_payer=SPONSOR, top_up_sponsorship_limit=limit)
    )
    assert receipt.tx_hash is not None
    assert (await first.channel()).finalized
    assert sent_call(first.rpc, -1)[3] is True
    budget_snapshot = dict(budget._data)

    # A second zero-capture close after allowance exhaustion falls back to an unsponsored close
    # paid by the payee account instead of rejecting the close.
    second = await Lifecycle().build(salt="0x" + "42" * 32)
    await opened(second, 100, spent=0, units=0)
    second.rpc.logs = [closed_log(second.descriptor, second.channel_id, 0, DEPOSIT)]
    fallback_receipt = await verification.broadcast_credential_payload(
        second.context(second.close_payload(0), fee_payer=SPONSOR, top_up_sponsorship_limit=limit)
    )
    assert fallback_receipt.tx_hash is not None
    assert (await second.channel()).finalized
    assert sent_call(second.rpc, -1)[3] is False
    assert dict(budget._data) == budget_snapshot

    # A close settling positive spend remains co-sponsored when the zero-capture allowance is full.
    paid = await Lifecycle().build(salt="0x" + "43" * 32)
    await opened(paid, 100, spent=100, units=1)
    paid.rpc.logs = [closed_log(paid.descriptor, paid.channel_id, 100, DEPOSIT - 100)]
    paid_receipt = await verification.broadcast_credential_payload(
        paid.context(paid.close_payload(100), fee_payer=SPONSOR, top_up_sponsorship_limit=limit)
    )
    assert paid_receipt.tx_hash is not None
    assert (await paid.channel()).finalized
    assert sent_call(paid.rpc, -1)[3] is True


async def test_sponsored_open_requires_an_atomic_budget_store() -> None:
    from mpp.methods.tempo.session.server._store import ChannelStore

    class PlainChannelStore(ChannelStore):
        async def get_channel(self, channel_id: str) -> Any:
            return None

        async def update_channel(self, channel_id: str, fn: Any) -> Any:
            return fn(None)

    life = await Lifecycle().build(fee_payer=True)
    context = life.context(life.open_payload(100), fee_payer=SPONSOR, store=PlainChannelStore())
    with pytest.raises(VerificationFailedError, match="shared atomic store"):
        await verification.broadcast_credential_payload(context)


async def test_reverted_zero_capture_close_falls_back_for_distinct_tx_and_reuses_identical_tx(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mpp.methods.tempo.session.server import SessionSponsorshipLimit
    from tests.test_session_chain import sent_call

    now = [1_800_000_000]
    monkeypatch.setattr(verification.time, "time", lambda: now[0])

    # Distinct signed close after a mined revert sees the exhausted allowance and falls back
    # to an unsponsored close instead of consuming another sponsor slot.
    budget = MemoryStore()
    limit = SessionSponsorshipLimit(per_payer=1, store=budget)
    life = await Lifecycle().build(salt="0x" + "44" * 32)
    await opened(life, 100, spent=0, units=0)
    sent_before = len(life.rpc.sent)
    life.rpc.overrides["eth_getTransactionReceipt"] = lambda params: {
        "status": "0x0",
        "transactionHash": params[0],
        "logs": [],
    }
    with pytest.raises(VerificationFailedError, match="reverted"):
        await verification.broadcast_credential_payload(
            life.context(life.close_payload(0), fee_payer=SPONSOR, top_up_sponsorship_limit=limit)
        )
    assert len(life.rpc.sent) == sent_before + 1
    assert sent_call(life.rpc, -1)[3] is True
    assert (await life.channel()).close_requested_at == 0

    # Advancing the clock changes valid_before, producing a distinct signed close transaction.
    now[0] += 1
    life.rpc.overrides.pop("eth_getTransactionReceipt", None)
    life.rpc.logs = [closed_log(life.descriptor, life.channel_id, 0, DEPOSIT)]
    fallback_receipt = await verification.broadcast_credential_payload(
        life.context(life.close_payload(0), fee_payer=SPONSOR, top_up_sponsorship_limit=limit)
    )
    assert fallback_receipt.tx_hash is not None
    assert (await life.channel()).finalized
    assert len(life.rpc.sent) == sent_before + 2
    assert sent_call(life.rpc, -1)[3] is False

    # Rebroadcasting the exact same signed close transaction reuses its existing reservation.
    same_tx_budget = MemoryStore()
    same_tx_limit = SessionSponsorshipLimit(per_payer=1, store=same_tx_budget)
    retry = await Lifecycle().build(salt="0x" + "45" * 32)
    await opened(retry, 100, spent=0, units=0)
    retry_before = len(retry.rpc.sent)
    retry.rpc.overrides["eth_getTransactionReceipt"] = lambda params: {
        "status": "0x0",
        "transactionHash": params[0],
        "logs": [],
    }
    with pytest.raises(VerificationFailedError, match="reverted"):
        await verification.broadcast_credential_payload(
            retry.context(
                retry.close_payload(0), fee_payer=SPONSOR, top_up_sponsorship_limit=same_tx_limit
            )
        )
    assert len(retry.rpc.sent) == retry_before + 1
    assert sent_call(retry.rpc, -1)[3] is True
    retry.rpc.overrides.pop("eth_getTransactionReceipt", None)
    retry.rpc.logs = [closed_log(retry.descriptor, retry.channel_id, 0, DEPOSIT)]
    receipt = await verification.broadcast_credential_payload(
        retry.context(
            retry.close_payload(0), fee_payer=SPONSOR, top_up_sponsorship_limit=same_tx_limit
        )
    )
    assert receipt.tx_hash is not None
    assert len(retry.rpc.sent) == retry_before + 2
    assert sent_call(retry.rpc, -1)[3] is True
    assert retry.rpc.sent[-2] == retry.rpc.sent[-1]
    assert (await retry.channel()).finalized


async def test_same_account_zero_capture_close_skips_sponsorship_quota() -> None:
    from mpp.methods.tempo.session.server import SessionSponsorshipLimit
    from tests.test_session_chain import sent_call

    budget = MemoryStore()
    limit = SessionSponsorshipLimit(per_payer=1, max_transactions=1, store=budget)

    # Same-account fee_payer=PAYEE (equivalent to fee_payer=True) sends unsponsored closes
    # and never consumes lifecycle sponsorship quota.
    first = await Lifecycle().build(salt="0x" + "46" * 32)
    await opened(first, 100, spent=0, units=0)
    first.rpc.logs = [closed_log(first.descriptor, first.channel_id, 0, DEPOSIT)]
    receipt = await verification.broadcast_credential_payload(
        first.context(first.close_payload(0), fee_payer=PAYEE, top_up_sponsorship_limit=limit)
    )
    assert receipt.tx_hash is not None
    assert (await first.channel()).finalized
    assert sent_call(first.rpc, -1)[3] is False
    assert not budget._data

    # Even after PAYEE's lifecycle allowance is exhausted by a sponsored open, a same-account
    # zero-capture close still succeeds unsponsored without touching the quota.
    opened_life = await Lifecycle().build(salt="0x" + "47" * 32, fee_payer=True)
    opened_life.rpc.logs = [opened_log(opened_life.descriptor, opened_life.channel_id)]
    await verification.broadcast_credential_payload(
        opened_life.context(
            opened_life.open_payload(100), fee_payer=PAYEE, top_up_sponsorship_limit=limit
        )
    )
    budget_snapshot = dict(budget._data)
    assert budget_snapshot

    second = await Lifecycle().build(salt="0x" + "48" * 32)
    await opened(second, 100, spent=0, units=0)
    second.rpc.logs = [closed_log(second.descriptor, second.channel_id, 0, DEPOSIT)]
    second_receipt = await verification.broadcast_credential_payload(
        second.context(second.close_payload(0), fee_payer=PAYEE, top_up_sponsorship_limit=limit)
    )
    assert second_receipt.tx_hash is not None
    assert (await second.channel()).finalized
    assert sent_call(second.rpc, -1)[3] is False
    assert dict(budget._data) == budget_snapshot


async def test_zero_capture_close_does_not_reserve_allowance_when_gas_estimate_fails() -> None:
    from mpp.methods.tempo._rpc import RpcError as TempoRpcError
    from mpp.methods.tempo.session.server import SessionSponsorshipLimit
    from tests.test_session_chain import RpcError

    budget = MemoryStore()
    limit = SessionSponsorshipLimit(per_payer=1, store=budget)
    life = await Lifecycle().build(salt="0x" + "49" * 32)
    await opened(life, 100, spent=0, units=0)
    sent_before = list(life.rpc.sent)

    def fail_estimate(_params: Any) -> Any:
        raise RpcError("gas estimation failed")

    life.rpc.overrides["eth_estimateGas"] = fail_estimate
    with pytest.raises(TempoRpcError, match="gas estimation failed"):
        await verification.broadcast_credential_payload(
            life.context(life.close_payload(0), fee_payer=SPONSOR, top_up_sponsorship_limit=limit)
        )
    assert life.rpc.sent == sent_before
    assert not budget._data


async def test_default_sponsored_open_and_top_up_use_separate_buckets() -> None:
    life = await Lifecycle().build(fee_payer=True)
    life.rpc.logs = [opened_log(life.descriptor, life.channel_id)]
    await verification.broadcast_credential_payload(
        life.context(life.open_payload(100), fee_payer=SPONSOR)
    )
    lifecycle_key = f"mpp:session:sponsorship:lifecycle:{CHAIN_ID}:{SPONSOR.address.lower()}"
    top_up_key = f"mpp:session:sponsorship:{CHAIN_ID}:{SPONSOR.address.lower()}"
    assert lifecycle_key in life.raw._data
    assert top_up_key not in life.raw._data

    payload = await life.top_up_payload(500)
    transaction = await chain.build_top_up_transaction(
        PAYER,
        life.descriptor,
        500,
        rpc_url=RPC,
        fee_payer=True,
        client=life.rpc.client,
    )
    payload = payload.model_copy(update={"transaction": transaction})
    life.rpc.logs = [top_up_log(life.descriptor, life.channel_id, 500, DEPOSIT + 500)]
    life.rpc.states[life.channel_id] = (0, DEPOSIT + 500, 0)
    await verification.broadcast_credential_payload(life.context(payload, fee_payer=SPONSOR))
    assert top_up_key in life.raw._data


@pytest.mark.parametrize("method", ["POST", "HEAD"])
async def test_credential_helpers_enforce_sponsored_open_content_request_for_http_request(
    method: str,
) -> None:
    from mpp import Credential
    from mpp.methods.tempo.session.server import SessionSponsorshipLimit

    life = await Lifecycle().build(fee_payer=True)
    budget = MemoryStore()
    server = make_server(
        life,
        chain_id=CHAIN_ID,
        fee_payer=SPONSOR,
        top_up_sponsorship_limit=SessionSponsorshipLimit(store=budget),
    )
    handler = server.session(amount="0.0001", unit_type="request")
    bare_request = Request(method, URL)
    challenge = await challenge_for(handler, bare_request)
    credential = Credential(
        challenge=challenge.to_echo(), payload=life.open_payload(100).to_wire(), source=SOURCE
    )
    life.rpc.logs = [opened_log(life.descriptor, life.channel_id)]

    with pytest.raises(VerificationFailedError, match="content request"):
        await server.validate_credential(credential, http_request=bare_request)
    with pytest.raises(VerificationFailedError, match="content request"):
        await server.broadcast_credential(credential, http_request=bare_request)
    assert not life.rpc.sent
    assert not life.rpc.methods("eth_call")
    assert not budget._data

    # Sponsored opens without an HTTP content request (http_request=None) also fail closed.
    with pytest.raises(VerificationFailedError, match="content request"):
        await server.validate_credential(credential)
    with pytest.raises(VerificationFailedError, match="content request"):
        await server.broadcast_credential(credential)
    assert not life.rpc.sent
    assert not life.rpc.methods("eth_call")
    assert not budget._data


@pytest.mark.parametrize("charge_on_acceptance", [False, True])
async def test_broadcast_credential_with_get_request_binds_route_without_http_accounting(
    charge_on_acceptance: bool,
) -> None:
    from mpp import Credential
    from mpp.methods.tempo.session.server import SessionSponsorshipLimit

    life = await Lifecycle().build(fee_payer=True)
    budget = MemoryStore()
    server = make_server(
        life,
        chain_id=CHAIN_ID,
        fee_payer=SPONSOR,
        top_up_sponsorship_limit=SessionSponsorshipLimit(store=budget),
        charge_on_acceptance=charge_on_acceptance,
    )
    handler = server.session(amount="0.0001", unit_type="request")
    get_request = Request("GET", URL)
    challenge = await challenge_for(handler, get_request)
    open_credential = Credential(
        challenge=challenge.to_echo(), payload=life.open_payload(100).to_wire(), source=SOURCE
    )
    life.rpc.logs = [opened_log(life.descriptor, life.channel_id)]

    validation = await server.validate_credential(open_credential, http_request=get_request)
    assert validation.details["action"] == "open"
    open_receipt = await server.broadcast_credential(open_credential, http_request=get_request)
    assert open_receipt.status == "success"
    assert budget._data

    # Programmatic broadcast_credential must NOT apply HTTP content accounting or bill spent.
    channel = await life.channel()
    assert channel.highest_voucher_amount == 100
    assert channel.spent == 0
    assert channel.units == 0

    voucher_credential = Credential(
        challenge=challenge.to_echo(), payload=life.voucher_payload(200).to_wire(), source=SOURCE
    )
    voucher_receipt = await server.broadcast_credential(
        voucher_credential, http_request=get_request
    )
    assert voucher_receipt.status == "success"
    updated = await life.channel()
    assert updated.highest_voucher_amount == 200
    assert updated.spent == 0
    assert updated.units == 0


async def test_broadcast_credential_accepts_self_paid_open_without_http_request() -> None:
    from mpp import Credential
    from mpp.methods.tempo.session.server import SessionSponsorshipLimit
    from tests.test_session_chain import sent_call

    life = await Lifecycle().build(fee_payer=False)
    budget = MemoryStore()
    server = make_server(
        life,
        chain_id=CHAIN_ID,
        fee_payer=SPONSOR,
        top_up_sponsorship_limit=SessionSponsorshipLimit(store=budget),
    )
    handler = server.session(amount="0.0001", unit_type="request")
    challenge = await challenge_for(handler, Request("GET", URL))
    assert challenge.request["methodDetails"]["feePayer"] is True

    credential = Credential(
        challenge=challenge.to_echo(), payload=life.open_payload(100).to_wire(), source=SOURCE
    )
    life.rpc.logs = [opened_log(life.descriptor, life.channel_id)]
    validation = await server.validate_credential(credential)
    assert validation.details["action"] == "open"
    receipt = await server.broadcast_credential(credential)
    assert receipt.status == "success"
    assert sent_call(life.rpc, -1)[3] is False
    assert not budget._data
    assert (await life.channel()).spent == 0


async def test_exhausted_sponsorship_keeps_fee_payer_and_retries_open_self_paid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import time as stdlib_time

    from mpp import Challenge
    from mpp.methods.tempo.session.server import SessionSponsorshipLimit
    from mpp.methods.tempo.session.server import sponsorship_limit as sl
    from tests.test_session_chain import sent_call

    now = [stdlib_time.time()]
    monkeypatch.setattr(sl.time, "time", lambda: now[0])

    budget = MemoryStore()
    limit = SessionSponsorshipLimit(
        per_payer=5, max_transactions=1, window_seconds=60, store=budget
    )

    first = await Lifecycle().build(salt="0x" + "51" * 32, fee_payer=True)
    handler = make_server(
        first, chain_id=CHAIN_ID, fee_payer=SPONSOR, top_up_sponsorship_limit=limit
    ).session(amount="0.0001", unit_type="request")

    earlier_challenge = await challenge_for(handler, Request("GET", URL))
    assert earlier_challenge.request["methodDetails"]["feePayer"] is True

    # The first payer consumes the single aggregate sponsored slot.
    first.rpc.logs = [opened_log(first.descriptor, first.channel_id)]
    first_result = await handler(
        Request("GET", URL, headers=authorize(earlier_challenge, first.open_payload(100).to_wire()))
    )
    assert isinstance(first_result, PaymentVerified), first_result
    assert sent_call(first.rpc, -1)[3] is True

    # Exhaustion doesn't strip feePayer from challenges: top-ups, settlements and closes of
    # open channels keep their sponsor.
    exhausted_challenge = await challenge_for(handler, Request("GET", URL))
    assert exhausted_challenge.request["methodDetails"]["feePayer"] is True
    voucher_result = await handler(
        Request(
            "GET", URL, headers=authorize(exhausted_challenge, first.voucher_payload(200).to_wire())
        )
    )
    assert isinstance(voucher_result, PaymentVerified), voucher_result

    # A sponsored open over the allowance is refused before broadcast, and the 402 offers a
    # challenge without feePayer, as mppx's limitFeePayer does.
    blocked = await Lifecycle().build(salt="0x" + "54" * 32, fee_payer=True)
    blocked_handler = make_server(
        blocked, chain_id=CHAIN_ID, fee_payer=SPONSOR, top_up_sponsorship_limit=limit
    ).session(amount="0.0001", unit_type="request")
    blocked_result = await blocked_handler(
        Request(
            "GET", URL, headers=authorize(exhausted_challenge, blocked.open_payload(100).to_wire())
        )
    )
    assert isinstance(blocked_result, PaymentRequired)
    assert "allowance" in (blocked_result.challenge.body or b"").decode()
    assert not blocked.rpc.sent
    retry_challenge = Challenge.from_www_authenticate(
        blocked_result.challenge.headers["WWW-Authenticate"]
    )
    assert "feePayer" not in retry_challenge.request["methodDetails"]

    # The payer retries self-paid on that challenge, and the open lands without the sponsor.
    self_paid = await Lifecycle().build(salt="0x" + "54" * 32, fee_payer=False)
    self_paid_handler = make_server(
        self_paid, chain_id=CHAIN_ID, fee_payer=SPONSOR, top_up_sponsorship_limit=limit
    ).session(amount="0.0001", unit_type="request")
    self_paid.rpc.logs = [opened_log(self_paid.descriptor, self_paid.channel_id)]
    self_paid_result = await self_paid_handler(
        Request(
            "GET", URL, headers=authorize(retry_challenge, self_paid.open_payload(100).to_wire())
        )
    )
    assert isinstance(self_paid_result, PaymentVerified), self_paid_result
    assert sent_call(self_paid.rpc, -1)[3] is False
    assert (await self_paid.channel()).spent == 100


async def test_session_requires_an_atomic_store() -> None:
    class PlainStore:
        def __init__(self) -> None:
            self.values: dict[str, Any] = {}

        async def get(self, key: str) -> Any | None:
            return self.values.get(key)

        async def put(self, key: str, value: Any, *, ttl_ms: float | None = None) -> None:
            self.values[key] = value

        async def delete(self, key: str) -> None:
            self.values.pop(key, None)

    life = await Lifecycle().build()
    options: dict[str, Any] = {
        "account": PAYEE,
        "currency": CURRENCY,
        "rpc_url": RPC,
        "http_client": life.rpc.client,
        "chain_id": CHAIN_ID,
    }
    # Charges need atomic updates, so the store is refused before any open is broadcast.
    with pytest.raises(TypeError, match="requires an atomic store"):
        tempo_server.session(store=PlainStore(), **options)
    method = tempo_server.session(**options)
    with pytest.raises(TypeError, match="requires an atomic store"):
        Mpp(methods=[method], store=PlainStore(), realm="api.test", secret_key="secret")


class TestSettlementEvents:
    async def test_scheduled_settlement_reaches_mpp_events(
        self, life: Lifecycle, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await opened(life, 100, spent=100, units=1)

        async def settled(*args: Any, **kwargs: Any) -> str:
            await kwargs["on_session_settlement"](
                settlement.SessionSettlementContext(
                    tx_hash="0xdef",
                    channel_id=life.channel_id,
                    trigger="settle",
                    amount=200,
                    delta=200,
                )
            )
            return "0xdef"

        monkeypatch.setattr(settlement, "settle", settled)
        server = make_server(life, settlement_schedule=SettlementSchedule(units=2))
        events: list[dict[str, Any]] = []
        wildcard: list[str] = []
        server.on("settlement.success", events.append)
        server.on("*", lambda event: wildcard.append(event.name))
        handler = server.session(amount="0.0001", unit_type="request")

        result = await pay(handler, life.voucher_payload(200))

        assert isinstance(result, PaymentVerified)
        assert events == [
            {
                "amount": 200,
                "channel_id": life.channel_id,
                "delta": 200,
                "trigger": "scheduled",
                "tx_hash": "0xdef",
                "method": {"name": "tempo", "intent": "session"},
            }
        ]
        assert "settlement.success" in wildcard

    async def test_scheduled_settlement_failure_reaches_mpp_events(
        self, life: Lifecycle, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await life.open(100)

        async def down(*args: Any, **kwargs: Any) -> str:
            raise httpx.ConnectError("node down")

        monkeypatch.setattr(chain, "settle_on_chain", down)
        server = make_server(life, settlement_schedule=SettlementSchedule(units=1))
        failures: list[dict[str, Any]] = []
        server.on("settlement.failed", failures.append)
        handler = server.session(amount="0.0001", unit_type="request")

        result = await pay(handler, life.voucher_payload(200))

        assert isinstance(result, PaymentVerified), result
        [failure] = failures
        assert failure["trigger"] == "scheduled"
        assert failure["channel_id"] == life.channel_id
        assert failure["method"] == {"name": "tempo", "intent": "session"}
        assert isinstance(failure["error"], Exception)
