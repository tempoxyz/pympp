"""Close supervision against a fake node (mppx server/CloseSupervisor.test.ts).

Channels are opened through the real verification and chain code (see
tests/session_helpers.py) and supervised with escrow reads, log searches and payee
closes answered by a fake JSON-RPC node.
"""

from __future__ import annotations

import time
from collections.abc import AsyncIterator
from typing import Any

import pytest

from mpp.errors import VerificationFailedError
from mpp.methods.tempo.session import _abi as abi
from mpp.methods.tempo.session import _chain as chain
from mpp.methods.tempo.session.server import _close_supervisor, supervise_closes
from mpp.methods.tempo.session.server._close_supervisor import CloseSupervision
from mpp.methods.tempo.session.server._schedule import ResolvedSettlementSchedule
from mpp.methods.tempo.session.server._settlement import (
    SessionSettlementContext,
    SessionSettlementFailureContext,
)
from tests.session_helpers import Lifecycle, closed_log, settled_log
from tests.test_session_chain import CHAIN_ID, DEPOSIT, PAYEE, PAYER, RPC

BLOCK = 1_000
NOW = 1_700_000_000
CLOSE_REQUESTED = NOW - 100


class Supervised(Lifecycle):
    """A channel opened at 900 with 600 spent, on a node that also serves blocks and logs."""

    def __init__(self) -> None:
        super().__init__()
        self.close_logs: list[Any] = []
        self.block: Any = {"number": hex(BLOCK), "timestamp": hex(NOW)}
        self.rpc.overrides["eth_getBlockByNumber"] = lambda params: self.block
        self.rpc.overrides["eth_getLogs"] = self._logs

    def _logs(self, params: list[Any]) -> list[Any]:
        query = params[0]
        start, end = int(query["fromBlock"], 16), int(query["toBlock"], 16)
        return [log for block, log in self.close_logs if start <= block <= end]

    @property
    def log_queries(self) -> list[tuple[int, int]]:
        return [
            (int(p[0]["fromBlock"], 16), int(p[0]["toBlock"], 16))
            for p in self.rpc.methods("eth_getLogs")
        ]

    async def supervise(self, **kwargs: Any) -> CloseSupervision:
        options: dict[str, Any] = {
            "channel_ids": [self.channel_id],
            "store": self.raw,
            "account": PAYEE,
            "rpc_url": RPC,
            "http_client": self.rpc.client,
        }
        options.update(kwargs)
        return await supervise_closes(**options)


@pytest.fixture
async def life() -> Supervised:
    life = Supervised()
    await life.build()
    await life.open(900)
    await life.update(spent=600, units=6)
    return life


def record_closes(monkeypatch: pytest.MonkeyPatch) -> list[tuple[int, int, str]]:
    """The (cumulative, capture, signature) of each close sent from now on."""
    closes: list[tuple[int, int, str]] = []
    send = chain.close_on_chain

    async def close(
        rpc_url: str, account: Any, descriptor: Any, *amounts: Any, **kwargs: Any
    ) -> str:
        closes.append(amounts)
        return await send(rpc_url, account, descriptor, *amounts, **kwargs)

    monkeypatch.setattr(chain, "close_on_chain", close)
    return closes


def outcomes(supervision: CloseSupervision) -> list[str]:
    return [channel.outcome for channel in supervision.channels]


class TestCloseRequests:
    async def test_answers_a_close_request_with_a_payee_close_at_spend(
        self, life: Supervised
    ) -> None:
        life.rpc.states[life.channel_id] = (0, DEPOSIT, CLOSE_REQUESTED)
        life.rpc.logs = [closed_log(life.descriptor, life.channel_id, 600, DEPOSIT - 600)]
        settlements: list[SessionSettlementContext] = []
        supervision = await life.supervise(on_session_settlement=settlements.append)
        assert outcomes(supervision) == ["closed"]
        assert supervision.closed == 1 and supervision.complete
        assert supervision.channels[0].tx_hash == "0x" + f"{2:064x}"
        channel = await life.channel()
        assert channel.finalized and channel.settled_on_chain == 600
        assert [(s.trigger, s.amount, s.delta) for s in settlements] == [("close", 600, 600)]
        # The escrow was read at the pinned block.
        batch_read = [p for p in life.rpc.methods("eth_call") if p[1] == hex(BLOCK)]
        assert batch_read
        assert outcomes(await life.supervise()) == ["finalized"]

    async def test_payee_transactions_of_a_mach_channel_pay_fees_in_stablecoins(
        self, life: Supervised, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from mpp.methods.tempo import CHAIN_ID as MAINNET
        from mpp.methods.tempo._defaults import MACH
        from mpp.methods.tempo._fee_token import default_fee_tokens

        await life.update(token=MACH, chain_id=MAINNET, spent=900, units=9)
        seen: list[tuple[str, Any]] = []

        def record(name: str) -> Any:
            async def send(*args: Any, candidate_fee_tokens: Any = None, **kwargs: Any) -> str:
                seen.append((name, tuple(candidate_fee_tokens)))
                raise RuntimeError("stop")

            return send

        monkeypatch.setattr(chain, "settle_on_chain", record("settle"))
        monkeypatch.setattr(chain, "close_on_chain", record("close"))
        schedule = ResolvedSettlementSchedule(units=1)
        options: dict[str, Any] = {"chain_id": MAINNET, "settlement_schedule": schedule}
        custom = ["0x20c0000000000000000000000000000000000009"]
        await life.supervise(**options)
        await life.update(pending_settlement=None)
        await life.supervise(**options, candidate_fee_tokens=custom)
        life.rpc.states[life.channel_id] = (0, DEPOSIT, CLOSE_REQUESTED)
        await life.supervise(chain_id=MAINNET)
        assert ("settle", default_fee_tokens(MAINNET)) in seen
        assert ("settle", tuple(custom)) in seen
        assert ("close", default_fee_tokens(MAINNET)) in seen

    async def test_a_close_paying_less_than_spent_is_unrecovered(self, life: Supervised) -> None:
        life.rpc.states[life.channel_id] = (0, DEPOSIT, CLOSE_REQUESTED)
        life.rpc.logs = [closed_log(life.descriptor, life.channel_id, 500, DEPOSIT - 500)]
        supervision = await life.supervise()
        assert outcomes(supervision) == ["unrecovered"]
        assert supervision.unrecovered == 1 and supervision.closed == 0
        channel = await life.channel()
        assert channel.finalized and channel.settled_on_chain == 500 and channel.spent == 600

    async def test_a_short_close_without_a_stored_record_is_unrecovered(
        self, life: Supervised, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        life.rpc.states[life.channel_id] = (0, DEPOSIT, CLOSE_REQUESTED)
        life.rpc.logs = [closed_log(life.descriptor, life.channel_id, 500, DEPOSIT - 500)]
        # The record is gone when the close lands, so the reserved spend is the reference.
        monkeypatch.setattr(_close_supervisor, "finalize_closed_channel_state", lambda **_: None)
        supervision = await life.supervise()
        assert outcomes(supervision) == ["unrecovered"]
        assert await life.store.get_channel(life.channel_id) is None

    async def test_nothing_to_capture_above_settled_is_closing(self, life: Supervised) -> None:
        life.rpc.states[life.channel_id] = (600, DEPOSIT, CLOSE_REQUESTED)
        assert outcomes(await life.supervise()) == ["closing"]
        channel = await life.channel()
        # The pending close stops charges: the record carries the on-chain request.
        assert channel.close_requested_at == CLOSE_REQUESTED and channel.settled_on_chain == 600

    @pytest.mark.parametrize(
        ("settled", "spent", "voucher_amount"),
        [
            pytest.param(600, 600, 900, id="spent-settled"),
            pytest.param(900, 900, 900, id="voucher-at-settled"),
            pytest.param(900, 600, 900, id="less-spent-than-settled"),
            pytest.param(0, 0, None, id="no-voucher-nothing-spent"),
        ],
    )
    async def test_close_settled_closes_with_nothing_left_to_capture(
        self,
        life: Supervised,
        monkeypatch: pytest.MonkeyPatch,
        settled: int,
        spent: int,
        voucher_amount: int | None,
    ) -> None:
        await life.update(spent=spent)
        if voucher_amount is None:
            await life.update(highest_voucher=None, highest_voucher_amount=0)
        before = await life.channel()
        life.rpc.states[life.channel_id] = (settled, DEPOSIT, CLOSE_REQUESTED)
        life.rpc.logs = [closed_log(life.descriptor, life.channel_id, settled, DEPOSIT - settled)]
        closes = record_closes(monkeypatch)
        settlements: list[SessionSettlementContext] = []
        supervision = await life.supervise(
            close_settled=True, on_session_settlement=settlements.append
        )
        assert outcomes(supervision) == ["closed"]
        assert supervision.closed == 1 and supervision.complete
        assert supervision.channels[0].tx_hash
        assert closes == [(settled, settled, "0x")]
        assert [(s.trigger, s.amount, s.delta) for s in settlements] == [("close", settled, 0)]
        channel = await life.channel()
        assert channel.finalized and (channel.deposit, channel.close_requested_at) == (0, 0)
        assert channel.pending_close_valid_before is None
        assert (channel.settled_on_chain, channel.spent) == (settled, spent)
        # The close used no voucher, so the record keeps its highest one.
        assert channel.highest_voucher == before.highest_voucher
        assert (
            channel.highest_voucher_amount == before.highest_voucher_amount == (voucher_amount or 0)
        )

    async def test_close_settled_still_captures_spend_with_the_voucher(
        self, life: Supervised, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        voucher = (await life.channel()).highest_voucher
        assert voucher is not None
        life.rpc.states[life.channel_id] = (100, DEPOSIT, CLOSE_REQUESTED)
        life.rpc.logs = [closed_log(life.descriptor, life.channel_id, 600, DEPOSIT - 600)]
        closes = record_closes(monkeypatch)
        assert outcomes(await life.supervise(close_settled=True)) == ["closed"]
        assert closes == [(900, 600, voucher.signature)]

    async def test_close_settled_leaves_a_channel_without_a_request_open(
        self, life: Supervised, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        life.rpc.states[life.channel_id] = (600, DEPOSIT, 0)
        closes = record_closes(monkeypatch)
        assert outcomes(await life.supervise(close_settled=True)) == ["open"]
        assert closes == []

    async def test_close_settled_waits_for_an_earlier_close_that_may_land(
        self, life: Supervised, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await life.update(pending_close_valid_before=int(time.time()) + 20)
        life.rpc.states[life.channel_id] = (600, DEPOSIT, CLOSE_REQUESTED)
        closes = record_closes(monkeypatch)
        assert outcomes(await life.supervise(close_settled=True)) == ["closing"]
        assert closes == [] and not (await life.channel()).finalized

    @pytest.mark.parametrize(
        ("fields", "logged", "match"),
        [
            ({"highest_voucher": None}, None, "no voucher to close with"),
            ({}, (700, 0), "ChannelClosed amounts"),
            ({}, (600, DEPOSIT), "ChannelClosed amounts"),
        ],
    )
    async def test_failed_closes_are_reported_and_retried(
        self,
        life: Supervised,
        fields: dict[str, Any],
        logged: tuple[int, int] | None,
        match: str,
    ) -> None:
        if fields:
            await life.update(**fields)
        life.rpc.states[life.channel_id] = (0, DEPOSIT, CLOSE_REQUESTED)
        if logged is not None:
            life.rpc.logs = [closed_log(life.descriptor, life.channel_id, *logged)]
        failures: list[SessionSettlementFailureContext] = []
        supervision = await life.supervise(on_session_settlement_failure=failures.append)
        assert outcomes(supervision) == ["failed"] and not supervision.complete
        error = supervision.channels[0].error
        assert isinstance(error, VerificationFailedError) and match in str(error)
        assert [(f.trigger, f.channel_id) for f in failures] == [("close", life.channel_id)]
        assert not (await life.channel()).finalized

    async def test_close_needs_the_payee_or_operator(self, life: Supervised) -> None:
        life.rpc.states[life.channel_id] = (0, DEPOSIT, CLOSE_REQUESTED)
        supervision = await life.supervise(account=PAYER)
        assert outcomes(supervision) == ["failed"]
        assert not life.rpc.sent[1:]

    async def test_cancelled_request_reopens_the_channel(self, life: Supervised) -> None:
        await life.update(close_requested_at=CLOSE_REQUESTED, close_supervised_from_block=10)
        supervision = await life.supervise()
        assert outcomes(supervision) == ["cancelled"] and supervision.cancelled == 1
        assert (await life.channel()).close_requested_at == 0

    async def test_a_fresh_server_close_marker_is_kept(self, life: Supervised) -> None:
        # The server's own close may still land until its marker expires.
        await life.update(close_requested_at=NOW, close_supervised_from_block=10)
        assert outcomes(await life.supervise()) == ["open"]
        assert (await life.channel()).close_requested_at == NOW


class TestWithdrawnChannels:
    async def test_finalizes_from_the_close_event(self, life: Supervised) -> None:
        await life.update(close_supervised_from_block=900)
        life.rpc.states[life.channel_id] = (0, 0, 0)
        life.close_logs = [
            (950, {"removed": True, **closed_log(life.descriptor, life.channel_id, 1, 0)}),
            (951, "not a log"),
            (952, {"topics": None}),
            (953, closed_log(life.descriptor, "0x" + "99" * 32, 1, 0)),
            (954, settled_log(life.descriptor, life.channel_id, 1, 1)),
            (955, closed_log(life.descriptor, life.channel_id, 600, DEPOSIT - 600)),
        ]
        supervision = await life.supervise()
        assert outcomes(supervision) == ["closed"]
        channel = await life.channel()
        assert channel.finalized and channel.settled_on_chain == 600
        assert life.log_queries == [(900, BLOCK)]

    async def test_pages_through_the_search_range(self, life: Supervised) -> None:
        await life.update(close_supervised_from_block=700)
        life.rpc.states[life.channel_id] = (0, 0, 0)
        life.close_logs = [(990, closed_log(life.descriptor, life.channel_id, 100, 800))]
        supervision = await life.supervise(log_block_range=150, previous_block=750)
        assert outcomes(supervision) == ["unrecovered"] and supervision.unrecovered == 1
        # The search starts at the later of the record and the previous complete run.
        assert life.log_queries == [(750, 899), (900, BLOCK)]

    async def test_a_channel_never_marked_open_searches_back_a_margin(
        self, life: Supervised
    ) -> None:
        life.rpc.states[life.channel_id] = (0, 0, 0)
        # No close event: an open landing after the pinned block also reads as no deposit.
        assert outcomes(await life.supervise(close_search_margin_blocks=300)) == ["open"]
        assert life.log_queries == [(BLOCK - 300, BLOCK)]
        await life.supervise(previous_block=800, close_search_margin_blocks=300)
        assert life.log_queries[-1] == (500, BLOCK)

    async def test_missing_close_event_fails_a_supervised_channel(self, life: Supervised) -> None:
        await life.update(close_supervised_from_block=990)
        life.rpc.states[life.channel_id] = (0, 0, 0)
        supervision = await life.supervise(previous_block=980)
        assert outcomes(supervision) == ["failed"]
        assert "without a ChannelClosed event" in str(supervision.channels[0].error)


class TestOpenChannels:
    async def test_marks_open_channels_from_the_pinned_block(self, life: Supervised) -> None:
        assert outcomes(await life.supervise()) == ["open"]
        assert (await life.channel()).close_supervised_from_block == BLOCK

    async def test_settles_open_channels_on_schedule(self, life: Supervised) -> None:
        # A settlement captures a whole voucher, so the 900 voucher needs 900 spent.
        await life.update(spent=900, units=9)
        life.rpc.logs = [settled_log(life.descriptor, life.channel_id, 900, 900)]
        life.rpc.states[life.channel_id] = (0, DEPOSIT, 0)

        def settled_after_send(params: list[Any]) -> str:
            # Before the settle the escrow is unsettled; the readback sees the settlement.
            life.rpc.states[life.channel_id] = (900, DEPOSIT, 0)
            life.rpc.sent.append(params[0])
            return "0x" + f"{len(life.rpc.sent):064x}"

        life.rpc.overrides["eth_sendRawTransaction"] = settled_after_send
        supervision = await life.supervise(settlement_schedule=ResolvedSettlementSchedule(units=1))
        assert outcomes(supervision) == ["settled"] and supervision.settled == 1
        assert (await life.channel()).settled_on_chain == 900
        # Not due again.
        again = await life.supervise(settlement_schedule=ResolvedSettlementSchedule(units=1))
        assert outcomes(again) == ["open"]


class TestBatches:
    async def test_reports_records_it_cannot_supervise(self, life: Supervised) -> None:
        other = "0x" + "ee" * 32
        supervision = await life.supervise(channel_ids=[other, life.channel_id], chain_id=4217)
        assert outcomes(supervision) == ["missing", "failed"]
        assert "not 4217" in str(supervision.channels[1].error)
        assert supervision.failed == 1 and not supervision.complete
        await life.update(backend="contract")
        assert outcomes(await life.supervise(chain_id=CHAIN_ID)) == ["missing"]

    async def test_store_and_rpc_failures_fail_their_channels(
        self, life: Supervised, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from tests.test_session_chain import fail

        life.rpc.overrides["eth_call"] = fail("node down")
        assert outcomes(await life.supervise()) == ["failed"]

        life.rpc.overrides["eth_call"] = lambda params: (
            "0x" + abi.encode_get_channel_states_batch([])[10:]
        )
        assert outcomes(await life.supervise()) == ["failed"]

        async def broken(channel_id: str) -> Any:
            raise RuntimeError("store down")

        store = life.store
        monkeypatch.setattr(store, "get_channel", broken)
        supervision = await life.supervise(store=store)
        assert outcomes(supervision) == ["failed"]

    async def test_batches_sync_and_async_channel_lists(self, life: Supervised) -> None:
        ids = [life.channel_id, "0x" + "e1" * 32, "0x" + "e2" * 32]
        supervision = await life.supervise(channel_ids=ids, batch_size=2)
        # Each batch reports its missing records before reading the escrow for the rest.
        assert outcomes(supervision) == ["missing", "open", "missing"]
        exact = await life.supervise(channel_ids=ids[:2], batch_size=2)
        assert outcomes(exact) == ["missing", "open"]

        async def stream() -> AsyncIterator[str]:
            for channel_id in ids:
                yield channel_id

        supervision = await life.supervise(channel_ids=stream(), batch_size=2)
        assert sorted(outcomes(supervision)) == ["missing", "missing", "open"]
        assert supervision.supervised == 3

    async def test_requires_a_pinned_block(self, life: Supervised) -> None:
        life.block = None
        with pytest.raises(RuntimeError, match="no block"):
            await life.supervise()
        life.block = {"number": BLOCK, "timestamp": None}
        with pytest.raises(ValueError, match="hex quantity"):
            await life.supervise()


async def test_cancelled_payer_close_does_not_clear_live_server_close(
    life: Supervised, monkeypatch
) -> None:
    from mpp.methods.tempo.session.server._store import (
        PENDING_CLOSE_CLOCK_SKEW_SECONDS,
        PENDING_CLOSE_VALIDITY_SECONDS,
    )

    monkeypatch.setattr("mpp.methods.tempo.session.server._close_supervisor.time.time", lambda: NOW)
    captured = []

    async def uncertain_close(*args, **kwargs):
        captured.append(kwargs["valid_before"])
        kwargs["client"].attempted = True
        raise TimeoutError("reply lost")

    monkeypatch.setattr(chain, "close_on_chain", uncertain_close)
    life.rpc.states[life.channel_id] = (0, DEPOSIT, CLOSE_REQUESTED)
    assert outcomes(await life.supervise()) == ["failed"]
    assert captured == [NOW + PENDING_CLOSE_VALIDITY_SECONDS]
    assert (await life.channel()).pending_close_valid_before == captured[0]
    assert outcomes(await life.supervise()) == ["closing"]
    assert len(captured) == 1
    life.rpc.states[life.channel_id] = (0, DEPOSIT, 0)
    assert outcomes(await life.supervise()) == ["open"]
    assert (await life.channel()).close_requested_at != 0
    life.block["timestamp"] = hex(captured[0] + PENDING_CLOSE_CLOCK_SKEW_SECONDS + 1)
    assert outcomes(await life.supervise()) == ["cancelled"]
    assert (await life.channel()).pending_close_valid_before is None


async def test_unsent_close_releases_reservation_and_uses_fresh_deadline(life, monkeypatch):
    from mpp.methods.tempo.session.server._store import PENDING_CLOSE_VALIDITY_SECONDS

    now = NOW + 100
    monkeypatch.setattr("mpp.methods.tempo.session.server._close_supervisor.time.time", lambda: now)
    deadlines = []

    async def preflight_failure(*args, **kwargs):
        deadlines.append(kwargs["valid_before"])
        raise ValueError("gas estimation failed before submission")

    monkeypatch.setattr(chain, "close_on_chain", preflight_failure)
    life.rpc.states[life.channel_id] = (0, DEPOSIT, CLOSE_REQUESTED)
    for _ in range(2):
        assert outcomes(await life.supervise()) == ["failed"]
        assert (await life.channel()).pending_close_valid_before is None
        now += 60
    assert deadlines == [
        NOW + 100 + PENDING_CLOSE_VALIDITY_SECONDS,
        NOW + 160 + PENDING_CLOSE_VALIDITY_SECONDS,
    ]


@pytest.mark.parametrize("store_raises", [False, True])
async def test_lost_cas_does_not_authorize_a_second_close(life, monkeypatch, store_raises):
    from dataclasses import replace
    from unittest.mock import AsyncMock

    monkeypatch.setattr("mpp.methods.tempo.session.server._close_supervisor.time.time", lambda: NOW)
    original_update = life.store.update_channel

    async def contended_update(channel_id, fn):
        if fn.__name__ == "reserve":
            current = await life.store.get_channel(channel_id)
            proposal = fn(current)
            assert proposal.pending_close_valid_before == NOW + 25
            await original_update(
                channel_id, lambda current: replace(current, pending_close_valid_before=NOW + 25)
            )
            if store_raises:
                raise RuntimeError("CAS response lost")
        return await original_update(channel_id, fn)

    monkeypatch.setattr(life.store, "update_channel", contended_update)
    close = AsyncMock()
    monkeypatch.setattr(chain, "close_on_chain", close)
    life.rpc.states[life.channel_id] = (0, DEPOSIT, CLOSE_REQUESTED)
    assert outcomes(await life.supervise()) == ["failed" if store_raises else "closing"]
    assert (await life.channel()).pending_close_valid_before == NOW + 25
    close.assert_not_called()
