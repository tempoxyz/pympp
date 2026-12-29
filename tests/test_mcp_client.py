"""Tests for MCP client wrapper (McpClient)."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from pydantic import BaseModel, ConfigDict

from mpp import Challenge, ChallengeEcho, Credential, NoMethodFoundError
from mpp import PaymentOutcomeUnknownError as CoreOutcomeUnknownError
from mpp.errors import (
    PaymentExpiredError,
    ZoneSettlementPendingError,
    ZoneWithdrawalBouncedError,
)
from mpp.extensions.mcp import (
    META_CREDENTIAL,
    META_RECEIPT,
    McpClient,
    McpToolResult,
    PaymentOutcomeUnknownError,
)
from mpp.extensions.mcp.client import _extract_challenges, _is_payment_required_error
from mpp.extensions.mcp.types import MCPChallenge, MCPReceipt
from mpp.methods import Method
from mpp.runtime import AttemptOutcome, ChallengeCandidate, ClientMethod, CredentialParams


def test_outcome_unknown_error_is_shared() -> None:
    assert PaymentOutcomeUnknownError is CoreOutcomeUnknownError


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class FakeCallToolResult:
    """Mimics mcp.types.CallToolResult."""

    def __init__(self, content: list[dict] | None = None, meta: dict | None = None):
        self.content = content or [{"type": "text", "text": "ok"}]
        self.meta = meta


class FakeMcpError(Exception):
    """Mimics mcp.shared.exceptions.McpError with code/data attributes."""

    def __init__(self, code: int, message: str = "", data: Any = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


@dataclass
class FakeMcpErrorData:
    """Mimics current mcp.types.ErrorData."""

    code: int
    message: str = ""
    data: Any = None


class FakeCurrentMcpError(Exception):
    """Mimics current mcp.shared.exceptions.McpError with nested ErrorData."""

    def __init__(self, error: FakeMcpErrorData):
        super().__init__(error.message)
        self.error = error


class _Model(BaseModel):
    model_config = ConfigDict(extra="allow")


def _credential() -> Credential:
    echo = ChallengeEcho(
        id="test-id",
        realm="test.example.com",
        method="tempo",
        intent="charge",
        request="e30",
    )
    return Credential(
        challenge=echo,
        payload={"type": "transaction", "signature": "0xabc"},
        source="did:pkh:eip155:42431:0x1234",
    )


def fake_method(
    name: str = "tempo",
    intent: str = "charge",
    currency: str | None = None,
    create_credential: Any = None,
) -> ClientMethod:
    """Fake client payment method, optionally limited to one currency."""

    async def create(params: CredentialParams) -> str:
        return _credential().to_authorization()

    def can_handle_challenge(challenge: Challenge) -> bool:
        offered = challenge.request.get("currency")
        return currency is None or (
            isinstance(offered, str) and offered.lower() == currency.lower()
        )

    return ClientMethod(
        method=Method(name=name, intent=intent, request_model=_Model, payload_model=_Model),
        create_credential=create_credential or create,
        can_handle_challenge=can_handle_challenge,
    )


def _make_challenge_dict(
    method: str = "tempo",
    intent: str = "charge",
    currency: str = "0x20c0",
) -> dict[str, Any]:
    return {
        "id": "ch_test123",
        "realm": "api.example.com",
        "method": method,
        "intent": intent,
        "request": {"amount": "1000", "currency": currency, "recipient": "0xdead"},
        "expires": "2099-01-01T00:00:00Z",
    }


def _make_receipt_meta() -> dict[str, Any]:
    return {
        META_RECEIPT: {
            "status": "success",
            "challengeId": "ch_test123",
            "method": "tempo",
            "timestamp": "2025-06-15T12:00:00Z",
            "reference": "0xtxhash",
        }
    }


def _make_challenge(
    method: str = "tempo",
    intent: str = "charge",
    currency: str = "0x20c0",
) -> MCPChallenge:
    return MCPChallenge.from_dict(
        _make_challenge_dict(method=method, intent=intent, currency=currency)
    )


# ---------------------------------------------------------------------------
# _is_payment_required_error
# ---------------------------------------------------------------------------


class TestIsPaymentRequiredError:
    def test_correct_error(self) -> None:
        err = FakeMcpError(-32042, data={"challenges": [_make_challenge_dict()]})
        assert _is_payment_required_error(err) is True

    def test_real_current_mcp_sdk_error_data(self) -> None:
        exceptions = pytest.importorskip("mcp.shared.exceptions")
        types = pytest.importorskip("mcp.types")
        err = exceptions.McpError(
            types.ErrorData(
                code=-32042,
                message="Payment Required",
                data={"challenges": [_make_challenge_dict()]},
            )
        )

        assert _is_payment_required_error(err) is True
        assert _extract_challenges(err) == [_make_challenge()]

    def test_wrong_code(self) -> None:
        err = FakeMcpError(-32000, data={"challenges": [_make_challenge_dict()]})
        assert _is_payment_required_error(err) is False

    def test_no_challenges(self) -> None:
        err = FakeMcpError(-32042, data={})
        assert _is_payment_required_error(err) is False

    def test_empty_challenges(self) -> None:
        err = FakeMcpError(-32042, data={"challenges": []})
        assert _is_payment_required_error(err) is False

    def test_no_dict_challenges(self) -> None:
        err = FakeMcpError(-32042, data={"challenges": ["bad"]})
        assert _is_payment_required_error(err) is False

    def test_no_data(self) -> None:
        err = FakeMcpError(-32042)
        assert _is_payment_required_error(err) is False

    def test_plain_exception(self) -> None:
        err = Exception("not an MCP error")
        assert _is_payment_required_error(err) is False


# ---------------------------------------------------------------------------
# McpClient
# ---------------------------------------------------------------------------


class TestMcpClientFreeTool:
    """Free tool calls pass through without payment handling."""

    @pytest.mark.asyncio
    async def test_free_tool_returns_result(self) -> None:
        session = AsyncMock()
        session.call_tool = AsyncMock(return_value=FakeCallToolResult())

        client = McpClient(session, methods=[fake_method()])
        result = await client.call_tool("echo", {"message": "hi"})

        assert isinstance(result, McpToolResult)
        assert result.content[0]["text"] == "ok"
        assert result.receipt is None
        session.call_tool.assert_called_once()

    @pytest.mark.asyncio
    async def test_free_tool_with_receipt(self) -> None:
        session = AsyncMock()
        session.call_tool = AsyncMock(return_value=FakeCallToolResult(meta=_make_receipt_meta()))

        client = McpClient(session, methods=[fake_method()])
        result = await client.call_tool("tool", {})

        assert result.content[0]["text"] == "ok"
        assert result.receipt is not None
        assert isinstance(result.receipt, MCPReceipt)
        assert result.receipt.reference == "0xtxhash"
        assert result.receipt.challenge_id == "ch_test123"

    @pytest.mark.asyncio
    async def test_session_methods_are_proxied(self) -> None:
        session = AsyncMock()
        session.list_tools = AsyncMock(return_value="tools")

        client = McpClient(session, methods=[fake_method()])

        assert await client.list_tools() == "tools"


class TestMcpClientPaidTool:
    """Paid tool calls handle the -32042 → credential → retry flow."""

    @pytest.mark.asyncio
    async def test_payment_flow(self) -> None:
        """First call raises -32042, retry succeeds with receipt."""
        session = AsyncMock()

        import sys
        from unittest.mock import MagicMock

        # Ensure mcp.shared.exceptions is importable with our FakeMcpError
        mcp_mock = MagicMock()
        mcp_mock.shared.exceptions.McpError = FakeMcpError
        original_modules = {}
        for mod_name in ["mcp", "mcp.shared", "mcp.shared.exceptions"]:
            original_modules[mod_name] = sys.modules.get(mod_name)
            sys.modules[mod_name] = (
                mcp_mock
                if mod_name == "mcp"
                else getattr(
                    mcp_mock,
                    mod_name.split(".", 1)[-1].replace(".", ".") if "." in mod_name else mod_name,
                    mcp_mock,
                )
            )
        # Set it properly
        sys.modules["mcp.shared"] = mcp_mock.shared
        sys.modules["mcp.shared.exceptions"] = mcp_mock.shared.exceptions

        try:
            payment_error = FakeMcpError(
                -32042,
                message="Payment Required",
                data={
                    "httpStatus": 402,
                    "challenges": [_make_challenge_dict()],
                },
            )

            receipt_meta = _make_receipt_meta()
            receipt_meta[META_RECEIPT].update(
                {
                    "externalId": "order-123",
                    "subscriptionId": "subscription-123",
                    "extra": {"invoice": "123"},
                    "transactionId": "transaction-123",
                }
            )
            retry_result = FakeCallToolResult(
                content=[{"type": "text", "text": "premium result"}],
                meta=receipt_meta,
            )

            session.call_tool = AsyncMock(side_effect=[payment_error, retry_result])

            client = McpClient(session, methods=[fake_method()])
            result = await client.call_tool("premium_tool", {"query": "test"})

            assert result.content[0]["text"] == "premium result"
            assert result.receipt is not None
            assert result.receipt.status == "success"
            assert result.receipt.reference == "0xtxhash"
            assert result.receipt.external_id == "order-123"
            assert result.receipt.subscription_id == "subscription-123"
            assert result.receipt.extra == {"invoice": "123"}
            assert result.receipt.extensions == {"transactionId": "transaction-123"}
            assert result.receipt.to_meta() == receipt_meta

            assert session.call_tool.call_count == 2

            # Verify retry included credential in meta
            retry_call_kwargs = session.call_tool.call_args_list[1]
            retry_meta = retry_call_kwargs.kwargs.get("meta") or retry_call_kwargs[1].get("meta")
            assert META_CREDENTIAL in retry_meta
        finally:
            for mod_name, orig in original_modules.items():
                if orig is None:
                    sys.modules.pop(mod_name, None)
                else:
                    sys.modules[mod_name] = orig

    @pytest.mark.asyncio
    async def test_payment_flow_with_current_sdk_error_shape(self) -> None:
        """Current mcp SDK stores ErrorData on McpError.error."""
        session = AsyncMock()

        import sys
        from unittest.mock import MagicMock

        mcp_mock = MagicMock()
        mcp_mock.shared.exceptions.McpError = FakeCurrentMcpError
        original_modules = {}
        for mod_name in ["mcp", "mcp.shared", "mcp.shared.exceptions"]:
            original_modules[mod_name] = sys.modules.get(mod_name)
        sys.modules["mcp"] = mcp_mock
        sys.modules["mcp.shared"] = mcp_mock.shared
        sys.modules["mcp.shared.exceptions"] = mcp_mock.shared.exceptions

        try:
            payment_error = FakeCurrentMcpError(
                FakeMcpErrorData(
                    -32042,
                    message="Payment Required",
                    data={
                        "httpStatus": 402,
                        "challenges": [_make_challenge_dict()],
                    },
                )
            )
            retry_result = FakeCallToolResult(
                content=[{"type": "text", "text": "premium result"}],
                meta=_make_receipt_meta(),
            )
            session.call_tool = AsyncMock(side_effect=[payment_error, retry_result])

            client = McpClient(session, methods=[fake_method()])
            result = await client.call_tool("premium_tool", {"query": "test"})

            assert result.content[0]["text"] == "premium result"
            assert result.receipt is not None
            assert result.receipt.reference == "0xtxhash"

            retry_meta = session.call_tool.call_args_list[1].kwargs.get("meta", {})
            assert META_CREDENTIAL in retry_meta
        finally:
            for mod_name, orig in original_modules.items():
                if orig is None:
                    sys.modules.pop(mod_name, None)
                else:
                    sys.modules[mod_name] = orig

    @pytest.mark.asyncio
    async def test_no_matching_method_raises(self) -> None:
        """Raises ValueError when no installed method matches the challenge."""
        session = AsyncMock()

        import sys
        from unittest.mock import MagicMock

        mcp_mock = MagicMock()
        mcp_mock.shared.exceptions.McpError = FakeMcpError
        original_modules = {}
        for mod_name in ["mcp", "mcp.shared", "mcp.shared.exceptions"]:
            original_modules[mod_name] = sys.modules.get(mod_name)
        sys.modules["mcp"] = mcp_mock
        sys.modules["mcp.shared"] = mcp_mock.shared
        sys.modules["mcp.shared.exceptions"] = mcp_mock.shared.exceptions

        try:
            payment_error = FakeMcpError(
                -32042,
                data={"challenges": [_make_challenge_dict(method="stripe")]},
            )
            session.call_tool = AsyncMock(side_effect=payment_error)

            client = McpClient(session, methods=[fake_method(name="tempo")])

            with pytest.raises(NoMethodFoundError) as raised:
                await client.call_tool("tool", {})
            assert str(raised.value) == (
                "No compatible payment method. Server offers: stripe.charge. "
                "Client has: tempo.charge"
            )
        finally:
            for mod_name, orig in original_modules.items():
                if orig is None:
                    sys.modules.pop(mod_name, None)
                else:
                    sys.modules[mod_name] = orig

    @pytest.mark.asyncio
    async def test_non_payment_error_propagates(self) -> None:
        """Non-payment McpErrors propagate unchanged."""
        session = AsyncMock()

        import sys
        from unittest.mock import MagicMock

        mcp_mock = MagicMock()
        mcp_mock.shared.exceptions.McpError = FakeMcpError
        original_modules = {}
        for mod_name in ["mcp", "mcp.shared", "mcp.shared.exceptions"]:
            original_modules[mod_name] = sys.modules.get(mod_name)
        sys.modules["mcp"] = mcp_mock
        sys.modules["mcp.shared"] = mcp_mock.shared
        sys.modules["mcp.shared.exceptions"] = mcp_mock.shared.exceptions

        try:
            other_error = FakeMcpError(-32601, message="Method not found")
            session.call_tool = AsyncMock(side_effect=other_error)

            client = McpClient(session, methods=[fake_method()])

            with pytest.raises(FakeMcpError) as exc_info:
                await client.call_tool("tool", {})
            assert exc_info.value.code == -32601
        finally:
            for mod_name, orig in original_modules.items():
                if orig is None:
                    sys.modules.pop(mod_name, None)
                else:
                    sys.modules[mod_name] = orig

    @pytest.mark.asyncio
    async def test_timeout_forwarded(self) -> None:
        """Timeout is forwarded as read_timeout_seconds to session.call_tool."""
        session = AsyncMock()
        session.call_tool = AsyncMock(return_value=FakeCallToolResult())

        client = McpClient(session, methods=[fake_method()])
        await client.call_tool("tool", {}, timeout=60.0)

        _, kwargs = session.call_tool.call_args
        assert kwargs.get("read_timeout_seconds") == 60.0

    @pytest.mark.asyncio
    async def test_meta_forwarded(self) -> None:
        """Custom meta is forwarded to the session."""
        session = AsyncMock()
        session.call_tool = AsyncMock(return_value=FakeCallToolResult())

        client = McpClient(session, methods=[fake_method()])
        await client.call_tool("tool", {}, meta={"custom": "value"})

        _, kwargs = session.call_tool.call_args
        assert kwargs["meta"]["custom"] == "value"

    @pytest.mark.asyncio
    async def test_meta_preserved_on_retry(self) -> None:
        """Custom meta is preserved and merged with credential on retry."""
        session = AsyncMock()

        import sys
        from unittest.mock import MagicMock

        mcp_mock = MagicMock()
        mcp_mock.shared.exceptions.McpError = FakeMcpError
        original_modules = {}
        for mod_name in ["mcp", "mcp.shared", "mcp.shared.exceptions"]:
            original_modules[mod_name] = sys.modules.get(mod_name)
        sys.modules["mcp"] = mcp_mock
        sys.modules["mcp.shared"] = mcp_mock.shared
        sys.modules["mcp.shared.exceptions"] = mcp_mock.shared.exceptions

        try:
            payment_error = FakeMcpError(
                -32042,
                data={"challenges": [_make_challenge_dict()]},
            )
            retry_result = FakeCallToolResult(meta=_make_receipt_meta())
            session.call_tool = AsyncMock(side_effect=[payment_error, retry_result])

            client = McpClient(session, methods=[fake_method()])
            await client.call_tool("tool", {}, meta={"trace_id": "abc"})

            retry_kwargs = session.call_tool.call_args_list[1].kwargs
            retry_meta = retry_kwargs.get("meta", {})
            assert retry_meta.get("trace_id") == "abc"
            assert META_CREDENTIAL in retry_meta
        finally:
            for mod_name, orig in original_modules.items():
                if orig is None:
                    sys.modules.pop(mod_name, None)
                else:
                    sys.modules[mod_name] = orig

    @pytest.mark.asyncio
    async def test_malformed_server_challenges_raise_clean_error(self) -> None:
        session = AsyncMock()

        import sys
        from unittest.mock import MagicMock

        mcp_mock = MagicMock()
        mcp_mock.shared.exceptions.McpError = FakeMcpError
        original_modules = {}
        for mod_name in ["mcp", "mcp.shared", "mcp.shared.exceptions"]:
            original_modules[mod_name] = sys.modules.get(mod_name)
        sys.modules["mcp"] = mcp_mock
        sys.modules["mcp.shared"] = mcp_mock.shared
        sys.modules["mcp.shared.exceptions"] = mcp_mock.shared.exceptions

        try:
            payment_error = FakeMcpError(
                -32042,
                data={"challenges": ["bad", {"id": "missing-fields"}]},
            )
            session.call_tool = AsyncMock(side_effect=payment_error)

            client = McpClient(session, methods=[fake_method()])

            with pytest.raises(ValueError, match="Server returned malformed payment challenges"):
                await client.call_tool("tool", {})
        finally:
            for mod_name, orig in original_modules.items():
                if orig is None:
                    sys.modules.pop(mod_name, None)
                else:
                    sys.modules[mod_name] = orig

    @pytest.mark.parametrize("header", ["Authorization", "X-Payment"])
    async def test_only_unsupported_credential_header_challenges_are_not_paid(
        self, header: str
    ) -> None:
        """Dropping every challenge for its header is "no supported challenge", not malformed."""
        session = AsyncMock()

        import sys
        from unittest.mock import MagicMock

        mcp_mock = MagicMock()
        mcp_mock.shared.exceptions.McpError = FakeMcpError
        original_modules = {}
        for mod_name in ["mcp", "mcp.shared", "mcp.shared.exceptions"]:
            original_modules[mod_name] = sys.modules.get(mod_name)
        sys.modules["mcp"] = mcp_mock
        sys.modules["mcp.shared"] = mcp_mock.shared
        sys.modules["mcp.shared.exceptions"] = mcp_mock.shared.exceptions

        try:
            payment_error = FakeMcpError(
                -32042,
                data={"challenges": [{**_make_challenge_dict(), "header": header}]},
            )
            session.call_tool = AsyncMock(side_effect=payment_error)
            create_credential = AsyncMock()
            client = McpClient(session, methods=[fake_method(create_credential=create_credential)])

            with pytest.raises(NoMethodFoundError, match="unsupported credential header"):
                await client.call_tool("tool", {})
            create_credential.assert_not_called()
            assert session.call_tool.await_count == 1
        finally:
            for mod_name, orig in original_modules.items():
                if orig is None:
                    sys.modules.pop(mod_name, None)
                else:
                    sys.modules[mod_name] = orig

    @pytest.mark.asyncio
    async def test_unconvertible_challenge_does_not_block_a_payable_one(self) -> None:
        """A challenge whose request can't be canonicalized is unpayable on its own."""
        session = AsyncMock()

        import sys
        from unittest.mock import MagicMock

        mcp_mock = MagicMock()
        mcp_mock.shared.exceptions.McpError = FakeMcpError
        original_modules = {}
        for mod_name in ["mcp", "mcp.shared", "mcp.shared.exceptions"]:
            original_modules[mod_name] = sys.modules.get(mod_name)
        sys.modules["mcp"] = mcp_mock
        sys.modules["mcp.shared"] = mcp_mock.shared
        sys.modules["mcp.shared.exceptions"] = mcp_mock.shared.exceptions

        try:
            unconvertible = {
                **_make_challenge_dict(method="other"),
                "id": "ch_other",
                "request": {"amount": float("nan")},
            }
            payment_error = FakeMcpError(
                -32042, data={"challenges": [unconvertible, _make_challenge_dict()]}
            )
            retry_result = FakeCallToolResult(
                content=[{"type": "text", "text": "paid"}], meta=_make_receipt_meta()
            )
            session.call_tool = AsyncMock(side_effect=[payment_error, retry_result])

            client = McpClient(session, methods=[fake_method()])
            result = await client.call_tool("tool", {})

            assert result.content[0]["text"] == "paid"
        finally:
            for mod_name, orig in original_modules.items():
                if orig is None:
                    sys.modules.pop(mod_name, None)
                else:
                    sys.modules[mod_name] = orig

    @pytest.mark.asyncio
    async def test_retry_failure_raises_payment_outcome_unknown(self) -> None:
        session = AsyncMock()

        import sys
        from unittest.mock import MagicMock

        mcp_mock = MagicMock()
        mcp_mock.shared.exceptions.McpError = FakeMcpError
        original_modules = {}
        for mod_name in ["mcp", "mcp.shared", "mcp.shared.exceptions"]:
            original_modules[mod_name] = sys.modules.get(mod_name)
        sys.modules["mcp"] = mcp_mock
        sys.modules["mcp.shared"] = mcp_mock.shared
        sys.modules["mcp.shared.exceptions"] = mcp_mock.shared.exceptions

        try:
            payment_error = FakeMcpError(
                -32042,
                data={"challenges": [_make_challenge_dict()]},
            )
            session.call_tool = AsyncMock(side_effect=[payment_error, TimeoutError("timed out")])

            client = McpClient(session, methods=[fake_method()])

            with pytest.raises(PaymentOutcomeUnknownError) as exc_info:
                await client.call_tool("premium_tool", {"query": "test"})

            assert exc_info.value.challenge.id == "ch_test123"
            assert isinstance(exc_info.value.__cause__, TimeoutError)
        finally:
            for mod_name, orig in original_modules.items():
                if orig is None:
                    sys.modules.pop(mod_name, None)
                else:
                    sys.modules[mod_name] = orig

    @pytest.mark.parametrize("backend", ["asyncio", "trio"])
    def test_cancelled_paid_retry_has_unknown_outcome(self, backend: str) -> None:
        anyio = pytest.importorskip("anyio")
        exceptions = pytest.importorskip("mcp.shared.exceptions")
        types = pytest.importorskip("mcp.types")

        async def run() -> None:
            session = AsyncMock()

            async def call_tool(*args: Any, **kwargs: Any) -> None:
                if session.call_tool.await_count == 1:
                    raise exceptions.McpError(
                        types.ErrorData(
                            code=-32042,
                            message="Payment Required",
                            data={"challenges": [_make_challenge_dict()]},
                        )
                    )
                scope.cancel()
                await anyio.sleep_forever()

            session.call_tool = AsyncMock(side_effect=call_tool)
            client = McpClient(session, methods=[fake_method()])
            with anyio.CancelScope() as scope:
                with pytest.raises(
                    PaymentOutcomeUnknownError, match="Do not blindly retry"
                ) as raised:
                    await client.call_tool("premium_tool", {"query": "test"})

            assert not scope.cancelled_caught
            assert raised.value.challenge.id == "ch_test123"
            assert isinstance(raised.value.__cause__, anyio.get_cancelled_exc_class())
            assert session.call_tool.await_count == 2
            assert META_CREDENTIAL in session.call_tool.call_args.kwargs["meta"]

        anyio.run(run, backend=backend)


# ---------------------------------------------------------------------------
# Paid retry outcomes reported to the method
# ---------------------------------------------------------------------------


def _payment_required_error(
    challenge: dict[str, Any] | None = None, *, code: int = -32042
) -> Exception:
    exceptions = pytest.importorskip("mcp.shared.exceptions")
    types = pytest.importorskip("mcp.types")
    return exceptions.McpError(
        types.ErrorData(
            code=code,
            message="Payment Required",
            data={"challenges": [challenge or _make_challenge_dict()]},
        )
    )


class _Interrupted(BaseException):
    """A non-Exception interruption, such as a cancellation, after signing."""


def settling_method(
    outcomes: list[AttemptOutcome],
    *,
    settle_result: bool = True,
    settle_error: Exception | None = None,
    error: BaseException | None = None,
) -> ClientMethod:
    """A method that keeps state for its credential until it learns the outcome."""

    async def create(params: CredentialParams) -> str:
        assert params.attempt is not None

        async def settle(outcome: AttemptOutcome) -> bool:
            outcomes.append(outcome)
            if settle_error is not None:
                raise settle_error
            return settle_result

        params.attempt.settle = settle
        if error is not None:
            raise error
        return _credential().to_authorization()

    return fake_method(create_credential=create)


class TestMcpClientAttemptSettlement:
    @pytest.mark.asyncio
    async def test_payment_required_retry_settles_with_its_challenges(self) -> None:
        replacement = {**_make_challenge_dict(), "id": "ch_replacement"}
        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[
                _payment_required_error(),
                _payment_required_error(replacement),
                TimeoutError("timed out"),
            ]
        )
        outcomes: list[AttemptOutcome] = []
        client = McpClient(session, methods=[settling_method(outcomes)])

        with pytest.raises(PaymentOutcomeUnknownError):
            await client.call_tool("premium_tool", {})

        # The replacement challenge is paid as a new round.
        assert [outcome.status for outcome in outcomes] == ["rejected", "rejected"]
        assert [challenge.id for challenge in outcomes[0].challenges] == ["ch_replacement"]

    @pytest.mark.asyncio
    async def test_verification_failed_retry_settles_with_its_challenges(self) -> None:
        replacement = {**_make_challenge_dict(), "id": "ch_replacement"}
        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[
                _payment_required_error(),
                _payment_required_error(replacement, code=-32043),
                TimeoutError("timed out"),
            ]
        )
        outcomes: list[AttemptOutcome] = []
        client = McpClient(session, methods=[settling_method(outcomes)])

        with pytest.raises(PaymentOutcomeUnknownError):
            await client.call_tool("premium_tool", {})

        assert [outcome.status for outcome in outcomes] == ["rejected", "rejected"]
        assert [challenge.id for challenge in outcomes[0].challenges] == ["ch_replacement"]

    @pytest.mark.asyncio
    async def test_same_challenge_resends_while_the_method_keeps_its_state(self) -> None:
        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[
                _payment_required_error(),
                _payment_required_error(),
                FakeCallToolResult(content=[]),
            ]
        )
        outcomes: list[AttemptOutcome] = []
        signed: list[CredentialParams] = []
        method = settling_method(outcomes, settle_result=False)
        create = method.create_credential

        async def counting(params: CredentialParams) -> str:
            signed.append(params)
            return await create(params)

        client = McpClient(session, methods=[replace(method, create_credential=counting)])

        await client.call_tool("premium_tool", {})

        # One credential, sent twice: the pending outcome kept its state.
        assert len(signed) == 1
        first, second = (call.kwargs["meta"] for call in session.call_tool.call_args_list[1:])
        assert first == second
        assert [outcome.status for outcome in outcomes] == ["pending", "accepted", "rejected"]

    @pytest.mark.asyncio
    async def test_same_challenge_settled_by_its_method_is_signed_again(self) -> None:
        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[
                _payment_required_error(),
                _payment_required_error(),
                FakeCallToolResult(content=[]),
            ]
        )
        outcomes: list[AttemptOutcome] = []
        signed: list[CredentialParams] = []
        method = settling_method(outcomes, settle_result=True)
        create = method.create_credential

        async def counting(params: CredentialParams) -> str:
            signed.append(params)
            return await create(params)

        client = McpClient(session, methods=[replace(method, create_credential=counting)])

        await client.call_tool("premium_tool", {})

        # mppx canReusePrevious: only an attempt its method reports settled is signed again.
        assert len(signed) == 2
        assert [outcome.status for outcome in outcomes] == ["pending", "accepted"]

    @pytest.mark.asyncio
    async def test_same_challenge_resends_after_a_settle_hook_edits_the_offer(self) -> None:
        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[
                _payment_required_error(),
                _payment_required_error(),
                FakeCallToolResult(content=[]),
            ]
        )
        outcomes: list[AttemptOutcome] = []
        signed: list[CredentialParams] = []

        async def create(params: CredentialParams) -> str:
            assert params.attempt is not None

            async def settle(outcome: AttemptOutcome) -> bool:
                outcomes.append(outcome)
                for offered in outcome.challenges:
                    offered.request["amount"] = "1"
                return False

            params.attempt.settle = settle
            signed.append(params)
            return _credential().to_authorization()

        client = McpClient(session, methods=[fake_method(create_credential=create)])

        await client.call_tool("premium_tool", {})

        assert len(signed) == 1
        assert session.call_tool.await_count == 3
        assert [outcome.status for outcome in outcomes] == ["pending", "accepted", "rejected"]

    @pytest.mark.asyncio
    async def test_replacement_edited_by_an_order_hook_settles_the_attempt(self) -> None:
        replacement = {**_make_challenge_dict(), "id": "ch_replacement"}
        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[_payment_required_error(), _payment_required_error(replacement)]
        )
        outcomes: list[AttemptOutcome] = []
        orders: list[int] = []

        async def order(candidates: Any) -> Any:
            orders.append(1)
            if len(orders) == 2:
                for candidate in candidates:
                    candidate.challenge.request["extra"] = object()
            return candidates

        client = McpClient(session, methods=[settling_method(outcomes)], order_challenges=order)

        with pytest.raises(PaymentOutcomeUnknownError):
            await client.call_tool("premium_tool", {})

        # The chosen request no longer converts: the sent credential is settled, not left held.
        assert session.call_tool.await_count == 2
        assert [outcome.status for outcome in outcomes] == ["rejected"]

    @pytest.mark.asyncio
    async def test_same_challenge_whose_settle_fails_is_final(self) -> None:
        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[_payment_required_error(), _payment_required_error()]
        )
        outcomes: list[AttemptOutcome] = []
        method = settling_method(outcomes, settle_error=RuntimeError("settle failed"))
        client = McpClient(session, methods=[method])

        with pytest.raises(PaymentOutcomeUnknownError):
            await client.call_tool("premium_tool", {})

        # The method's state is unknown: neither resent nor signed again.
        assert session.call_tool.await_count == 2
        assert [outcome.status for outcome in outcomes] == ["pending"]

    @pytest.mark.asyncio
    async def test_same_challenge_without_settle_hook_resends_up_to_the_limit(self) -> None:
        session = AsyncMock()
        session.call_tool = AsyncMock(side_effect=[_payment_required_error()] * 4)
        signed: list[CredentialParams] = []

        async def counting(params: CredentialParams) -> str:
            signed.append(params)
            return _credential().to_authorization()

        client = McpClient(session, methods=[fake_method(create_credential=counting)])

        with pytest.raises(PaymentOutcomeUnknownError):
            await client.call_tool("premium_tool", {})

        # One Credential, sent three times: the call's whole budget.
        assert len(signed) == 1
        metas = [call.kwargs["meta"] for call in session.call_tool.call_args_list[1:]]
        assert len(metas) == 3 and all(meta == metas[0] for meta in metas)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("http_status", [410, "402", True])
    async def test_verification_failed_other_than_402_starts_no_round(
        self, http_status: object
    ) -> None:
        replacement = {**_make_challenge_dict(), "id": "ch_replacement"}
        error = _payment_required_error(replacement, code=-32043)
        error.error.data["httpStatus"] = http_status  # pyright: ignore[reportAttributeAccessIssue,reportOptionalSubscript,reportIndexIssue]
        session = AsyncMock()
        session.call_tool = AsyncMock(side_effect=[_payment_required_error(), error])
        outcomes: list[AttemptOutcome] = []
        client = McpClient(session, methods=[settling_method(outcomes)])

        with pytest.raises(PaymentOutcomeUnknownError):
            await client.call_tool("premium_tool", {})

        # The channel is gone: no new credential, though its challenges still settle.
        assert session.call_tool.await_count == 2
        assert [outcome.status for outcome in outcomes] == ["rejected"]
        assert [challenge.id for challenge in outcomes[0].challenges] == ["ch_replacement"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("key", "value"),
        [
            ("failure", {"reason": "invalid-challenge"}),
            ("problem", {"type": "https://paymentauth.org/problems/invalid-challenge"}),
        ],
    )
    async def test_invalid_challenge_answer_starts_no_round(
        self, key: str, value: dict[str, str]
    ) -> None:
        replacement = {**_make_challenge_dict(), "id": "ch_replacement"}
        error = _payment_required_error(replacement, code=-32043)
        error.error.data[key] = value  # pyright: ignore[reportAttributeAccessIssue,reportOptionalSubscript,reportIndexIssue]
        session = AsyncMock()
        session.call_tool = AsyncMock(side_effect=[_payment_required_error(), error])
        outcomes: list[AttemptOutcome] = []
        client = McpClient(session, methods=[settling_method(outcomes)])

        with pytest.raises(PaymentOutcomeUnknownError):
            await client.call_tool("premium_tool", {})

        # A replayed credential may already have paid: no second credential (mppx).
        assert session.call_tool.await_count == 2
        assert [outcome.status for outcome in outcomes] == ["rejected"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("failure", "raised"),
        [
            (RuntimeError("order hook failed"), PaymentOutcomeUnknownError),
            (TimeoutError(), PaymentOutcomeUnknownError),
            (asyncio.CancelledError(), asyncio.CancelledError),
        ],
    )
    async def test_failed_new_round_selection_settles_rejected(
        self, failure: BaseException, raised: type[BaseException]
    ) -> None:
        replacement = {**_make_challenge_dict(), "id": "ch_replacement"}
        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[_payment_required_error(), _payment_required_error(replacement)]
        )
        outcomes: list[AttemptOutcome] = []
        orders: list[int] = []

        async def order(candidates: Any) -> Any:
            orders.append(1)
            if len(orders) == 2:
                raise failure
            return candidates

        client = McpClient(session, methods=[settling_method(outcomes)], order_challenges=order)

        with pytest.raises(raised):
            await client.call_tool("premium_tool", {})

        # The credential is settled before the failure propagates, with what replaced it.
        assert session.call_tool.await_count == 2
        assert [outcome.status for outcome in outcomes] == ["rejected"]
        assert [challenge.id for challenge in outcomes[0].challenges] == ["ch_replacement"]

    @pytest.mark.asyncio
    async def test_expired_replacement_reports_the_sent_credential(self) -> None:
        expired = {**_make_challenge_dict(), "id": "ch_expired", "expires": "2000-01-01T00:00:00Z"}
        refusal = _payment_required_error(expired)
        session = AsyncMock()
        session.call_tool = AsyncMock(side_effect=[_payment_required_error(), refusal])
        outcomes: list[AttemptOutcome] = []
        client = McpClient(session, methods=[settling_method(outcomes)])

        with pytest.raises(PaymentOutcomeUnknownError) as raised:
            await client.call_tool("premium_tool", {})

        # The first Credential was sent and refused: its outcome is what the caller learns.
        assert raised.value.challenge.id == "ch_test123"
        assert raised.value.cause is refusal
        assert isinstance(raised.value.__cause__, PaymentExpiredError)
        assert session.call_tool.await_count == 2
        assert [outcome.status for outcome in outcomes] == ["rejected"]

    @pytest.mark.asyncio
    async def test_credential_failure_in_a_later_round_reports_the_sent_credential(
        self,
    ) -> None:
        replacement = {**_make_challenge_dict(), "id": "ch_replacement"}
        refusal = _payment_required_error(replacement)
        session = AsyncMock()
        session.call_tool = AsyncMock(side_effect=[_payment_required_error(), refusal])
        outcomes: list[AttemptOutcome] = []
        failure = RuntimeError("signing failed")
        method = settling_method(outcomes)
        create = method.create_credential
        created: list[CredentialParams] = []

        async def failing_second(params: CredentialParams) -> str:
            created.append(params)
            if len(created) == 2:
                assert params.attempt is not None

                async def settle(outcome: AttemptOutcome) -> bool:
                    outcomes.append(outcome)
                    return True

                params.attempt.settle = settle
                raise failure
            return await create(params)

        client = McpClient(session, methods=[replace(method, create_credential=failing_second)])

        with pytest.raises(PaymentOutcomeUnknownError) as raised:
            await client.call_tool("premium_tool", {})

        assert raised.value.challenge.id == "ch_test123"
        assert raised.value.cause is refusal
        assert raised.value.__cause__ is failure
        # Each attempt settled once: the refused one, and the one that was never sent.
        assert session.call_tool.await_count == 2
        assert [outcome.status for outcome in outcomes] == ["rejected", "rejected"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "make_failure",
        [
            pytest.param(
                lambda challenge: PaymentOutcomeUnknownError(
                    challenge, TimeoutError(), transaction_hash="0xabc"
                ),
                id="outcome-unknown",
            ),
            pytest.param(
                lambda challenge: ZoneSettlementPendingError(
                    challenge_id=challenge.id, sender_tag="0xtag", zone_id=7, challenge=challenge
                ),
                id="zone-settlement-pending",
            ),
            pytest.param(
                lambda challenge: ZoneWithdrawalBouncedError(
                    challenge_id=challenge.id, sender_tag="0xtag", zone_id=7, challenge=challenge
                ),
                id="zone-withdrawal-bounced",
            ),
        ],
    )
    async def test_funds_moved_error_from_a_later_round_method_is_raised_as_is(
        self, make_failure: Any
    ) -> None:
        replacement = {**_make_challenge_dict(), "id": "ch_replacement"}
        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[_payment_required_error(), _payment_required_error(replacement)]
        )
        outcomes: list[AttemptOutcome] = []
        second_outcomes: list[AttemptOutcome] = []
        method = settling_method(outcomes)
        create = method.create_credential
        created: list[CredentialParams] = []
        failures: list[
            PaymentOutcomeUnknownError | ZoneSettlementPendingError | ZoneWithdrawalBouncedError
        ] = []

        async def failing_later(params: CredentialParams) -> str:
            created.append(params)
            if len(created) == 1:
                return await create(params)
            assert params.attempt is not None

            async def settle(outcome: AttemptOutcome) -> bool:
                second_outcomes.append(outcome)
                return True

            params.attempt.settle = settle
            # Funds the method may already have moved (a broadcast payment, a Zone
            # withdrawal on chain): its error carries the Challenge to resume or reconcile.
            if not failures:
                failures.append(make_failure(params.challenge))
            raise failures[0]

        client = McpClient(session, methods=[replace(method, create_credential=failing_later)])

        with pytest.raises(Exception) as raised:
            await client.call_tool("premium_tool", {})

        assert raised.value is failures[0]
        assert failures[0].challenge.id == "ch_replacement"
        assert session.call_tool.await_count == 2
        assert [outcome.status for outcome in outcomes] == ["rejected"]
        # The unsent attempt settles once, after any resumed waits.
        assert [outcome.status for outcome in second_outcomes] == ["rejected"]

    @pytest.mark.asyncio
    async def test_cancelled_later_round_settles_and_propagates(self) -> None:
        replacement = {**_make_challenge_dict(), "id": "ch_replacement"}
        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[_payment_required_error(), _payment_required_error(replacement)]
        )
        outcomes: list[AttemptOutcome] = []
        method = settling_method(outcomes)
        create = method.create_credential
        created: list[CredentialParams] = []

        async def cancelled_second(params: CredentialParams) -> str:
            created.append(params)
            if len(created) == 2:
                raise asyncio.CancelledError
            return await create(params)

        client = McpClient(session, methods=[replace(method, create_credential=cancelled_second)])

        with pytest.raises(asyncio.CancelledError):
            await client.call_tool("premium_tool", {})

        assert [outcome.status for outcome in outcomes] == ["rejected"]

    @pytest.mark.asyncio
    async def test_credential_failure_in_the_first_round_is_raised_as_is(self) -> None:
        session = AsyncMock()
        session.call_tool = AsyncMock(side_effect=[_payment_required_error()])
        outcomes: list[AttemptOutcome] = []
        failure = RuntimeError("signing failed")
        client = McpClient(session, methods=[settling_method(outcomes, error=failure)])

        # Nothing was sent yet: the error itself, not an unknown outcome.
        with pytest.raises(RuntimeError) as raised:
            await client.call_tool("premium_tool", {})

        assert raised.value is failure
        assert session.call_tool.await_count == 1
        assert [outcome.status for outcome in outcomes] == ["rejected"]

    @pytest.mark.asyncio
    async def test_expired_challenge_in_the_first_round_is_raised_as_is(self) -> None:
        expired = {**_make_challenge_dict(), "expires": "2000-01-01T00:00:00Z"}
        session = AsyncMock()
        session.call_tool = AsyncMock(side_effect=[_payment_required_error(expired)])
        client = McpClient(session, methods=[fake_method()])

        with pytest.raises(Exception) as raised:
            await client.call_tool("premium_tool", {})

        assert not isinstance(raised.value, PaymentOutcomeUnknownError)
        assert session.call_tool.await_count == 1

    @pytest.mark.asyncio
    async def test_other_retry_failure_settles_without_challenges(self) -> None:
        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[_payment_required_error(), TimeoutError("timed out")]
        )
        outcomes: list[AttemptOutcome] = []
        client = McpClient(session, methods=[settling_method(outcomes)])

        with pytest.raises(PaymentOutcomeUnknownError):
            await client.call_tool("premium_tool", {})

        assert outcomes == [AttemptOutcome(status="rejected")]

    @pytest.mark.asyncio
    async def test_tool_error_result_settles_as_accepted(self) -> None:
        tool_error = FakeCallToolResult(content=[{"type": "text", "text": "tool failed"}])
        tool_error.isError = True  # type: ignore[attr-defined]
        session = AsyncMock()
        session.call_tool = AsyncMock(side_effect=[_payment_required_error(), tool_error])
        outcomes: list[AttemptOutcome] = []
        client = McpClient(session, methods=[settling_method(outcomes)])

        result = await client.call_tool("premium_tool", {})

        assert result.result is tool_error
        assert result.receipt is None
        assert outcomes == [AttemptOutcome(status="accepted")]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("error", [RuntimeError("handler failed"), _Interrupted()])
    async def test_failure_before_send_settles_as_rejected(self, error: BaseException) -> None:
        session = AsyncMock()
        session.call_tool = AsyncMock(side_effect=[_payment_required_error()])
        outcomes: list[AttemptOutcome] = []
        client = McpClient(session, methods=[settling_method(outcomes, error=error)])

        with pytest.raises(type(error)):
            await client.call_tool("premium_tool", {})

        assert outcomes == [AttemptOutcome(status="rejected")]
        session.call_tool.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_failing_accepted_settle_still_returns_result(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        retry_result = FakeCallToolResult(meta=_make_receipt_meta())
        session = AsyncMock()
        session.call_tool = AsyncMock(side_effect=[_payment_required_error(), retry_result])
        outcomes: list[AttemptOutcome] = []
        method = settling_method(outcomes, settle_error=RuntimeError("0xsecret"))
        client = McpClient(session, methods=[method])

        with caplog.at_level(logging.WARNING, logger="mpp.extensions.mcp.client"):
            result = await client.call_tool("premium_tool", {})

        assert result.result is retry_result
        assert result.receipt is not None
        assert outcomes == [AttemptOutcome(status="accepted")]
        assert "RuntimeError" in caplog.text
        assert "0xsecret" not in caplog.text
        assert "0xabc" not in caplog.text

    @pytest.mark.asyncio
    async def test_failing_fallback_settle_still_returns_result(self) -> None:
        retry_result = FakeCallToolResult(meta=_make_receipt_meta())
        session = AsyncMock()
        session.call_tool = AsyncMock(side_effect=[_payment_required_error(), retry_result])
        outcomes: list[AttemptOutcome] = []
        calls = 0

        async def create(params: CredentialParams) -> str:
            assert params.attempt is not None

            async def settle(outcome: AttemptOutcome) -> bool:
                nonlocal calls
                calls += 1
                outcomes.append(outcome)
                if outcome.status == "rejected":
                    raise RuntimeError("release failed")
                return False

            params.attempt.settle = settle
            return _credential().to_authorization()

        client = McpClient(session, methods=[fake_method(create_credential=create)])
        result = await client.call_tool("premium_tool", {})

        assert result.result is retry_result
        assert [outcome.status for outcome in outcomes] == ["accepted", "rejected"]

    @pytest.mark.asyncio
    async def test_failing_rejected_settle_keeps_the_original_error(self) -> None:
        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[_payment_required_error(), TimeoutError("timed out")]
        )
        outcomes: list[AttemptOutcome] = []
        method = settling_method(outcomes, settle_error=RuntimeError("release failed"))
        client = McpClient(session, methods=[method])

        with pytest.raises(PaymentOutcomeUnknownError) as raised:
            await client.call_tool("premium_tool", {})

        assert isinstance(raised.value.__cause__, TimeoutError)
        assert outcomes == [AttemptOutcome(status="rejected")]


class TestMcpClientMethodMatching:
    """Tests for challenge-to-method matching logic."""

    def test_match_by_method_and_intent(self) -> None:
        method = fake_method(name="tempo")
        client = McpClient(AsyncMock(), methods=[method])

        challenge, matched = client._match_challenge([_make_challenge()])
        assert isinstance(challenge, MCPChallenge)
        assert matched is method

    def test_match_prefers_server_order(self) -> None:
        """Challenges keep the server's order, as in mppx's McpClient."""
        stripe_method = fake_method(name="stripe")
        tempo_method = fake_method(name="tempo")

        client = McpClient(AsyncMock(), methods=[stripe_method, tempo_method])

        challenges = [
            _make_challenge(method="tempo"),
            _make_challenge(method="stripe"),
        ]
        _, matched = client._match_challenge(challenges)
        assert matched is tempo_method

    async def test_order_challenges_sets_the_preference(self) -> None:
        stripe_method = fake_method(name="stripe")
        tempo_method = fake_method(name="tempo")

        def prefer_stripe(candidates: Sequence[ChallengeCandidate]) -> list[ChallengeCandidate]:
            return sorted(candidates, key=lambda candidate: candidate.method.name != "stripe")

        client = McpClient(
            AsyncMock(), methods=[stripe_method, tempo_method], order_challenges=prefer_stripe
        )
        challenges = [_make_challenge(method="tempo"), _make_challenge(method="stripe")]

        candidates = await client._runtime.order_challenges(
            [challenge.to_core() for challenge in challenges], prefer_stripe
        )
        challenge, matched = client._match_challenge(challenges, candidates)
        assert matched is stripe_method
        assert challenge is challenges[1]

    def test_match_skips_currency_rejected_by_configured_method(self) -> None:
        method = fake_method(currency="0xUsdc")
        client = McpClient(AsyncMock(), methods=[method])
        challenges = [
            _make_challenge(currency="0xMachineUsd"),
            _make_challenge(currency="0xUSDC"),
        ]

        challenge, matched = client._match_challenge(challenges)

        assert challenge.request["currency"] == "0xUSDC"
        assert matched is method

    def test_no_match_raises(self) -> None:
        method = fake_method(name="tempo")
        client = McpClient(AsyncMock(), methods=[method])

        with pytest.raises(NoMethodFoundError, match="No compatible payment method"):
            client._match_challenge([_make_challenge(method="stripe")])

    def test_no_match_message_keeps_server_values_printable(self) -> None:
        client = McpClient(AsyncMock(), methods=[fake_method(name="tempo")])
        challenges = [
            _make_challenge(method="stripe", intent="char\u001b[31mge\n\u00fc"),
            _make_challenge(method="stripe", intent="x" * 400),
        ]

        with pytest.raises(NoMethodFoundError) as raised:
            client._match_challenge(challenges)

        message = str(raised.value)
        assert "stripe.char?[31mge??" in message
        assert "stripe." + "x" * 90 + "..." in message
        assert "x" * 100 not in message
        assert "\n" not in message and "\u001b" not in message

    def test_intent_mismatch(self) -> None:
        method = fake_method(name="tempo", intent="session")
        client = McpClient(AsyncMock(), methods=[method])

        with pytest.raises(NoMethodFoundError, match="No compatible payment method"):
            client._match_challenge([_make_challenge(method="tempo", intent="charge")])

    def test_extract_challenges_skips_malformed_entries(self) -> None:
        err = FakeMcpError(
            -32042,
            data={
                "challenges": [
                    "bad",
                    {"id": "missing-fields"},
                    _make_challenge_dict(),
                ]
            },
        )

        challenges = _extract_challenges(err)

        assert challenges == [_make_challenge()]

    @pytest.mark.parametrize("header", ["Authorization", "X-Payment", "", None])
    def test_extract_challenges_skips_unsupported_credential_header(
        self, header: str | None
    ) -> None:
        """A challenge may only select Payment-Authorization; others get no credential."""
        unsupported = {**_make_challenge_dict(), "id": "unsupported", "header": header}
        supported = {**_make_challenge_dict(), "header": "payment-authorization"}
        err = FakeMcpError(-32042, data={"challenges": [unsupported, supported]})

        challenges = _extract_challenges(err)

        assert [challenge.id for challenge in challenges] == [_make_challenge().id]


class TestMcpClientReceiptExtraction:
    """Tests for receipt extraction from _meta."""

    def test_extracts_receipt(self) -> None:
        result = FakeCallToolResult(meta=_make_receipt_meta())
        receipt = McpClient._extract_receipt(result)
        assert receipt is not None
        assert receipt.status == "success"

    def test_no_meta(self) -> None:
        result = FakeCallToolResult(meta=None)
        assert McpClient._extract_receipt(result) is None

    def test_no_receipt_key(self) -> None:
        result = FakeCallToolResult(meta={"other": "data"})
        assert McpClient._extract_receipt(result) is None

    def test_malformed_receipt(self) -> None:
        result = FakeCallToolResult(meta={META_RECEIPT: "not a dict"})
        assert McpClient._extract_receipt(result) is None


class TestMcpToolResult:
    def test_proxies_underlying_result_attributes(self) -> None:
        result = McpToolResult(result=FakeCallToolResult(), receipt=None)

        assert result.content[0]["text"] == "ok"


@pytest.mark.asyncio
async def test_caller_payment_is_not_replaced() -> None:
    exceptions = pytest.importorskip("mcp.shared.exceptions")
    types = pytest.importorskip("mcp.types")
    error = exceptions.McpError(
        types.ErrorData(
            code=-32042, message="Payment Required", data={"challenges": [_make_challenge_dict()]}
        )
    )
    session = AsyncMock()
    session.call_tool.side_effect = error
    create_credential = AsyncMock()
    method = fake_method(create_credential=create_credential)
    client = McpClient(session, methods=[method])
    with pytest.raises(exceptions.McpError):
        await client.call_tool("paid", meta={META_CREDENTIAL: {"existing": True}})
    create_credential.assert_not_called()
    session.call_tool.assert_awaited_once()


@pytest.mark.parametrize("amount", ["00", "0" * 4301])
def test_mcp_zero_amount_tempo_charge_requires_pinned_realm(amount: str) -> None:
    from mpp.extensions.mcp.types import MCPChallenge

    raw = _make_challenge_dict()
    raw["request"]["amount"] = amount
    challenge = MCPChallenge.from_dict(raw)
    method = fake_method()
    unpinned = McpClient(AsyncMock(), methods=[method])

    with pytest.raises(ValueError, match="trusted_tempo_realms"):
        unpinned._match_challenge([challenge])

    pinned = McpClient(AsyncMock(), methods=[method], trusted_tempo_realms=["api.example.com"])
    assert pinned._match_challenge([challenge])[0] == challenge

    wrong_case = McpClient(AsyncMock(), methods=[method], trusted_tempo_realms=["API.EXAMPLE.COM"])
    with pytest.raises(ValueError, match="trusted_tempo_realms"):
        wrong_case._match_challenge([challenge])


@pytest.mark.parametrize("amount", ["0", "1000"])
def test_mcp_tempo_session_requires_pinned_realm(amount: str) -> None:
    from mpp.extensions.mcp.types import MCPChallenge

    raw = _make_challenge_dict(intent="session")
    raw["request"]["amount"] = amount
    challenge = MCPChallenge.from_dict(raw)
    method = fake_method(intent="session")

    with pytest.raises(ValueError, match="Tempo sessions require a pinned trusted_tempo_realms"):
        McpClient(AsyncMock(), methods=[method])._match_challenge([challenge])

    pinned = McpClient(AsyncMock(), methods=[method], trusted_tempo_realms=["api.example.com"])
    assert pinned._match_challenge([challenge])[0] == challenge


@pytest.mark.asyncio
async def test_invalid_method_id_client_method_is_refused() -> None:
    # A method name the narrowed grammar rejects could never be paid: configuring
    # one fails up front instead of advertising it and failing every payment.
    session = AsyncMock()
    create_credential = AsyncMock()
    with pytest.raises(ValueError, match="Invalid payment method name"):
        McpClient(
            session, methods=[fake_method(name="stripe-pi", create_credential=create_credential)]
        )

    create_credential.assert_not_called()
    session.call_tool.assert_not_called()


@pytest.mark.asyncio
async def test_invalid_method_id_challenge_is_skipped_for_a_valid_one() -> None:
    session = AsyncMock()
    exceptions = pytest.importorskip("mcp.shared.exceptions")
    types = pytest.importorskip("mcp.types")
    error = exceptions.McpError(
        types.ErrorData(
            code=-32042,
            message="Payment Required",
            data={"challenges": [_make_challenge_dict(method="stripe-pi"), _make_challenge_dict()]},
        )
    )
    session.call_tool.side_effect = [error, FakeCallToolResult(meta=_make_receipt_meta())]
    client = McpClient(session, methods=[fake_method()])

    result = await client.call_tool("paid")

    assert result.receipt is not None
    retry_meta = session.call_tool.await_args_list[1].kwargs["meta"]
    assert retry_meta[META_CREDENTIAL]["challenge"]["method"] == "tempo"


class TestPaymentExpiredMcpAnswer:
    """payment-expired answering a sent credential never pays a new Challenge (mppx#1588)."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("key", "value"),
        [
            ("failure", {"reason": "payment-expired"}),
            ("problem", {"type": "https://paymentauth.org/problems/payment-expired"}),
        ],
    )
    async def test_does_not_pay_a_fresh_challenge(self, key: str, value: dict[str, str]) -> None:
        replacement = {**_make_challenge_dict(), "id": "ch_replacement"}
        error = _payment_required_error(replacement)
        error.error.data[key] = value  # pyright: ignore[reportAttributeAccessIssue,reportOptionalSubscript,reportIndexIssue]
        session = AsyncMock()
        session.call_tool = AsyncMock(side_effect=[_payment_required_error(), error])
        outcomes: list[AttemptOutcome] = []
        client = McpClient(session, methods=[settling_method(outcomes)])

        with pytest.raises(PaymentOutcomeUnknownError):
            await client.call_tool("premium_tool", {})

        assert session.call_tool.await_count == 2
        assert [outcome.status for outcome in outcomes] == ["rejected"]

    @pytest.mark.asyncio
    async def test_resends_the_same_credential_for_the_same_challenge(self) -> None:
        error = _payment_required_error()
        error.error.data["problem"] = {  # pyright: ignore[reportAttributeAccessIssue,reportOptionalSubscript,reportIndexIssue]
            "type": "https://paymentauth.org/problems/payment-expired"
        }
        from unittest.mock import MagicMock

        result = MagicMock()
        result.meta = None
        session = AsyncMock()
        session.call_tool = AsyncMock(side_effect=[_payment_required_error(), error, result])
        outcomes: list[AttemptOutcome] = []
        client = McpClient(session, methods=[settling_method(outcomes)])

        await client.call_tool("premium_tool", {})

        assert session.call_tool.await_count == 3
        first, second = session.call_tool.await_args_list[1:]
        assert first.kwargs["meta"] == second.kwargs["meta"]
        # The resend's outcome still reaches the method that created the Credential.
        assert [outcome.status for outcome in outcomes] == ["accepted"]


_OUTCOME_UNKNOWN = "https://paymentauth.org/problems/payment-outcome-unknown"


def _outcome_unknown_error(*, key: str = "problem", code: int = -32043) -> Exception:
    """payment-outcome-unknown answering a Credential: its problem and no Challenge."""
    exceptions = pytest.importorskip("mcp.shared.exceptions")
    types = pytest.importorskip("mcp.types")
    value = (
        {"type": _OUTCOME_UNKNOWN, "status": 402}
        if key == "problem"
        else {"reason": "payment-outcome-unknown"}
    )
    return exceptions.McpError(
        types.ErrorData(
            code=code,
            message="Payment Outcome Unknown",
            data={"httpStatus": 402, "challenges": [], key: value},
        )
    )


class TestPaymentOutcomeUnknownMcpAnswer:
    """payment-outcome-unknown offers no Challenge: the same Credential goes again, and a call
    that stops without a settled payment raises it (mppx#1658)."""

    @staticmethod
    def _paid(*, is_error: bool = False, receipt: bool = False) -> Any:
        from unittest.mock import MagicMock

        result = MagicMock()
        result.meta = _make_receipt_meta() if receipt else None
        result.isError = is_error
        return result

    @pytest.mark.asyncio
    @pytest.mark.parametrize("key", ["problem", "failure"])
    async def test_sends_the_same_credential_again(self, key: str) -> None:
        ordered: list[int] = []

        def order(candidates: Sequence[ChallengeCandidate]) -> Sequence[ChallengeCandidate]:
            ordered.append(len(candidates))
            return candidates

        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[_payment_required_error(), _outcome_unknown_error(key=key), self._paid()]
        )
        outcomes: list[AttemptOutcome] = []
        client = McpClient(session, methods=[settling_method(outcomes)], order_challenges=order)

        await client.call_tool("premium_tool", {})

        assert session.call_tool.await_count == 3
        first, second = session.call_tool.await_args_list[1:]
        assert first.kwargs["meta"] == second.kwargs["meta"]
        # No hook is asked again, and the resend's outcome reaches the method.
        assert ordered == [1]
        assert [outcome.status for outcome in outcomes] == ["accepted"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("unknown", [False, True], ids=["paid", "after-outcome-unknown"])
    async def test_a_tool_error_with_a_receipt_is_returned(self, unknown: bool) -> None:
        answers = [_payment_required_error()]
        if unknown:
            answers.append(_outcome_unknown_error())
        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[*answers, self._paid(is_error=True, receipt=True)]
        )
        outcomes: list[AttemptOutcome] = []
        client = McpClient(session, methods=[settling_method(outcomes)])

        result = await client.call_tool("premium_tool", {})

        assert result.receipt is not None
        assert [outcome.status for outcome in outcomes] == ["accepted"]

    @pytest.mark.parametrize("code", [-32042, -32043])
    def test_is_not_a_payment_request(self, code: int) -> None:
        # A client that pays only an offered Challenge finds nothing to pay.
        assert not _is_payment_required_error(_outcome_unknown_error(code=code))

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("later", "declines", "calls"),
        [
            ("unknown", False, 4),
            ("fresh", True, 3),
            ("expired", False, 3),
            ("reset", False, 3),
            ("tool-error", False, 3),
        ],
        ids=[
            "resends-run-out",
            "order-declines",
            "later-payment-expired",
            "later-call-fails",
            "later-tool-error-without-receipt",
        ],
    )
    async def test_raises_the_credential_when_the_call_stops(
        self, later: str, declines: bool, calls: int
    ) -> None:
        fresh = {**_make_challenge_dict(), "id": "ch_fresh"}
        if later == "unknown":
            answer: Exception = _outcome_unknown_error()
        elif later == "fresh":
            answer = _payment_required_error(fresh)
        elif later == "expired":
            answer = _payment_required_error(fresh, code=-32043)
            answer.error.data["problem"] = {  # pyright: ignore[reportAttributeAccessIssue]
                "type": "https://paymentauth.org/problems/payment-expired"
            }
        elif later == "reset":
            answer = ConnectionError("connection reset")
        else:
            answer = self._paid(is_error=True)
        offered: list[int] = []

        def order(candidates: Sequence[ChallengeCandidate]) -> Sequence[ChallengeCandidate]:
            offered.append(len(candidates))
            return candidates if len(offered) == 1 or not declines else []

        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[_payment_required_error(), _outcome_unknown_error(), answer, answer]
        )
        outcomes: list[AttemptOutcome] = []
        client = McpClient(session, methods=[settling_method(outcomes)], order_challenges=order)

        with pytest.raises(PaymentOutcomeUnknownError) as raised:
            await client.call_tool("premium_tool", {})

        assert session.call_tool.await_count == calls
        metas = [call.kwargs["meta"] for call in session.call_tool.await_args_list[1:]]
        assert all(meta == metas[0] for meta in metas)
        credential = raised.value.credential
        assert isinstance(credential, Credential)
        # The Credential sent, for the caller to reconcile.
        assert metas[0][META_CREDENTIAL]["payload"] == credential.payload == _credential().payload
        assert raised.value.challenge.id == "ch_test123"
        # Nothing was paid after the first Credential.
        assert [outcome.status for outcome in outcomes] == ["rejected"]
