"""Tests for payment error types and RFC 9457 Problem Details."""

import pytest

from mpp import errors
from mpp.errors import (
    BadRequestError,
    CredentialReplayedError,
    InsufficientBalanceError,
    InternalPaymentError,
    InvalidChallengeError,
    InvalidPayloadError,
    MalformedCredentialError,
    MppError,
    MultipleCredentialsError,
    PaymentActionRequiredError,
    PaymentError,
    PaymentExpiredError,
    PaymentInsufficientError,
    PaymentMethodUnsupportedError,
    PaymentOutcomeUnknownError,
    PaymentRequiredError,
    PaymentSimulationError,
    VerificationError,
    VerificationFailedError,
)

_VERIFICATION_FAILED = "https://paymentauth.org/problems/verification-failed"
_INVALID_CHALLENGE = "https://paymentauth.org/problems/invalid-challenge"


class TestToProblemDetails:
    def test_base_error_includes_required_fields(self) -> None:
        """to_problem_details() should include type, title, status, detail."""
        err = PaymentError("something went wrong")
        details = err.to_problem_details()
        assert details["type"] == "https://paymentauth.org/problems/payment-error"
        assert details["title"] == "Payment Error"
        assert details["status"] == 402
        assert isinstance(details["status"], int)
        assert details["detail"] == "something went wrong"

    def test_includes_challenge_id_when_provided(self) -> None:
        """to_problem_details(challenge_id=...) should include challengeId."""
        err = PaymentError("test")
        details = err.to_problem_details(challenge_id="ch-123")
        assert details["challengeId"] == "ch-123"

    def test_excludes_challenge_id_when_none(self) -> None:
        """to_problem_details() without challenge_id should not have challengeId key."""
        err = PaymentError("test")
        details = err.to_problem_details()
        assert "challengeId" not in details

    def test_problem_details_keys_are_exact(self) -> None:
        """Problem Details keys should be exactly the expected set."""
        err = PaymentError("test")

        without = err.to_problem_details()
        assert set(without.keys()) == {"type", "title", "status", "code", "detail"}

        with_cid = err.to_problem_details(challenge_id="ch-1")
        assert set(with_cid.keys()) == {
            "type",
            "title",
            "status",
            "code",
            "detail",
            "challengeId",
        }

    def test_hint_included_when_present(self) -> None:
        """to_problem_details() should include hint when the error class defines one."""
        err = PaymentRequiredError()
        details = err.to_problem_details()
        assert "hint" in details
        assert "wallet" in details["hint"].lower()

    def test_hint_excluded_when_none(self) -> None:
        """to_problem_details() should not include hint when not set."""
        err = PaymentError("test")
        details = err.to_problem_details()
        assert "hint" not in details


class TestAutoSlug:
    @pytest.mark.parametrize(
        "cls, expected_suffix",
        [
            (InvalidPayloadError, "/invalid-payload"),
            (MalformedCredentialError, "/malformed-credential"),
            (InvalidChallengeError, "/invalid-challenge"),
            (VerificationFailedError, "/verification-failed"),
            (PaymentExpiredError, "/payment-expired"),
            (PaymentInsufficientError, "/payment-insufficient"),
            (PaymentActionRequiredError, "/payment-action-required"),
            (PaymentRequiredError, "/payment-required"),
        ],
        ids=lambda cls: cls.__name__ if isinstance(cls, type) else cls,
    )
    def test_auto_slug(self, cls: type, expected_suffix: str) -> None:
        assert cls.type.endswith(expected_suffix)


class TestAutoTitle:
    @pytest.mark.parametrize(
        "cls, expected_title",
        [
            (InvalidPayloadError, "Invalid Payload"),
            (MalformedCredentialError, "Malformed Credential"),
            (InvalidChallengeError, "Invalid Challenge"),
            (VerificationFailedError, "Verification Failed"),
            (PaymentExpiredError, "Payment Expired"),
            (PaymentInsufficientError, "Payment Insufficient"),
            (PaymentMethodUnsupportedError, "Method Unsupported"),
            (PaymentActionRequiredError, "Payment Action Required"),
            (PaymentRequiredError, "Payment Required"),
            (BadRequestError, "Bad Request"),
        ],
        ids=lambda cls: cls.__name__ if isinstance(cls, type) else cls,
    )
    def test_auto_title(self, cls: type, expected_title: str) -> None:
        assert cls.title == expected_title


class TestSubclassInstantiation:
    def test_payment_outcome_unknown_preserves_context(self) -> None:
        challenge = type("Challenge", (), {"id": "challenge-id"})()
        cause = TimeoutError("lost response")
        credential = object()
        request = object()

        error = PaymentOutcomeUnknownError(
            challenge,
            cause,
            credential=credential,
            request=request,
        )

        assert "Do not blindly retry" in str(error)
        assert error.challenge is challenge
        assert error.cause is cause
        assert error.credential is credential
        assert error.request is request

    def test_payment_required_with_args(self) -> None:
        err = PaymentRequiredError(realm="api.example.com", description="Monthly quota")
        assert "api.example.com" in str(err)
        assert "Monthly quota" in str(err)

    def test_payment_required_no_args(self) -> None:
        err = PaymentRequiredError()
        assert "Payment is required" in str(err)

    def test_malformed_credential_with_reason(self) -> None:
        err = MalformedCredentialError(reason="bad base64")
        assert "bad base64" in str(err)

    def test_malformed_credential_no_reason(self) -> None:
        err = MalformedCredentialError()
        assert "malformed" in str(err).lower()

    def test_invalid_challenge_with_id_and_reason(self) -> None:
        err = InvalidChallengeError(challenge_id="ch-99", reason="expired")
        assert "ch-99" in str(err)
        assert "expired" in str(err)

    def test_invalid_challenge_no_args(self) -> None:
        err = InvalidChallengeError()
        assert "invalid" in str(err).lower()

    def test_verification_failed_with_reason(self) -> None:
        err = VerificationFailedError(reason="wrong amount")
        assert "wrong amount" in str(err)

    def test_verification_failed_no_reason(self) -> None:
        err = VerificationFailedError()
        assert "verification failed" in str(err).lower()

    def test_payment_expired_with_timestamp(self) -> None:
        err = PaymentExpiredError(expires="2024-01-01T00:00:00Z")
        assert "2024-01-01" in str(err)

    def test_payment_expired_no_args(self) -> None:
        err = PaymentExpiredError()
        assert "expired" in str(err).lower()

    def test_invalid_payload_with_reason(self) -> None:
        err = InvalidPayloadError(reason="missing hash")
        assert "missing hash" in str(err)

    def test_invalid_payload_no_reason(self) -> None:
        err = InvalidPayloadError()
        assert "invalid" in str(err).lower()

    def test_bad_request_with_reason(self) -> None:
        err = BadRequestError(reason="missing field")
        assert err.status == 400
        assert "missing field" in str(err)

    def test_bad_request_no_reason(self) -> None:
        err = BadRequestError()
        assert "Bad request" in str(err)

    def test_payment_insufficient_with_reason(self) -> None:
        err = PaymentInsufficientError(reason="need 100, got 50")
        assert "need 100" in str(err)

    def test_payment_insufficient_no_reason(self) -> None:
        err = PaymentInsufficientError()
        assert "insufficient" in str(err).lower()

    def test_method_unsupported_with_method(self) -> None:
        err = PaymentMethodUnsupportedError(method="stripe")
        assert err.status == 400
        assert "stripe" in str(err)
        assert err.type.endswith("/method-unsupported")
        assert err.title == "Method Unsupported"

    def test_method_unsupported_no_args(self) -> None:
        err = PaymentMethodUnsupportedError()
        assert "not supported" in str(err)

    def test_payment_action_required_with_reason(self) -> None:
        err = PaymentActionRequiredError(reason="3DS needed")
        assert "3DS needed" in str(err)

    def test_payment_action_required_no_reason(self) -> None:
        err = PaymentActionRequiredError()
        assert "requires action" in str(err)


class TestRetryAfter:
    def test_retry_after(self) -> None:
        assert VerificationFailedError().retry_after is None
        assert VerificationFailedError(retry_after=5).retry_after == 5
        # Retry-After carries whole, non-negative seconds.
        assert VerificationFailedError(retry_after=1.2).retry_after == 2
        assert VerificationFailedError(retry_after=-3).retry_after == 0
        assert VerificationFailedError(retry_after=float("nan")).retry_after is None
        assert VerificationError("settlement pending", retry_after=30).retry_after == 30
        # Retry-After is a header, never a Problem Details member.
        assert (
            VerificationFailedError(retry_after=5).to_problem_details()
            == VerificationFailedError().to_problem_details()
        )

    def test_custom_error_sets_retry_after(self) -> None:
        class SettlementPendingError(PaymentError):
            pass

        error = SettlementPendingError("pending")
        assert error.retry_after is None
        error.retry_after = 2.5
        assert error.retry_after == 3


class TestHintDefaults:
    def test_payment_required_has_wallet_hint(self) -> None:
        err = PaymentRequiredError()
        details = err.to_problem_details()
        assert details["hint"] == (
            "Use a supported wallet to pay for this resource using one of the supported "
            "payment methods returned in the WWW-Authenticate header. "
            "See https://mpp.dev/tools/wallet.md"
        )

    def test_malformed_credential_has_hint(self) -> None:
        err = MalformedCredentialError()
        details = err.to_problem_details()
        assert details["hint"] == (
            "Use a supported wallet to construct valid credentials for one of the supported "
            "payment methods returned in the WWW-Authenticate header. "
            "See https://mpp.dev/tools/wallet.md"
        )

    def test_method_unsupported_has_wallet_hint(self) -> None:
        err = PaymentMethodUnsupportedError()
        details = err.to_problem_details()
        assert details["hint"] == (
            "Use a supported wallet to pay for this resource using one of the supported "
            "payment methods returned in the WWW-Authenticate header. "
            "See https://mpp.dev/tools/wallet.md"
        )

    def test_other_errors_have_no_hint(self) -> None:
        for cls in (
            InvalidChallengeError,
            VerificationFailedError,
            PaymentExpiredError,
            InvalidPayloadError,
            BadRequestError,
            PaymentInsufficientError,
            PaymentActionRequiredError,
        ):
            err = cls()
            details = err.to_problem_details()
            assert "hint" not in details, f"{cls.__name__} should not have a hint"


class TestSubclassProblemDetails:
    def test_subclass_problem_details_has_correct_type(self) -> None:
        """Subclass to_problem_details() should use auto-generated type URI."""
        err = InvalidPayloadError(reason="bad")
        details = err.to_problem_details(challenge_id="ch-1")
        assert details["type"].endswith("/invalid-payload")
        assert details["status"] == 402
        assert isinstance(details["status"], int)
        assert details["challengeId"] == "ch-1"
        assert "bad" in details["detail"]

    def test_bad_request_status_in_problem_details(self) -> None:
        """BadRequestError should have status 400 in problem details."""
        err = BadRequestError(reason="invalid")
        details = err.to_problem_details()
        assert details["status"] == 400
        assert isinstance(details["status"], int)


class TestServerErrorMapping:
    @pytest.mark.parametrize(
        ("error", "status", "type_uri", "title", "code", "detail"),
        [
            (
                VerificationError("Transaction reverted"),
                402,
                _VERIFICATION_FAILED,
                "Verification Failed",
                "verification_failed",
                "Transaction reverted",
            ),
            (
                CredentialReplayedError(),
                402,
                _INVALID_CHALLENGE,
                "Invalid Challenge",
                "credential_replayed",
                "Payment verification failed: Credential has already been used.",
            ),
            (
                CredentialReplayedError("Transaction hash already used"),
                402,
                _INVALID_CHALLENGE,
                "Invalid Challenge",
                "credential_replayed",
                "Payment verification failed: Transaction hash already used.",
            ),
            (
                InternalPaymentError(),
                500,
                "https://paymentauth.org/problems/internal-payment-error",
                "Internal Payment Error",
                "internal_payment_error",
                "An internal payment error occurred.",
            ),
        ],
        ids=["verification", "replay-default", "replay-reason", "internal"],
    )
    def test_problem_details(
        self, error: PaymentError, status: int, type_uri: str, title: str, code: str, detail: str
    ) -> None:
        assert error.to_problem_details() == {
            "type": type_uri,
            "title": title,
            "status": status,
            "code": code,
            "detail": detail,
        }

    def test_credential_replayed_is_an_invalid_challenge_problem(self) -> None:
        reason = "Transaction hash already used"
        details = {"code": "already_used"}
        expected = VerificationFailedError(reason, details=details).to_problem_details("ch")
        assert CredentialReplayedError(reason, details=details).to_problem_details("ch") == {
            **expected,
            "type": _INVALID_CHALLENGE,
            "title": "Invalid Challenge",
            "status": 402,
            "code": "credential_replayed",
        }

    def test_internal_error_keeps_cause_out_of_problem_details(self) -> None:
        cause = RuntimeError("request to https://rpc.example.com/?key=secret-key failed")
        try:
            raise InternalPaymentError() from cause
        except InternalPaymentError as raised:
            error = raised

        assert error.__cause__ is cause
        assert error.to_problem_details("challenge-id") == (
            InternalPaymentError().to_problem_details("challenge-id")
        )
        assert "secret-key" not in str(error)
        assert "secret-key" not in str(error.to_problem_details())

    def test_verification_errors_are_verification_failed(self) -> None:
        assert issubclass(VerificationError, VerificationFailedError)
        assert issubclass(CredentialReplayedError, VerificationError)
        assert not issubclass(InternalPaymentError, VerificationFailedError)


def test_payment_simulation_error_round_trips_through_pickle_and_copy() -> None:
    import copy
    import pickle

    from mpp.errors import PaymentSimulationError

    cause = RuntimeError("insufficient fee token balance")
    error = PaymentSimulationError(
        "Payment verification failed: insufficient fee token balance.",
        phase="sponsored",
        sender="0x00000000000000000000000000000000000000a1",
        fee_payer="0x00000000000000000000000000000000000000f1",
        payment_token="0x20c0000000000000000000000000000000000001",
        details={"reason": "simulation"},
    )
    error.__cause__ = cause

    for restored in (pickle.loads(pickle.dumps(error)), copy.copy(error)):
        assert type(restored) is PaymentSimulationError
        assert str(restored) == str(error)
        assert (
            restored.phase,
            restored.sender,
            restored.fee_payer,
            restored.payment_token,
            restored.details,
        ) == (
            "sponsored",
            "0x00000000000000000000000000000000000000a1",
            "0x00000000000000000000000000000000000000f1",
            "0x20c0000000000000000000000000000000000001",
            {"reason": "simulation"},
        )


class TestErrorCodes:
    """Stable error codes (mppx MppxError.code, Errors.find and Errors.code)."""

    @pytest.mark.parametrize(
        ("error", "expected"),
        [
            (PaymentRequiredError(), "payment_required"),
            (MalformedCredentialError(), "malformed_credential"),
            (InvalidChallengeError(), "invalid_challenge"),
            (VerificationFailedError(), "verification_failed"),
            (VerificationError("reverted"), "verification_failed"),
            (InternalPaymentError(), "internal_payment_error"),
            (PaymentExpiredError(), "payment_expired"),
            (InvalidPayloadError(), "invalid_payload"),
            (BadRequestError(), "bad_request"),
            (PaymentInsufficientError(), "payment_insufficient"),
            (PaymentMethodUnsupportedError(), "method_unsupported"),
            (PaymentActionRequiredError(), "payment_action_required"),
            (InsufficientBalanceError(), "session.insufficient_balance"),
            (CredentialReplayedError(), "credential_replayed"),
            (MultipleCredentialsError(), "multiple_credentials"),
        ],
    )
    def test_code_on_error_and_problem_details(self, error: PaymentError, expected: str) -> None:
        assert isinstance(error, MppError)
        assert error.code == expected
        assert error.to_problem_details()["code"] == expected

    def test_custom_problem_type_uses_last_segment(self) -> None:
        class QuotaExceededError(PaymentError):
            type = "https://example.com/problems/quota-exceeded"

        assert QuotaExceededError("over quota").code == "quota_exceeded"

    def test_nested_core_problem_type_is_dotted(self) -> None:
        class ChannelNotFound(PaymentError):
            type = "https://paymentauth.org/problems/session/channel-not-found"

        assert ChannelNotFound("missing").code == "session.channel_not_found"

    def test_instance_code_overrides_default(self) -> None:
        error = VerificationFailedError()
        error.code = "custom.code"
        assert error.code == "custom.code"
        assert error.to_problem_details()["code"] == "custom.code"
        assert VerificationFailedError().code == "verification_failed"

    def test_replay_problem_differs_from_invalid_challenge_only_in_code(self) -> None:
        replayed = CredentialReplayedError().to_problem_details("ch")
        invalid = InvalidChallengeError().to_problem_details("ch")
        replayed.pop("detail")
        invalid.pop("detail")
        assert replayed["code"] == "credential_replayed"
        assert {**replayed, "code": "invalid_challenge"} == invalid

    def test_find_and_code_follow_cause_chain(self) -> None:
        inner = VerificationFailedError("bad signature")
        try:
            try:
                raise inner
            except VerificationFailedError as e:
                raise RuntimeError("wrapped") from e
        except RuntimeError as outer:
            wrapped = outer

        assert errors.find(wrapped, VerificationFailedError) is inner
        assert errors.code(wrapped) == "verification_failed"
        assert errors.find(wrapped, CredentialReplayedError) is None

    def test_find_follows_cause_attribute(self) -> None:
        inner = InternalPaymentError()
        outer = RuntimeError("wrapped")
        outer.cause = inner  # type: ignore[attr-defined]
        assert errors.find(outer, InternalPaymentError) is inner
        assert errors.code(outer) == "internal_payment_error"

    def test_find_starts_with_the_error_itself(self) -> None:
        error = CredentialReplayedError()
        assert errors.find(error, VerificationFailedError) is error
        assert errors.code(error) == "credential_replayed"

    def test_code_ignores_non_mpp_errors(self) -> None:
        assert errors.code(ConnectionResetError("reset")) is None
        assert errors.code(None) is None
        assert errors.code("not an error") is None
        assert errors.find(None, PaymentError) is None

    def test_code_is_none_for_an_error_without_one(self) -> None:
        class CodelessError(MppError):
            pass

        assert errors.code(MppError("bare")) is None
        assert errors.code(CodelessError("x")) is None
        wrapped = CodelessError("outer")
        wrapped.__cause__ = VerificationFailedError()
        assert errors.code(wrapped) is None

    def test_non_string_subclass_code_is_not_sent(self) -> None:
        class StatusError(PaymentError):
            type = "https://example.com/problems/quota-exceeded"
            code = 429  # pyright: ignore

        class AssignedError(PaymentError):
            def __init__(self) -> None:
                super().__init__("assigned")
                self.code = {"provider": "x"}  # pyright: ignore[reportAttributeAccessIssue]

        assert StatusError("slow down").to_problem_details()["code"] == "quota_exceeded"
        assert AssignedError().to_problem_details()["code"] == "assigned"
        assert errors.code(StatusError("slow down")) is None

    def test_cyclic_cause_chain_stops(self) -> None:
        first = RuntimeError("first")
        second = RuntimeError("second")
        first.__cause__ = second
        second.__cause__ = first
        assert errors.code(first) is None
        assert errors.find(first, ValueError) is None


class TestOperatorErrorCodes:
    """Codes on errors that are not Problem Details (mppx operator error codes)."""

    def test_codes(self) -> None:
        from mpp.errors import (
            LegacyUnicodeEscapedChallengeError,
            OfferUnavailableError,
            PaymentLimitExceededError,
            SpendingLimitExceededError,
            ZoneSettlementPendingError,
        )
        from mpp.methods.tempo.session._configurable import (
            ConfigurableVouchersUnsupportedError,
            SignerConfigChangedError,
        )

        address = "0x0000000000000000000000000000000000000001"
        cases: list[tuple[MppError, str]] = [
            (PaymentSimulationError(phase="sponsored"), "tempo.simulation_failed"),
            (LegacyUnicodeEscapedChallengeError(), "legacy_unicode_escaped_challenge"),
            (
                ConfigurableVouchersUnsupportedError(signer=address),
                "tempo.configurable_vouchers_unsupported",
            ),
            (
                SignerConfigChangedError(signer=address, reason="RootKeyRetired"),
                "tempo.signer_config_changed",
            ),
            (SpendingLimitExceededError(address), "tempo.spending_limit_exceeded"),
            (
                ZoneSettlementPendingError(challenge_id="id", zone_id=3),
                "tempo.zone_settlement_pending",
            ),
            (PaymentLimitExceededError("amount"), "payment_limit_exceeded"),
            (OfferUnavailableError("amount under 0.01"), "offer_unavailable"),
        ]
        for error, expected in cases:
            assert isinstance(error, MppError)
            assert error.code == expected
            assert errors.code(error) == expected

    def test_limit_errors_are_not_payment_errors(self) -> None:
        from mpp.errors import PaymentLimitExceededError, SpendingLimitExceededError
        from mpp.methods.tempo.session._configurable import (
            ConfigurableVouchersUnsupportedError,
            SignerConfigChangedError,
        )

        for cls in (
            PaymentLimitExceededError,
            SpendingLimitExceededError,
            SignerConfigChangedError,
            ConfigurableVouchersUnsupportedError,
        ):
            assert issubclass(cls, MppError)
            assert not issubclass(cls, PaymentError)
        assert issubclass(ConfigurableVouchersUnsupportedError, ValueError)

    def test_simulation_error_keeps_verification_failed_problem(self) -> None:
        error = PaymentSimulationError("Payment verification failed.", phase="sender")
        assert error.code == "tempo.simulation_failed"
        assert error.to_problem_details() == VerificationError().to_problem_details()

    def test_simulation_error_sends_an_assigned_code(self) -> None:
        error = PaymentSimulationError(phase="sender")
        error.code = "custom.code"
        assert error.code == "custom.code"
        assert error.to_problem_details()["code"] == "custom.code"

    def test_code_and_find_reach_a_simulation_error_behind_an_internal_error(self) -> None:
        simulation = PaymentSimulationError(phase="sender")
        try:
            raise InternalPaymentError() from simulation
        except InternalPaymentError as raised:
            error = raised

        assert error.code == "internal_payment_error"
        assert errors.code(error) == "internal_payment_error"
        assert errors.code(error.__cause__) == "tempo.simulation_failed"
        found = errors.find(error, PaymentSimulationError)
        assert found is not None
        assert found.phase == "sender"


class TestVerificationFailedReason:
    def test_reason_is_kept_without_prefix(self) -> None:
        assert VerificationFailedError("transaction reverted").reason == "transaction reverted"
        assert VerificationFailedError().reason is None
        assert CredentialReplayedError().reason == "Credential has already been used"
        assert VerificationError("Transaction reverted").reason == "Transaction reverted"
