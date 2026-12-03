"""Pydantic schemas for Tempo payment requests and credentials."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    RootModel,
    StrictInt,
    model_serializer,
    model_validator,
)

from mpp._typing import is_list, is_mapping
from mpp._units import parse_units
from mpp.methods import Method

ChargeMode = Literal["push", "pull"]
"""How a charge settles: the client broadcasts (``push``) or the server does (``pull``)."""


MAX_SPLITS = 10
"""Most splits a charge request may name (mppx's charge request schema)."""


class Split(BaseModel):
    """A single split in a split payment."""

    amount: str
    recipient: str
    memo: str | None = None


def _split_amount(amount: str) -> int:
    """A split's base-unit amount, which must be a non-negative integer string."""
    if not isinstance(amount, str) or not amount.isdigit():
        raise ValueError("Invalid splits")
    return int(amount)


FIXED_ATTRIBUTION_MEMO_ERROR = "Fixed split memos must not use MPP attribution; omit the memo"


def is_fixed_attribution_memo(memo: object) -> bool:
    """Return whether a fixed split ``memo`` uses the MPP attribution format."""
    from mpp.methods.tempo._attribution import is_mpp_memo

    if not isinstance(memo, str):
        return False
    try:
        raw = bytes.fromhex(memo.removeprefix("0x"))
    except ValueError:
        return False  # Calldata encoding reports malformed hex.
    return is_mpp_memo("0x" + raw.hex())


def reject_fixed_attribution_memos(request: Mapping[str, Any]) -> None:
    """Refuse a charge request whose fixed split memos use MPP attribution.

    Such a split transfer could also pay the challenge its memo names. Checked
    before a server issues a challenge and before a client pays one. Parsing
    stays permissive, so credentials for outstanding challenges fail
    verification with ``CredentialReplayedError``.
    """
    details = request.get("methodDetails")
    if not is_mapping(details):
        return
    splits = details.get("splits")
    if not is_list(splits):
        return
    for split in splits:
        if is_mapping(split) and is_fixed_attribution_memo(split.get("memo")):
            raise ValueError(FIXED_ATTRIBUTION_MEMO_ERROR)


def comparable_charge_request(request: Mapping[str, Any]) -> dict[str, Any]:
    """Return a charge request in the form a server issues it, refusing nothing.

    Equivalent requests compare equal in this form, so a credential for a Challenge an
    earlier release issued still matches the route's current request:

    - an empty ``splits`` list is dropped (an unsplit charge, as :class:`ChargeInput`
      issues it);
    - ``feePayer`` is dropped from a request that offers no pull mode: a sponsored charge
      is paid by pull, so a push-only one is never sponsored;
    - ``push`` is dropped from a positive sponsored charge that accepts no Zones or has
      splits: its hash credentials are refused (req-tempo-charge-031), and a server lists
      the modes it supports unless it supports both (req-tempo-charge-005). A Zone
      withdrawal travels under push, so an unsplit charge that accepts Zones keeps it
      (Zone credentials are refused for a split charge).
    """
    details = request.get("methodDetails")
    if not is_mapping(details):
        return dict(request)
    details = dict(details)
    if details.get("splits") == []:
        del details["splits"]
    modes = details.get("supportedModes")
    if details.get("feePayer") and is_list(modes) and "pull" not in modes:
        del details["feePayer"]
    zone_payable = details.get("zones") is not None and not details.get("splits")
    if details.get("feePayer") is True and not zone_payable and _positive(request):
        if modes is None:
            details["supportedModes"] = ["pull"]
        elif is_list(modes) and "push" in modes:
            details["supportedModes"] = [mode for mode in modes if mode != "push"]
    return {**request, "methodDetails": details}


def issuable_charge_request(request: Mapping[str, Any]) -> dict[str, Any]:
    """Return a charge request a server can verify every credential for, before issuing it.

    The request's :func:`comparable_charge_request` form; more than :data:`MAX_SPLITS`
    splits raise.
    """
    request = comparable_charge_request(request)
    details = request.get("methodDetails")
    splits = details.get("splits") if is_mapping(details) else None
    if is_list(splits) and len(splits) > MAX_SPLITS:
        raise ValueError(f"Invalid splits: name at most {MAX_SPLITS}")
    return request


def _positive(request: Mapping[str, Any]) -> bool:
    """Whether a charge amount is above zero (a zero amount is paid with a proof)."""
    try:
        return int(request.get("amount", 0)) > 0
    except (OverflowError, TypeError, ValueError):
        return False


def reject_unpayable_charge_details(request: Mapping[str, Any]) -> None:
    """Refuse, before paying, a charge request whose details the server refuses to verify.

    ``splits`` must name at most :data:`MAX_SPLITS` splits (an empty list, which an
    earlier release issued, is an unsplit charge servers settle), and ``feePayer`` must
    be a boolean (a server would read another value as sponsored, then refuse a pushed
    payment).
    """
    details = request.get("methodDetails")
    if not is_mapping(details):
        return
    splits = details.get("splits")
    if is_list(splits) and len(splits) > MAX_SPLITS:
        raise ValueError(f"Invalid splits: name at most {MAX_SPLITS}")
    fee_payer = details.get("feePayer")
    if fee_payer is not None and not isinstance(fee_payer, bool):
        raise ValueError("Challenge feePayer must be a boolean.")


def _zone_id(zone_id: int) -> int:
    from mpp.methods.tempo._zone import is_id

    if not is_id(zone_id):
        raise ValueError("Invalid Zone ID")
    return zone_id


ZoneId = Annotated[StrictInt, AfterValidator(_zone_id)]
"""A Zone ID: a positive integer below the Zone chain IDs (``421700000``)."""

Zones = Literal[True] | Annotated[list[ZoneId], Field(min_length=1)]
"""Zones a charge accepts withdrawals from: Zone IDs, or ``True`` for any Zone."""


class MethodDetails(BaseModel):
    """Method-specific details for Tempo charge requests."""

    chainId: int = 4217
    feePayer: bool = False
    machineTokenEnabled: bool | None = None
    splits: list[Split] | None = None
    supportedModes: Annotated[list[ChargeMode], Field(min_length=1)] | None = None
    zones: Zones | None = None


class ChargeRequest(BaseModel):
    """Request schema for the charge intent.

    Follows the IETF Payment Authentication Scheme spec for Tempo method.
    Expiry is conveyed exclusively via the challenge-level ``expires``
    auth-param, not inside the request body.
    """

    amount: str
    currency: Annotated[str, Field(pattern=r"^0x[a-fA-F0-9]+$")]
    recipient: Annotated[str, Field(pattern=r"^0x[a-fA-F0-9]+$")]
    description: str | None = None
    externalId: str | None = None
    methodDetails: MethodDetails = Field(default_factory=MethodDetails)


class HashCredentialPayload(BaseModel):
    """Credential payload when paying with a transaction hash."""

    type: Literal["hash"]
    hash: Annotated[str, Field(pattern=r"^0x[a-fA-F0-9]+$")]


class TransactionCredentialPayload(BaseModel):
    """Credential payload when paying with a signed transaction."""

    type: Literal["transaction"]
    signature: Annotated[str, Field(pattern=r"^0x[a-fA-F0-9]+$")]


class ProofCredentialPayload(BaseModel):
    """Credential payload for a zero-amount charge: an EIP-712 proof signature."""

    type: Literal["proof"]
    signature: Annotated[str, Field(pattern=r"^0x[a-fA-F0-9]+$")]


class ZoneCredentialPayload(BaseModel):
    """Credential payload for a charge paid by a Zone withdrawal settled on Tempo.

    ``hash`` is the Tempo transaction that settled the withdrawal, ``senderTag``
    identifies the withdrawal in it, and ``zoneId`` names the Zone it left.
    """

    type: Literal["zone"]
    hash: Annotated[str, Field(pattern=r"^0x[a-fA-F0-9]{64}$")]
    senderTag: Annotated[str, Field(pattern=r"^0x[a-fA-F0-9]{64}$")]
    zoneId: ZoneId


CredentialPayload = (
    HashCredentialPayload
    | TransactionCredentialPayload
    | ProofCredentialPayload
    | ZoneCredentialPayload
)


class ChargeInput(BaseModel):
    """Route input for a Tempo charge, serialized to its wire :class:`ChargeRequest`.

    ``amount`` is a decimal string converted to base units with ``decimals``;
    ``splits`` are already in base units. ``chain_id``, ``fee_payer``,
    ``machine_token_enabled``, ``splits`` and ``supported_modes`` serialize under
    ``methodDetails``, as does ``zones`` (the Zone IDs whose withdrawals may pay
    the charge, or ``True`` for any Zone on the charge's chain);
    ``extra`` is string metadata embedded in the request. Servers with a fee
    payer sponsor routes that leave ``fee_payer`` unset; ``False`` opts a route out.
    """

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    amount: str
    currency: Annotated[str, Field(pattern=r"^0x[a-fA-F0-9]+$")]
    recipient: Annotated[str, Field(pattern=r"^0x[a-fA-F0-9]+$")]
    decimals: int = 6
    chain_id: int | None = Field(default=None, alias="chainId")
    fee_payer: bool | None = Field(default=None, alias="feePayer")
    machine_token_enabled: bool | None = Field(default=None, alias="machineTokenEnabled")
    splits: list[Split] | None = None
    external_id: str | None = Field(default=None, alias="externalId")
    extra: dict[str, str] | None = None
    supported_modes: Annotated[list[ChargeMode], Field(min_length=1)] | None = Field(
        default=None, alias="supportedModes"
    )
    zones: Zones | None = None

    @model_validator(mode="after")
    def _check(self) -> ChargeInput:
        total = parse_units(self.amount, self.decimals)
        if self.splits is not None and len(self.splits) > MAX_SPLITS:
            raise ValueError(f"Invalid splits: name at most {MAX_SPLITS}")
        if self.splits:
            # As mppx's charge request schema: every split is positive and together
            # they leave the primary recipient something, so a zero amount has none.
            amounts = [_split_amount(split.amount) for split in self.splits]
            if any(a <= 0 for a in amounts) or sum(amounts) >= total:
                raise ValueError("Invalid splits")
        if any(is_fixed_attribution_memo(split.memo) for split in self.splits or ()):
            raise ValueError(FIXED_ATTRIBUTION_MEMO_ERROR)
        if self.machine_token_enabled:
            from mpp.methods.tempo import _machine_token

            if self.chain_id is not None and not _machine_token.is_supported(self.chain_id):
                raise ValueError(f"Machine tokens are not supported on chainId {self.chain_id}.")
            if self.currency.lower() == _machine_token.MACH.lower():
                raise ValueError(
                    "MACH cannot be advertised as a charge currency. Advertise the settlement "
                    "currency with machine_token_enabled=True."
                )
        return self

    @model_serializer
    def _wire(self) -> dict[str, Any]:
        details: dict[str, Any] = {}
        if self.splits:
            details["splits"] = [split.model_dump(exclude_none=True) for split in self.splits]
        # A sponsored charge is paid by pull, so a push-only route offers no fee payer.
        if self.fee_payer and (self.supported_modes is None or "pull" in self.supported_modes):
            details["feePayer"] = True
        if self.machine_token_enabled:
            details["machineTokenEnabled"] = True
        if self.chain_id is not None:
            details["chainId"] = self.chain_id
        if self.supported_modes is not None:
            details["supportedModes"] = list(self.supported_modes)
        if self.zones is not None:
            details["zones"] = True if self.zones is True else list(self.zones)
        wire: dict[str, Any] = {
            "amount": str(parse_units(self.amount, self.decimals)),
            "currency": self.currency,
            "recipient": self.recipient,
        }
        if self.external_id is not None:
            wire["externalId"] = self.external_id
        if self.extra is not None:
            wire["extra"] = dict(self.extra)
        if details:
            wire["methodDetails"] = details
        return wire


class ChargePayload(RootModel[Annotated[CredentialPayload, Field(discriminator="type")]]):
    """Charge credential payload: a pushed transaction ``hash``, a signed ``transaction``,
    a settled ``zone`` withdrawal, or, for a zero-amount charge, a ``proof`` signature."""


charge: Method[ChargeInput, ChargePayload] = Method(
    name="tempo", intent="charge", request_model=ChargeInput, payload_model=ChargePayload
)
"""The Tempo charge method: a one-time TIP-20 transfer."""
