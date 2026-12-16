"""TIP-1165 pre-authorized signatures (viem `tempo/internal/preAuthorized.ts`).

A pre-authorized signature bundles an access key's Keychain signature with the root
key's signed key authorization for that key, so a verifier can accept a key the chain
has not registered yet. On the wire it is
``rlp([keychainSignature, [authorization, rootSignature]]) || MAGIC``.
"""

from __future__ import annotations

from typing import Any, NamedTuple

from eth_abi.abi import encode
from eth_hash.auto import keccak

from mpp.methods.tempo import _rlp

MAGIC = bytes.fromhex("1165" * 16)
"""The 32-byte suffix that marks a pre-authorized signature."""

SIGNATURE_VERIFIER = "0x5165300000000000000000000000000000000000"

VERIFY_SELECTOR = keccak(b"verify(address,bytes32,bytes)")[:4].hex()
IS_ADMIN_KEY_SELECTOR = keccak(b"isAdminKey(address,address)")[:4].hex()
IS_WITNESS_BURNED_SELECTOR = keccak(b"isKeyAuthorizationWitnessBurned(address,bytes32)")[:4].hex()

# Primitive key types: secp256k1, P256 and WebAuthn.
_PRIMITIVE_KEY_TYPES = (0, 1, 2)
# Most spending limits the transaction pool accepts in a key authorization.
_MAX_LIMITS = 256
# Most call scope targets, selector rules per target and recipients per rule.
_MAX_SCOPES = 64
_MAX_LIMIT = 2**128 - 1
_MAX_TRANSACTION_GAS = 30_000_000
_BASE_TRANSACTION_GAS = 21_000
_KEY_SLOT_GAS = 20_000
# TIP-20 selectors a recipient-constrained rule may name: transfer, approve, transferWithMemo.
_CONSTRAINED_SELECTORS = (
    bytes.fromhex("a9059cbb"),
    bytes.fromhex("095ea7b3"),
    bytes.fromhex("95777d59"),
)
_TIP20_PREFIX = bytes.fromhex("20c0")
_ZERO_ADDRESS = "0x" + "00" * 20


class SelectorRule(NamedTuple):
    """A call scope's selector rule; empty ``recipients`` allows any recipient."""

    selector: bytes
    recipients: tuple[str, ...]


class Scope(NamedTuple):
    """A call scope target and its selector rules (none allows any selector)."""

    target: str
    rules: tuple[SelectorRule, ...]


class PreAuthorized(NamedTuple):
    """An unwrapped pre-authorized signature. Addresses are lowercase 0x-hex."""

    keychain: bytes
    """The serialized Keychain signature envelope."""
    user: str
    """The account the Keychain signature signs for."""
    inner: Any
    """The access key's primitive signature (a pytempo signature)."""
    chain_id: int
    key_type: int
    key_id: str
    expiry: int | None
    limits: tuple[tuple[str, int], ...] | None
    scopes: tuple[Scope, ...] | None
    witness: bytes | None
    is_admin: bool
    account: str | None
    root_signature: bytes
    """The root key's primitive signature over :attr:`sign_payload`."""
    sign_payload: bytes
    """``keccak256(rlp(authorization))``, the digest the root key signs."""


def is_pre_authorized(signature: str) -> bool:
    """Whether ``signature`` (0x-hex) ends with the pre-authorized signature suffix."""
    raw = _hex_bytes(signature)
    return raw is not None and len(raw) > len(MAGIC) and raw.endswith(MAGIC)


def unwrap(signature: str) -> PreAuthorized | None:
    """Strictly decode a pre-authorized signature, or return ``None``.

    Only an exact encoding decodes, as viem requires, so no other bytes carry the same
    signature. Root signatures other than secp256k1, P256 and WebAuthn are declined.
    """
    raw = _hex_bytes(signature)
    if raw is None or len(raw) <= len(MAGIC) or not raw.endswith(MAGIC):
        return None
    try:
        return _unwrap(raw[: -len(MAGIC)])
    except Exception:
        # Any decode failure, including RecursionError from deeply nested RLP, declines.
        return None


def _unwrap(body: bytes) -> PreAuthorized:
    # pytempo ships no type information.
    import pytempo.keychain  # pyright: ignore[reportMissingTypeStubs]
    import pytempo.signatures  # pyright: ignore[reportMissingTypeStubs]

    keychain_module: Any = pytempo.keychain
    signatures: Any = pytempo.signatures

    # pyrlp decodes strictly: it rejects trailing bytes and non-canonical lengths.
    decoded = _rlp.decode(body)
    if not isinstance(decoded, list) or len(decoded) != 2:  # pyright: ignore[reportUnknownArgumentType]
        raise ValueError("expected an RLP list of two items")
    keychain_raw, signed = _bytes(decoded[0]), _list(decoded[1])
    if len(signed) != 2:
        raise ValueError("key authorization is not signed")

    keychain: Any = keychain_module.KeychainSignature.from_bytes(keychain_raw)
    if bytes(keychain.to_bytes()) != keychain_raw:
        raise ValueError("keychain signature is not canonical")

    root_signature = _bytes(signed[1])
    root: Any = signatures.parse_primitive(root_signature)
    if bytes(root.to_bytes()) != root_signature:
        raise ValueError("root signature is not canonical")

    authorization = _list(signed[0])
    if not 3 <= len(authorization) <= 9:
        raise ValueError("invalid key authorization length")
    key_type = _int(authorization[1])
    if key_type not in _PRIMITIVE_KEY_TYPES:
        raise ValueError("unsupported key type")
    tail = authorization[3:]
    # Trailing-canonical: a trailing placeholder would not encode back to the same bytes.
    if tail and tail[-1] == b"":
        raise ValueError("non-canonical key authorization")

    def slot(index: int) -> Any:
        return tail[index] if index < len(tail) and tail[index] != b"" else None

    expiry_raw, limits_raw, scopes_raw = slot(0), slot(1), slot(2)
    witness_raw, is_admin_raw, account_raw = slot(3), slot(4), slot(5)
    expiry = None if expiry_raw is None else _int(expiry_raw, bits=64)
    witness = None if witness_raw is None else _bytes(witness_raw, size=32)
    if is_admin_raw is not None and is_admin_raw != b"\x01":
        raise ValueError("invalid admin marker")

    return PreAuthorized(
        keychain=keychain_raw,
        user="0x" + bytes(keychain.root_account).hex(),
        inner=keychain.inner,
        chain_id=_int(authorization[0], bits=64),
        key_type=key_type,
        key_id=_address(authorization[2]),
        expiry=expiry,
        limits=None if limits_raw is None else _limits(limits_raw),
        scopes=None if scopes_raw is None else _scopes(scopes_raw),
        witness=witness,
        is_admin=is_admin_raw is not None,
        account=None if account_raw is None else _address(account_raw),
        root_signature=root_signature,
        sign_payload=keccak(_rlp.encode(authorization)),
    )


def _limits(item: Any) -> tuple[tuple[str, int], ...]:
    limits: list[tuple[str, int]] = []
    for entry in _list(item):
        fields = _list(entry)
        if len(fields) not in (2, 3):
            raise ValueError("invalid token limit")
        # A zero period is omitted on the wire.
        if len(fields) == 3 and _int(fields[2], bits=64) == 0:
            raise ValueError("non-canonical token limit period")
        limits.append((_address(fields[0]), _int(fields[1], bits=256)))
    return tuple(limits)


def _scopes(item: Any) -> tuple[Scope, ...]:
    scopes: list[Scope] = []
    targets: set[str] = set()
    for entry in _list(item):
        fields = _list(entry)
        if len(fields) != 2:
            raise ValueError("invalid call scope")
        target = _address(fields[0])
        # A repeated target would not encode back to the same bytes.
        if target in targets:
            raise ValueError("repeated call scope target")
        targets.add(target)
        rules: list[SelectorRule] = []
        for rule in _list(fields[1]):
            rule_fields = _list(rule)
            if len(rule_fields) != 2:
                raise ValueError("invalid selector rule")
            recipients = tuple(_address(r) for r in _list(rule_fields[1]))
            rules.append(SelectorRule(_bytes(rule_fields[0]), recipients))
        scopes.append(Scope(target, tuple(rules)))
    return tuple(scopes)


def is_registrable(auth: PreAuthorized, account: str) -> bool:
    """Whether the key authorization passes the stateless checks of ``authorizeKey``
    and the transaction pool (viem ``isRegistrable``)."""
    account = account.lower()
    if auth.key_id == _ZERO_ADDRESS:
        return False
    if auth.account is not None and auth.account != account:
        return False
    if auth.is_admin:
        return False
    if auth.limits is not None:
        if len(auth.limits) > _MAX_LIMITS:
            return False
        if len({token for token, _ in auth.limits}) != len(auth.limits):
            return False
        if any(limit > _MAX_LIMIT for _, limit in auth.limits):
            return False
    scopes = auth.scopes or ()
    if len(scopes) > _MAX_SCOPES:
        return False
    selector_count = 0
    recipient_count = 0
    for scope in scopes:
        if scope.target == _ZERO_ADDRESS or len(scope.rules) > _MAX_SCOPES:
            return False
        if len({rule.selector for rule in scope.rules}) != len(scope.rules):
            return False
        for rule in scope.rules:
            if len(rule.selector) != 4:
                return False
            if not rule.recipients:
                continue
            if len(rule.recipients) > _MAX_SCOPES:
                return False
            if not bytes.fromhex(scope.target[2:]).startswith(_TIP20_PREFIX):
                return False
            if rule.selector not in _CONSTRAINED_SELECTORS:
                return False
            if _ZERO_ADDRESS in rule.recipients:
                return False
            if len(set(rule.recipients)) != len(rule.recipients):
                return False
        selector_count += len(scope.rules)
        recipient_count += sum(len(rule.recipients) for rule in scope.rules)
    # The call scope surcharge alone can exceed the transaction gas cap, so no
    # transaction could carry the authorization.
    surcharge = 5_000 + 7_000 * len(scopes) + 7_000 * selector_count + 5_000 * recipient_count
    return _BASE_TRANSACTION_GAS + _KEY_SLOT_GAS + surcharge <= _MAX_TRANSACTION_GAS


def is_signed_by_key(auth: PreAuthorized, *, account: str, digest: bytes) -> bool:
    """Whether the Keychain's inner signature is the authorized key's, of its type, over
    the Keychain V2 digest ``keccak256(0x04 || digest || account)``."""
    # pytempo ships no type information.
    import pytempo.signatures  # pyright: ignore[reportMissingTypeStubs]

    signatures: Any = pytempo.signatures
    try:
        signed: Any = signatures.recover_primitive(
            signatures.keychain_v2_hash(digest, account), auth.inner
        )
    except ValueError:  # InvalidSignatureError is a ValueError
        return False
    key_id, key_type = signed
    return str(key_id).lower() == auth.key_id and int(key_type) == auth.key_type


def encode_verify(signer: str, digest: bytes, signature: bytes) -> str:
    """Calldata for ``SignatureVerifier.verify(address,bytes32,bytes)``."""
    return (
        "0x"
        + VERIFY_SELECTOR
        + encode(["address", "bytes32", "bytes"], [signer, digest, signature]).hex()
    )


def encode_is_admin_key(account: str, key_id: str) -> str:
    """Calldata for ``AccountKeychain.isAdminKey(address,address)``."""
    return "0x" + IS_ADMIN_KEY_SELECTOR + encode(["address", "address"], [account, key_id]).hex()


def encode_is_witness_burned(account: str, witness: bytes) -> str:
    """Calldata for ``AccountKeychain.isKeyAuthorizationWitnessBurned(address,bytes32)``."""
    return (
        "0x" + IS_WITNESS_BURNED_SELECTOR + encode(["address", "bytes32"], [account, witness]).hex()
    )


def _hex_bytes(value: str) -> bytes | None:
    if not value.startswith(("0x", "0X")):
        return None
    try:
        return bytes.fromhex(value[2:])
    except ValueError:
        return None


def _bytes(item: Any, *, size: int | None = None) -> bytes:
    if not isinstance(item, bytes) or (size is not None and len(item) != size):
        raise ValueError("expected RLP bytes")
    return item


def _list(item: Any) -> list[Any]:
    if not isinstance(item, list):
        raise ValueError("expected an RLP list")
    return item  # pyright: ignore[reportUnknownVariableType]


def _int(item: Any, *, bits: int = 8) -> int:
    raw = _bytes(item)
    # A canonical RLP integer has no leading zero byte.
    if raw[:1] == b"\x00" or len(raw) * 8 > bits:
        raise ValueError("non-canonical RLP integer")
    return int.from_bytes(raw, "big")


def _address(item: Any) -> str:
    return "0x" + _bytes(item, size=20).hex()
