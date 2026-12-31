from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import hashlib
import json
import re
import secrets
import time
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .errors import ServiceError
from .models import canonical_json
from .pqc_provider import NodeMLDSA65, PQC_CONTEXT


TOKEN_PREFIX = "m2pqc1"
TOKEN_TYPE = "m2pqc-token"
HYBRID_ALGORITHM = "Ed25519+ML-DSA-65"
PUBLIC_KEY_SCHEMA = "m2pqc-hybrid-token-key-v1"
CLASSICAL_DOMAIN = b"M2PQC-TOKEN-CLASSICAL-V1\x00"
PQC_DOMAIN = b"M2PQC-TOKEN-PQC-V1\x00"
MAX_TOKEN_BYTES = 16 * 1024
MAX_PAYLOAD_BYTES = 8 * 1024
MAX_LIFETIME_SECONDS = 24 * 60 * 60
_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
_CLAIM = re.compile(r"^[\x21-\x7e]{1,256}$")
_KEY_ID = re.compile(r"^[a-z0-9][a-z0-9-]{7,127}$")


def _reject(_message: str = "The hybrid token is invalid.") -> None:
    raise ServiceError(422, "TOKEN_INVALID", _message)


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64url_decode(value: Any, maximum: int) -> bytes:
    if not isinstance(value, str) or not value or len(value) > maximum or not _B64URL.fullmatch(value):
        _reject()
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ServiceError(422, "TOKEN_INVALID", "The hybrid token encoding is invalid.") from exc
    if _b64url_encode(raw) != value:
        _reject("The hybrid token encoding is not canonical.")
    return raw


def _b64_decode(value: Any, expected: int) -> bytes:
    if not isinstance(value, str):
        _reject("The public verification document is invalid.")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ServiceError(422, "TOKEN_KEY_INVALID", "The public verification document is invalid.") from exc
    if base64.b64encode(raw).decode("ascii") != value or len(raw) != expected:
        raise ServiceError(422, "TOKEN_KEY_INVALID", "The public verification document is invalid.")
    return raw


def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _reject("Duplicate JSON members are forbidden.")
        result[key] = value
    return result


def _canonical_segment(segment: str, maximum: int) -> tuple[str, dict[str, Any]]:
    raw = _b64url_decode(segment, maximum)
    if len(raw) > maximum:
        _reject()
    try:
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_json_object,
            parse_constant=lambda _value: _reject("Non-finite JSON numbers are forbidden."),
        )
    except ServiceError:
        raise
    except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
        raise ServiceError(422, "TOKEN_INVALID", "The hybrid token JSON is invalid.") from exc
    if not isinstance(value, dict) or canonical_json(value) != raw:
        _reject("The hybrid token JSON must be canonical.")
    return segment, value


def _claim_string(value: Any) -> str:
    if not isinstance(value, str) or not _CLAIM.fullmatch(value):
        _reject("A token string claim is invalid.")
    return value


def _integer(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 2**53 - 1:
        _reject("A token time claim is invalid.")
    return value


def _validate_claims(payload: dict[str, Any]) -> None:
    if set(payload) != {"iss", "sub", "aud", "iat", "nbf", "exp", "jti"}:
        _reject("The token claim set is not the supported M2PQC profile.")
    for name in ("iss", "sub", "aud", "jti"):
        _claim_string(payload[name])
    issued = _integer(payload["iat"])
    not_before = _integer(payload["nbf"])
    expires = _integer(payload["exp"])
    if not issued <= not_before < expires or not 0 < expires - issued <= MAX_LIFETIME_SECONDS:
        _reject("The token validity window is invalid.")


def validate_public_key_document(value: Any) -> tuple[str, bytes, bytes]:
    if not isinstance(value, dict) or set(value) != {"schemaVersion", "keyId", "mode", "classical", "pqc"}:
        raise ServiceError(422, "TOKEN_KEY_INVALID", "The public verification document has an invalid schema.")
    if value["schemaVersion"] != PUBLIC_KEY_SCHEMA or value["mode"] != "hybrid":
        raise ServiceError(422, "TOKEN_KEY_INVALID", "The public verification document is not hybrid M2PQC v1.")
    key_id = value["keyId"]
    if not isinstance(key_id, str) or not _KEY_ID.fullmatch(key_id):
        raise ServiceError(422, "TOKEN_KEY_INVALID", "The public key identifier is invalid.")
    classical = value["classical"]
    pqc = value["pqc"]
    if not isinstance(classical, dict) or set(classical) != {"algorithm", "subjectPublicKeyInfo"}:
        raise ServiceError(422, "TOKEN_KEY_INVALID", "The classical public key descriptor is invalid.")
    if not isinstance(pqc, dict) or set(pqc) != {"algorithm", "standard", "subjectPublicKeyInfo"}:
        raise ServiceError(422, "TOKEN_KEY_INVALID", "The PQC public key descriptor is invalid.")
    if classical["algorithm"] != "Ed25519" or pqc["algorithm"] != "ML-DSA-65" or pqc["standard"] != "FIPS 204":
        raise ServiceError(422, "TOKEN_KEY_INVALID", "The public verification algorithms are not the explicit hybrid profile.")
    classical_der = _b64_decode(classical["subjectPublicKeyInfo"], 44)
    pqc_der = _b64_decode(pqc["subjectPublicKeyInfo"], 1974)
    try:
        key = serialization.load_der_public_key(classical_der)
    except (TypeError, ValueError) as exc:
        raise ServiceError(422, "TOKEN_KEY_INVALID", "The Ed25519 public key is invalid.") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ServiceError(422, "TOKEN_KEY_INVALID", "The classical key is not Ed25519.")
    if not secrets.compare_digest(key_id, derive_key_id(classical_der, pqc_der)):
        raise ServiceError(422, "TOKEN_KEY_INVALID", "The key identifier is not bound to both public keys.")
    return key_id, classical_der, pqc_der


def public_key_document(key_id: str, classical_der: bytes, pqc_der: bytes) -> dict[str, Any]:
    value = {
        "schemaVersion": PUBLIC_KEY_SCHEMA,
        "keyId": key_id,
        "mode": "hybrid",
        "classical": {"algorithm": "Ed25519", "subjectPublicKeyInfo": base64.b64encode(classical_der).decode("ascii")},
        "pqc": {
            "algorithm": "ML-DSA-65", "standard": "FIPS 204",
            "subjectPublicKeyInfo": base64.b64encode(pqc_der).decode("ascii"),
        },
    }
    validate_public_key_document(value)
    return value


def derive_key_id(classical_der: bytes, pqc_der: bytes) -> str:
    digest = hashlib.sha256(b"M2PQC-HYBRID-KEY-V1\x00" + classical_der + pqc_der).hexdigest()[:24]
    return f"m2pqc-hybrid-{digest}"


@dataclass(frozen=True)
class PreparedToken:
    protected: str
    payload_segment: str
    classical_message: bytes
    pqc_message: bytes
    payload: dict[str, Any]

    def encode(self, classical_signature: bytes, pqc_signature: bytes) -> str:
        if len(classical_signature) != 64 or len(pqc_signature) != 3309:
            raise ServiceError(503, "TOKEN_SIGNING_FAILED", "A signing provider returned an invalid signature length.")
        return ".".join([
            TOKEN_PREFIX, self.protected, self.payload_segment,
            _b64url_encode(classical_signature), _b64url_encode(pqc_signature),
        ])


def prepare_token(
    key_id: str, *, subject: str, issuer: str, audience: str,
    lifetime_seconds: int = 300, now: int | None = None, token_id: str | None = None,
) -> PreparedToken:
    if not isinstance(key_id, str) or not _KEY_ID.fullmatch(key_id):
        raise ServiceError(400, "TOKEN_INPUT_INVALID", "The token key identifier is invalid.")
    if isinstance(lifetime_seconds, bool) or not isinstance(lifetime_seconds, int) or not 1 <= lifetime_seconds <= MAX_LIFETIME_SECONDS:
        raise ServiceError(400, "TOKEN_INPUT_INVALID", "The token lifetime must be between 1 second and 24 hours.")
    issued = int(time.time()) if now is None else _integer(now)
    payload = {
        "iss": _claim_string(issuer), "sub": _claim_string(subject), "aud": _claim_string(audience),
        "iat": issued, "nbf": issued, "exp": issued + lifetime_seconds,
        "jti": _claim_string(token_id or f"m2pqc-{secrets.token_urlsafe(18)}"),
    }
    _validate_claims(payload)
    header = {"alg": HYBRID_ALGORITHM, "kid": key_id, "mode": "hybrid", "typ": TOKEN_TYPE}
    protected, canonical_header = _canonical_segment(_b64url_encode(canonical_json(header)), 1024)
    if canonical_header != header:
        raise ServiceError(503, "TOKEN_SIGNING_FAILED", "The protected header could not be canonicalized.")
    payload_segment, canonical_payload = _canonical_segment(_b64url_encode(canonical_json(payload)), MAX_PAYLOAD_BYTES)
    if canonical_payload != payload:
        raise ServiceError(503, "TOKEN_SIGNING_FAILED", "The token payload could not be canonicalized.")
    signing_input = f"{TOKEN_PREFIX}.{protected}.{payload_segment}".encode("ascii")
    return PreparedToken(
        protected, payload_segment, CLASSICAL_DOMAIN + signing_input,
        PQC_DOMAIN + signing_input, payload,
    )


def verify_hybrid_token(
    token: str, public_document: dict[str, Any], *, expected_issuer: str, expected_audience: str,
    now: int | None = None, leeway_seconds: int = 0,
    pqc_verify: Callable[[bytes, bytes, bytes], bool] | None = None,
) -> dict[str, Any]:
    key_id, classical_der, pqc_der = validate_public_key_document(public_document)
    if not isinstance(token, str) or len(token.encode("utf-8", errors="ignore")) > MAX_TOKEN_BYTES or not token.isascii():
        _reject("The hybrid token exceeds its size or character limits.")
    segments = token.split(".")
    if len(segments) != 5 or segments[0] != TOKEN_PREFIX:
        _reject("The hybrid token must use the five-part m2pqc1 format.")
    protected, header = _canonical_segment(segments[1], 1024)
    payload_segment, payload = _canonical_segment(segments[2], MAX_PAYLOAD_BYTES)
    if set(header) != {"alg", "kid", "mode", "typ"} or header != {
        "alg": HYBRID_ALGORITHM, "kid": key_id, "mode": "hybrid", "typ": TOKEN_TYPE,
    }:
        _reject("The protected header does not match the required algorithm and key.")
    _validate_claims(payload)
    expected_issuer = _claim_string(expected_issuer)
    expected_audience = _claim_string(expected_audience)
    if payload["iss"] != expected_issuer or payload["aud"] != expected_audience:
        raise ServiceError(403, "TOKEN_CONTEXT_MISMATCH", "The token issuer or audience does not match this verifier.")
    instant = int(time.time()) if now is None else _integer(now)
    if isinstance(leeway_seconds, bool) or not isinstance(leeway_seconds, int) or not 0 <= leeway_seconds <= 30:
        raise ServiceError(400, "TOKEN_VERIFIER_INVALID", "Clock leeway must be an integer between 0 and 30 seconds.")
    if instant + leeway_seconds < payload["nbf"] or instant + leeway_seconds < payload["iat"]:
        raise ServiceError(403, "TOKEN_NOT_YET_VALID", "The token is not yet valid.")
    if instant >= payload["exp"] + leeway_seconds:
        raise ServiceError(403, "TOKEN_EXPIRED", "The token has expired.")
    classical_signature = _b64url_decode(segments[3], 128)
    pqc_signature = _b64url_decode(segments[4], 4608)
    if len(classical_signature) != 64 or len(pqc_signature) != 3309:
        raise ServiceError(422, "TOKEN_SIGNATURE_INVALID", "The hybrid token has an invalid signature length.")
    signing_input = f"{TOKEN_PREFIX}.{protected}.{payload_segment}".encode("ascii")
    try:
        public = serialization.load_der_public_key(classical_der)
        if not isinstance(public, Ed25519PublicKey):
            raise InvalidSignature()
        public.verify(classical_signature, CLASSICAL_DOMAIN + signing_input)
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise ServiceError(422, "TOKEN_SIGNATURE_INVALID", "Hybrid verification failed; both signatures are required.") from exc
    verify_pqc = pqc_verify or NodeMLDSA65().verify
    if not verify_pqc(pqc_der, PQC_DOMAIN + signing_input, pqc_signature):
        raise ServiceError(422, "TOKEN_SIGNATURE_INVALID", "Hybrid verification failed; both signatures are required.")
    return {"header": dict(header), "payload": dict(payload), "keyId": key_id, "mode": "hybrid", "pqcContext": PQC_CONTEXT.decode("ascii")}
