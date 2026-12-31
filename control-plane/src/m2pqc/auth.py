from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import Path
import threading
import time
from typing import Any, Callable
from urllib.request import HTTPRedirectHandler, Request, build_opener

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils

from .errors import ServiceError
from .models import Identity

MAX_TOKEN_BYTES = 16_384
MAX_JWKS_BYTES = 1_048_576


def _b64url(value: str, *, max_bytes: int = 16_384) -> bytes:
    if not isinstance(value, str) or not value or "=" in value:
        raise ValueError("invalid base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid base64url") from exc
    if not raw or len(raw) > max_bytes or _b64url_encode(raw) != value:
        raise ValueError("non-canonical base64url")
    return raw


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _json_object(raw: bytes) -> dict[str, Any]:
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    if not isinstance(value, dict):
        raise ValueError("expected JSON object")
    return value


def _integer(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not float(value).is_integer():
        raise ValueError(f"{name} must be numeric")
    return int(value)


def _string_set(value: Any, name: str) -> frozenset[str]:
    if not isinstance(value, list) or not value:
        raise ValueError(f"{name} must be a non-empty array")
    if any(not isinstance(item, str) or not item or len(item) > 128 for item in value):
        raise ValueError(f"{name} contains an invalid value")
    return frozenset(value)


@dataclass(frozen=True)
class JWTSettings:
    issuer: str
    audience: str
    allowed_algorithms: frozenset[str]
    max_lifetime_seconds: int = 3600
    clock_skew_seconds: int = 60

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "JWTSettings":
        algorithms = _string_set(value.get("allowedAlgorithms"), "allowedAlgorithms")
        if not algorithms.issubset({"RS256", "PS256", "ES256", "EdDSA"}):
            raise ValueError("unsupported JWT algorithm")
        issuer = value.get("issuer")
        audience = value.get("audience")
        if not isinstance(issuer, str) or not issuer.startswith("https://"):
            raise ValueError("issuer must be an HTTPS URL")
        if not isinstance(audience, str) or not audience:
            raise ValueError("audience is required")
        lifetime = value.get("maxLifetimeSeconds", 3600)
        skew = value.get("clockSkewSeconds", 60)
        if isinstance(lifetime, bool) or not isinstance(lifetime, int) or not 60 <= lifetime <= 86_400:
            raise ValueError("invalid maximum token lifetime")
        if isinstance(skew, bool) or not isinstance(skew, int) or not 0 <= skew <= 300:
            raise ValueError("invalid clock skew")
        return cls(issuer, audience, algorithms, lifetime, skew)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class JWKSCache:
    """HTTPS-only, bounded JWKS loader with TTL and explicit unknown-key refresh."""

    def __init__(self, uri: str, ttl_seconds: int = 300) -> None:
        if not uri.startswith("https://"):
            raise ValueError("JWKS URI must use HTTPS")
        self.uri = uri
        self.ttl_seconds = ttl_seconds
        self._expires = 0.0
        self._value: dict[str, Any] | None = None
        self._lock = threading.Lock()

    def __call__(self) -> dict[str, Any]:
        with self._lock:
            if self._value is not None and time.monotonic() < self._expires:
                return self._value
            return self._fetch()

    def refresh(self) -> dict[str, Any]:
        with self._lock:
            return self._fetch()

    def _fetch(self) -> dict[str, Any]:
        request = Request(self.uri, headers={"Accept": "application/json", "User-Agent": "M2PQC-JWKS/1"})
        try:
            with build_opener(_NoRedirect).open(request, timeout=5) as response:
                if response.status != 200:
                    raise ValueError("JWKS response status")
                content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
                if content_type != "application/json":
                    raise ValueError("JWKS content type")
                length = response.headers.get("Content-Length")
                if length is not None and int(length) > MAX_JWKS_BYTES:
                    raise ValueError("JWKS too large")
                raw = response.read(MAX_JWKS_BYTES + 1)
                if len(raw) > MAX_JWKS_BYTES:
                    raise ValueError("JWKS too large")
                value = _json_object(raw)
                if not isinstance(value.get("keys"), list) or not value["keys"]:
                    raise ValueError("JWKS keys missing")
        except Exception as exc:
            raise ServiceError(503, "IDENTITY_KEYSET_UNAVAILABLE", "OIDC signing keys are unavailable.", retryable=True) from exc
        self._value = value
        self._expires = time.monotonic() + self.ttl_seconds
        return value


def _public_key(jwk: dict[str, Any], algorithm: str):
    if jwk.get("use") not in (None, "sig") or jwk.get("alg") not in (None, algorithm):
        raise ValueError("JWK usage mismatch")
    operations = jwk.get("key_ops")
    if operations is not None and (operations != ["verify"]):
        raise ValueError("JWK operations mismatch")
    if any(name in jwk for name in ("d", "p", "q", "dp", "dq", "qi", "k", "oth")):
        raise ValueError("private JWK material is forbidden")
    if algorithm in {"RS256", "PS256"}:
        if jwk.get("kty") != "RSA":
            raise ValueError("RSA key required")
        n = int.from_bytes(_b64url(jwk["n"], max_bytes=1024), "big")
        e = int.from_bytes(_b64url(jwk["e"], max_bytes=16), "big")
        if n.bit_length() < 2048 or e < 3 or e % 2 == 0:
            raise ValueError("RSA parameters too weak")
        return rsa.RSAPublicNumbers(e, n).public_key()
    if algorithm == "ES256":
        if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
            raise ValueError("P-256 key required")
        x = int.from_bytes(_b64url(jwk["x"], max_bytes=32), "big")
        y = int.from_bytes(_b64url(jwk["y"], max_bytes=32), "big")
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    if algorithm == "EdDSA":
        if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
            raise ValueError("Ed25519 key required")
        return ed25519.Ed25519PublicKey.from_public_bytes(_b64url(jwk["x"], max_bytes=32))
    raise ValueError("algorithm not allowed")


def _verify_signature(public: Any, algorithm: str, signing_input: bytes, signature: bytes) -> None:
    if algorithm in {"RS256", "PS256"}:
        pad = padding.PKCS1v15() if algorithm == "RS256" else padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()), salt_length=32,
        )
        public.verify(signature, signing_input, pad, hashes.SHA256())
    elif algorithm == "ES256":
        if len(signature) != 64:
            raise InvalidSignature("invalid ES256 length")
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        public.verify(utils.encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256()))
    elif algorithm == "EdDSA":
        public.verify(signature, signing_input)
    else:
        raise InvalidSignature("algorithm not allowed")


class JWTVerifier:
    def __init__(
        self, settings: JWTSettings, jwks_loader: Callable[[], dict[str, Any]],
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.settings = settings
        self.jwks_loader = jwks_loader
        self.clock = clock

    def _matching_keys(self, kid: str, algorithm: str) -> list[dict[str, Any]]:
        document = self.jwks_loader()
        return [
            item for item in document.get("keys", [])
            if isinstance(item, dict) and item.get("kid") == kid and item.get("alg") in (None, algorithm)
        ]

    def verify(self, token: str, *, now: int | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
        try:
            if not isinstance(token, str) or not token or len(token.encode("ascii")) > MAX_TOKEN_BYTES:
                raise ValueError("token size")
            parts = token.split(".")
            if len(parts) != 3:
                raise ValueError("compact JWS required")
            encoded_header, encoded_claims, encoded_signature = parts
            header = _json_object(_b64url(encoded_header))
            claims = _json_object(_b64url(encoded_claims))
            signature = _b64url(encoded_signature, max_bytes=16_384)
            algorithm = header.get("alg")
            kid = header.get("kid")
            if algorithm not in self.settings.allowed_algorithms or algorithm == "none":
                raise ValueError("algorithm denied")
            if not isinstance(kid, str) or not 1 <= len(kid) <= 256 or header.get("crit") is not None:
                raise ValueError("key identifier or critical header")
            if header.get("b64") is not None or header.get("typ") not in (None, "JWT", "at+jwt"):
                raise ValueError("unsupported JWS header")
            matches = self._matching_keys(kid, algorithm)
            if not matches and hasattr(self.jwks_loader, "refresh"):
                self.jwks_loader.refresh()  # bounded cache loader; do not repeatedly fetch on failure
                matches = self._matching_keys(kid, algorithm)
            if len(matches) != 1:
                raise ValueError("exactly one verification key required")
            public = _public_key(matches[0], algorithm)
            _verify_signature(public, algorithm, f"{encoded_header}.{encoded_claims}".encode("ascii"), signature)

            current = int(self.clock()) if now is None else now
            issuer = claims.get("iss")
            audience = claims.get("aud")
            subject = claims.get("sub")
            if issuer != self.settings.issuer or not isinstance(subject, str) or not 1 <= len(subject) <= 256:
                raise ValueError("issuer or subject")
            audiences = [audience] if isinstance(audience, str) else audience
            if not isinstance(audiences, list) or self.settings.audience not in audiences:
                raise ValueError("audience")
            if any(not isinstance(item, str) for item in audiences):
                raise ValueError("audience")
            expiry = _integer(claims.get("exp"), "exp")
            issued_at = _integer(claims.get("iat"), "iat")
            not_before = _integer(claims.get("nbf"), "nbf") if "nbf" in claims else issued_at
            skew = self.settings.clock_skew_seconds
            if expiry <= current - skew or issued_at > current + skew or not_before > current + skew:
                raise ValueError("token time validity")
            if expiry < issued_at or expiry - issued_at > self.settings.max_lifetime_seconds:
                raise ValueError("token lifetime")
            return header, claims
        except (ValueError, TypeError, KeyError, UnicodeError, json.JSONDecodeError, InvalidSignature) as exc:
            raise ServiceError(401, "AUTHENTICATION_FAILED", "Bearer token validation failed.") from exc


@dataclass(frozen=True)
class PrincipalBinding:
    actor_id: str
    subject: str
    client_id: str
    identity: Identity
    mtls_required: bool


class PrincipalDirectory:
    """Server-owned authorization bindings; token scope claims never grant scope."""

    def __init__(self, bindings: list[PrincipalBinding]) -> None:
        self.by_actor: dict[str, PrincipalBinding] = {}
        self.by_principal: dict[tuple[str, str], PrincipalBinding] = {}
        for binding in bindings:
            if binding.actor_id in self.by_actor or (binding.subject, binding.client_id) in self.by_principal:
                raise ValueError("duplicate principal binding")
            self.by_actor[binding.actor_id] = binding
            self.by_principal[(binding.subject, binding.client_id)] = binding
        if not self.by_actor:
            raise ValueError("at least one principal binding is required")

    @classmethod
    def from_dict(cls, values: Any) -> "PrincipalDirectory":
        if not isinstance(values, list):
            raise ValueError("bindings must be an array")
        bindings = []
        for value in values:
            if not isinstance(value, dict):
                raise ValueError("binding must be an object")
            actor_id = value.get("actorId")
            subject = value.get("subject")
            client_id = value.get("clientId")
            kind = value.get("kind")
            tenant = value.get("tenantId")
            if any(not isinstance(item, str) or not item or len(item) > 256 for item in (actor_id, subject, client_id, tenant)):
                raise ValueError("binding identity fields are required")
            if tenant.startswith("_"):
                raise ValueError("tenant namespace is reserved")
            if kind not in {"human", "workload"}:
                raise ValueError("binding kind")
            environments = _string_set(value.get("environments"), "environments")
            projects = _string_set(value.get("projects"), "projects")
            roles = _string_set(value.get("roles"), "roles")
            if kind == "workload" and not roles.intersection({"signing-requester", "certificate-requester", "token-issuer", "token-verifier"}):
                raise ValueError("workload binding requires an authorized requester or token role")
            if kind == "human" and not roles.intersection({
                "signing-approver", "certificate-approver", "certificate-revoker", "audit-reader",
                "token-issuer", "token-verifier", "token-revoker",
            }):
                raise ValueError("human binding requires an authorized role")
            factory = Identity.human if kind == "human" else Identity.workload
            identity = factory(actor_id, tenant, set(environments), set(projects), set(roles))
            mtls_required = value.get("mtlsRequired", kind == "workload")
            if not isinstance(mtls_required, bool):
                raise ValueError("mtlsRequired must be boolean")
            bindings.append(PrincipalBinding(actor_id, subject, client_id, identity, mtls_required))
        return cls(bindings)

    def bind(self, claims: dict[str, Any]) -> PrincipalBinding:
        client_id = claims.get("azp", claims.get("client_id"))
        if not isinstance(client_id, str) or not client_id:
            raise ServiceError(401, "AUTHENTICATION_FAILED", "Authorized client identity is missing.")
        binding = self.by_principal.get((claims.get("sub"), client_id))
        if binding is None:
            raise ServiceError(403, "PRINCIPAL_NOT_AUTHORIZED", "Authenticated principal has no server-owned authorization binding.")
        return binding

    def lookup(self, actor_id: str) -> Identity:
        try:
            return self.by_actor[actor_id].identity
        except KeyError as exc:
            raise ServiceError(503, "IDENTITY_UNAVAILABLE", "Original requester identity is unavailable.") from exc


class ProductionAuth:
    """OIDC authentication with optional certificate-bound workload tokens.

    The trusted private edge must terminate and authorize mTLS, strip this header
    from external requests, and forward only the verified certificate SHA-256.
    The application server must not be directly reachable by untrusted clients.
    """

    def __init__(self, verifier: JWTVerifier, directory: PrincipalDirectory) -> None:
        self.verifier = verifier
        self.directory = directory

    @classmethod
    def from_config(cls, path: Path) -> "ProductionAuth":
        try:
            raw = path.read_bytes()
            if len(raw) > 262_144:
                raise ValueError("configuration too large")
            config = _json_object(raw)
            settings = JWTSettings.from_dict(config)
            jwks_uri = config.get("jwksUri")
            if not isinstance(jwks_uri, str):
                raise ValueError("jwksUri is required")
            directory = PrincipalDirectory.from_dict(config.get("bindings"))
            return cls(JWTVerifier(settings, JWKSCache(jwks_uri)), directory)
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            raise ServiceError(503, "IDENTITY_CONFIGURATION_INVALID", "Production identity configuration is invalid.") from exc

    def authenticate(self, authorization: str | None, mtls_certificate_sha256: str | None = None) -> Identity:
        if not authorization or not authorization.startswith("Bearer "):
            raise ServiceError(401, "AUTHENTICATION_REQUIRED", "A bearer identity is required.")
        _, claims = self.verifier.verify(authorization.removeprefix("Bearer "))
        binding = self.directory.bind(claims)
        if binding.mtls_required:
            if not isinstance(mtls_certificate_sha256, str) or len(mtls_certificate_sha256) != 64:
                raise ServiceError(403, "MTLS_BINDING_REQUIRED", "A verified mTLS client certificate is required.")
            try:
                certificate_hash = bytes.fromhex(mtls_certificate_sha256)
                confirmation = claims.get("cnf", {})
                confirmed_hash = _b64url(confirmation["x5t#S256"], max_bytes=32)
            except (ValueError, KeyError, TypeError) as exc:
                raise ServiceError(403, "MTLS_BINDING_REQUIRED", "Token certificate confirmation is invalid.") from exc
            if len(confirmed_hash) != 32 or not hmac.compare_digest(certificate_hash, confirmed_hash):
                raise ServiceError(403, "MTLS_BINDING_MISMATCH", "Token and mTLS client certificate do not match.")
        return binding.identity

    def lookup(self, actor_id: str) -> Identity:
        return self.directory.lookup(actor_id)


def certificate_sha256(certificate_der: bytes) -> str:
    return hashlib.sha256(certificate_der).hexdigest()
