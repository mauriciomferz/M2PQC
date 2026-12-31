from __future__ import annotations

import secrets
import time
from typing import Any, Callable, Protocol

from .errors import ServiceError
from .models import Identity
from .pqc_token import verify_hybrid_token
from .token_repository import TokenRecord, token_digest


REVOCATION_REASONS = {
    "key-compromise", "superseded", "cessation-of-operation", "privilege-withdrawn",
}


class TokenVault(Protocol):
    def issue(
        self, *, subject: str, issuer: str, audience: str,
        lifetime_seconds: int, now: int, token_id: str,
    ) -> str: ...

    def public_document(self) -> dict[str, Any]: ...


class TokenLifecycleService:
    """Authenticated, tenant-scoped, single-use hybrid token lifecycle.

    Public-key verification remains reusable. Only this service's verify operation
    combines cryptographic verification with an atomic persistent consumption.
    """

    def __init__(
        self, repository: Any, vault: TokenVault, *, issuer: str, audience: str,
        default_lifetime_seconds: int = 300, max_lifetime_seconds: int = 3600,
        clock: Callable[[], float] = time.time,
        pqc_verify: Callable[[bytes, bytes, bytes], bool] | None = None,
        token_id_factory: Callable[[], str] | None = None,
    ) -> None:
        for name, value in (("issuer", issuer), ("audience", audience)):
            if not isinstance(value, str) or not value.isascii() or not 1 <= len(value) <= 256:
                raise ServiceError(503, "TOKEN_SERVICE_CONFIGURATION_INVALID", f"Token {name} configuration is invalid.")
            if any(ord(character) < 0x21 or ord(character) > 0x7E for character in value):
                raise ServiceError(503, "TOKEN_SERVICE_CONFIGURATION_INVALID", f"Token {name} configuration is invalid.")
        if (
            isinstance(default_lifetime_seconds, bool) or not isinstance(default_lifetime_seconds, int)
            or isinstance(max_lifetime_seconds, bool) or not isinstance(max_lifetime_seconds, int)
            or not 1 <= default_lifetime_seconds <= max_lifetime_seconds <= 86_400
        ):
            raise ServiceError(503, "TOKEN_SERVICE_CONFIGURATION_INVALID", "Token lifetime configuration is invalid.")
        self.repository = repository
        self.vault = vault
        self.issuer = issuer
        self.audience = audience
        self.default_lifetime_seconds = default_lifetime_seconds
        self.max_lifetime_seconds = max_lifetime_seconds
        self.clock = clock
        self.pqc_verify = pqc_verify
        self.token_id_factory = token_id_factory or (lambda: f"m2pqc-{secrets.token_urlsafe(24)}")

    def _now(self) -> int:
        return int(self.clock())

    @staticmethod
    def _require_role(identity: Identity, role: str) -> None:
        if role not in identity.roles:
            raise ServiceError(
                403, "TOKEN_ROLE_REQUIRED", f"This operation requires the server-assigned {role} role.",
            )

    @staticmethod
    def _body(body: Any, allowed: set[str]) -> dict[str, Any]:
        if not isinstance(body, dict) or set(body) - allowed:
            raise ServiceError(400, "TOKEN_REQUEST_INVALID", "The token request contains unsupported fields.")
        return body

    def _cryptographic_verify(self, token: str, now: int) -> dict[str, Any]:
        return verify_hybrid_token(
            token, self.vault.public_document(), expected_issuer=self.issuer,
            expected_audience=self.audience, now=now, pqc_verify=self.pqc_verify,
        )

    @staticmethod
    def _claims_match(record: TokenRecord, verified: dict[str, Any]) -> bool:
        claims = verified["payload"]
        return (
            verified["keyId"] == record.key_id
            and claims["jti"] == record.jti
            and claims["sub"] == record.subject
            and claims["iss"] == record.issuer
            and claims["aud"] == record.audience
            and claims["iat"] == record.issued_at
            and claims["nbf"] == record.not_before
            and claims["exp"] == record.expires_at
        )

    def issue(self, identity: Identity, body: Any) -> tuple[dict[str, Any], int]:
        self._require_role(identity, "token-issuer")
        value = self._body(body, {"lifetimeSeconds"})
        lifetime = value.get("lifetimeSeconds", self.default_lifetime_seconds)
        if (
            isinstance(lifetime, bool) or not isinstance(lifetime, int)
            or not 1 <= lifetime <= self.max_lifetime_seconds
        ):
            raise ServiceError(
                400, "TOKEN_LIFETIME_INVALID",
                f"lifetimeSeconds must be an integer between 1 and {self.max_lifetime_seconds}.",
            )
        now = self._now()
        token = self.vault.issue(
            subject=identity.actor_id, issuer=self.issuer, audience=self.audience,
            lifetime_seconds=lifetime, now=now, token_id=self.token_id_factory(),
        )
        verified = self._cryptographic_verify(token, now)
        claims = verified["payload"]
        record = TokenRecord(
            jti=claims["jti"], token_sha256=token_digest(token), key_id=verified["keyId"],
            tenant_id=identity.tenant_id, subject=identity.actor_id,
            issuer=self.issuer, audience=self.audience,
            issued_at=claims["iat"], not_before=claims["nbf"], expires_at=claims["exp"],
            state="active", version=1, created_at=now,
        )
        self.repository.register_token(record, actor_kind=identity.kind)
        return {"token": token, **record.to_dict(now=now)}, record.version

    def _located_active(self, identity: Identity, body: Any) -> tuple[str, str, TokenRecord, int]:
        value = self._body(body, {"token"})
        token = value.get("token")
        if not isinstance(token, str) or not token or len(token) > 16 * 1024 or not token.isascii():
            raise ServiceError(422, "TOKEN_INVALID", "A bounded ASCII hybrid token is required.")
        digest = token_digest(token)
        record = self.repository.token_by_digest(digest, identity.tenant_id)
        return token, digest, record, self._now()

    def verify(self, identity: Identity, body: Any) -> tuple[dict[str, Any], int]:
        self._require_role(identity, "token-verifier")
        token, digest, record, now = self._located_active(identity, body)
        if record.state != "active":
            raise self.repository._token_state_error(record)
        verified = self._cryptographic_verify(token, now)
        if not self._claims_match(record, verified):
            raise ServiceError(503, "TOKEN_STATE_INVALID", "Persisted token claims do not match the signed token.")
        consumed = self.repository.consume_token(
            digest, identity.tenant_id, actor_id=identity.actor_id,
            actor_kind=identity.kind, now=now,
        )
        return {"verified": True, **consumed.to_dict(now=now)}, consumed.version

    def introspect(self, identity: Identity, body: Any) -> tuple[dict[str, Any], int]:
        if not identity.roles.intersection({"token-issuer", "token-verifier", "token-revoker"}):
            raise ServiceError(403, "TOKEN_ROLE_REQUIRED", "Token introspection requires an authorized token lifecycle role.")
        _token, _digest, record, now = self._located_active(identity, body)
        active = record.state == "active" and record.not_before <= now < record.expires_at
        return {"active": active, **record.to_dict(now=now)}, record.version

    def revoke(
        self, identity: Identity, jti: str, body: Any, *, expected_version: int,
    ) -> tuple[dict[str, Any], int]:
        self._require_role(identity, "token-revoker")
        value = self._body(body, {"reason"})
        reason = value.get("reason")
        if reason not in REVOCATION_REASONS:
            raise ServiceError(
                400, "TOKEN_REVOCATION_REASON_INVALID",
                "reason must be key-compromise, superseded, cessation-of-operation, or privilege-withdrawn.",
            )
        revoked = self.repository.revoke_token(
            jti, identity.tenant_id, expected_version=expected_version,
            actor_id=identity.actor_id, actor_kind=identity.kind,
            reason=reason, now=self._now(),
        )
        return revoked.to_dict(now=self._now()), revoked.version
