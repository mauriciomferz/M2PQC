from __future__ import annotations

from abc import ABC, abstractmethod
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

from .errors import ServiceError


class HSM(ABC):
    """Narrow signing boundary; no export operation is exposed."""

    @abstractmethod
    def sign(self, key_id: str, message: bytes, mechanism: str) -> bytes:
        raise NotImplementedError

    @abstractmethod
    def public_key(self, key_id: str) -> bytes:
        raise NotImplementedError

    @abstractmethod
    def ready(self) -> bool:
        raise NotImplementedError


class DevelopmentSoftwareHSM(HSM):
    """Executable development double, NOT PQC and NOT HSM-equivalent.

    Private keys are stored in a local development directory solely so the domain
    workflows can be exercised. Production must replace this class with a reviewed
    PKCS#11/provider adapter and non-exportable HSM objects.
    """

    def __init__(self, key_directory: Path) -> None:
        self.key_directory = key_directory
        self.key_directory.mkdir(parents=True, exist_ok=True)
        self._keys: dict[str, Ed25519PrivateKey] = {}
        self.sign_operations: dict[str, int] = {}
        for key_id in ("dev-artifact-signing", "dev-builder", "dev-receipt", "dev-transparency", "dev-ca"):
            path = self.key_directory / f"{key_id}.pem"
            if path.exists():
                key = serialization.load_pem_private_key(path.read_bytes(), password=None)
                if not isinstance(key, Ed25519PrivateKey):
                    raise ServiceError(503, "DEVELOPMENT_KEY_INVALID", "Development key has the wrong type.")
            else:
                key = Ed25519PrivateKey.generate()
                data = key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
                descriptor = os.open(path, flags, 0o600)
                with os.fdopen(descriptor, "wb") as handle:
                    handle.write(data)
            self._keys[key_id] = key

    def sign(self, key_id: str, message: bytes, mechanism: str) -> bytes:
        if mechanism != "Ed25519":
            raise ServiceError(403, "MECHANISM_DENIED", "The development adapter permits only its declared Ed25519 profile.")
        try:
            key = self._keys[key_id]
        except KeyError as exc:
            raise ServiceError(403, "KEY_DENIED", "Key is not available to this adapter.") from exc
        self.sign_operations[key_id] = self.sign_operations.get(key_id, 0) + 1
        return key.sign(message)

    def public_key(self, key_id: str) -> bytes:
        try:
            key = self._keys[key_id]
        except KeyError as exc:
            raise ServiceError(404, "KEY_NOT_FOUND", "Development public key is unavailable.") from exc
        return key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def verify(self, key_id: str, message: bytes, signature: bytes) -> bool:
        try:
            public = serialization.load_pem_public_key(self.public_key(key_id))
            if not isinstance(public, Ed25519PublicKey):
                return False
            public.verify(signature, message)
            return True
        except (InvalidSignature, ValueError):
            return False

    def ready(self) -> bool:
        return True


class UnavailableHSM(HSM):
    """Default runtime behavior when no reviewed HSM adapter is configured."""

    def sign(self, key_id: str, message: bytes, mechanism: str) -> bytes:
        raise ServiceError(503, "HSM_NOT_CONFIGURED", "No reviewed HSM adapter is configured; software fallback is forbidden.", retryable=True)

    def public_key(self, key_id: str) -> bytes:
        raise ServiceError(503, "HSM_NOT_CONFIGURED", "No reviewed HSM adapter is configured.", retryable=True)

    def ready(self) -> bool:
        return False
