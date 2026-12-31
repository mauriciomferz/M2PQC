from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any
import uuid

from .errors import ServiceError

EVIDENCE_REFERENCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$")
MAX_EVIDENCE_BYTES = 16 * 1024 * 1024


def _reference(value: str) -> str:
    if not isinstance(value, str) or not EVIDENCE_REFERENCE.fullmatch(value):
        raise ServiceError(400, "EVIDENCE_REFERENCE_INVALID", "Evidence reference must be a bounded single object name.")
    return value


class EvidenceStore(ABC):
    @abstractmethod
    def put(self, reference: str, data: bytes) -> str:
        raise NotImplementedError

    @abstractmethod
    def get(self, reference: str, max_bytes: int = MAX_EVIDENCE_BYTES) -> bytes:
        raise NotImplementedError


class LocalEvidenceStore(EvidenceStore):
    """Development-only immutable-name store; not an immutable compliance backend."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)

    def put(self, reference: str, data: bytes) -> str:
        reference = _reference(reference)
        if not isinstance(data, bytes) or len(data) > MAX_EVIDENCE_BYTES:
            raise ServiceError(413, "EVIDENCE_TOO_LARGE", "Evidence exceeds the local object limit.")
        path = self.root / reference
        try:
            existing = path.read_bytes()
        except FileNotFoundError:
            existing = None
        except OSError as exc:
            raise ServiceError(503, "EVIDENCE_UNAVAILABLE", "Development evidence cannot be read.", retryable=True) from exc
        if existing is not None:
            if existing != data:
                raise ServiceError(409, "EVIDENCE_NAME_CONFLICT", "An evidence name cannot be reused for different content.")
            return f"evidence://{reference}"
        temporary = self.root / f".{reference}.{uuid.uuid4().hex}.tmp"
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.link(temporary, path)
            except FileExistsError:
                if path.read_bytes() != data:
                    raise ServiceError(409, "EVIDENCE_NAME_CONFLICT", "An evidence name cannot be reused for different content.")
            temporary.unlink()
            return f"evidence://{reference}"
        except ServiceError:
            try:
                temporary.unlink()
            except OSError:
                pass
            raise
        except OSError as exc:
            try:
                temporary.unlink()
            except OSError:
                pass
            raise ServiceError(503, "EVIDENCE_UNAVAILABLE", "Development evidence cannot be written.", retryable=True) from exc

    def get(self, reference: str, max_bytes: int = MAX_EVIDENCE_BYTES) -> bytes:
        reference = _reference(reference)
        try:
            with (self.root / reference).open("rb") as handle:
                raw = handle.read(max_bytes + 1)
        except OSError as exc:
            raise ServiceError(503, "EVIDENCE_UNAVAILABLE", "Evidence object is unavailable.", retryable=True) from exc
        if len(raw) > max_bytes:
            raise ServiceError(413, "EVIDENCE_TOO_LARGE", "Evidence object exceeds the retrieval limit.")
        return raw


class S3ImmutableEvidenceStore(EvidenceStore):
    """S3-compatible Object Lock adapter with required versioning and compliance retention.

    The bucket policy, IAM/workload identity, KMS, retention, and provider behavior
    must still be qualified in the target environment. This adapter refuses ordinary
    unversioned/unlocked buckets instead of treating them as immutable evidence.
    """

    def __init__(
        self, bucket: str, prefix: str, retention_days: int, client: Any,
        *, kms_key_id: str | None = None,
    ) -> None:
        if not isinstance(bucket, str) or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket):
            raise ServiceError(503, "EVIDENCE_CONFIGURATION_INVALID", "Evidence bucket name is invalid.")
        if not isinstance(prefix, str) or len(prefix) > 512 or prefix.startswith("/") or ".." in prefix.split("/"):
            raise ServiceError(503, "EVIDENCE_CONFIGURATION_INVALID", "Evidence key prefix is invalid.")
        if isinstance(retention_days, bool) or not isinstance(retention_days, int) or not 1 <= retention_days <= 36_500:
            raise ServiceError(503, "EVIDENCE_CONFIGURATION_INVALID", "Object Lock retention must be between 1 and 36500 days.")
        self.bucket = bucket
        self.prefix = prefix.strip("/")
        self.retention_days = retention_days
        self.client = client
        self.kms_key_id = kms_key_id

    @classmethod
    def from_config(cls, config: Any) -> "S3ImmutableEvidenceStore":
        try:
            if not isinstance(config, dict) or config.get("type") != "s3-object-lock":
                raise ValueError("evidence store type")
            try:
                import boto3
            except ImportError as exc:
                raise ServiceError(
                    503, "EVIDENCE_DRIVER_UNAVAILABLE",
                    "S3 Object Lock evidence requires the optional boto3 dependency.", retryable=True,
                ) from exc
            endpoint = config.get("endpointUrl")
            if endpoint is not None and (not isinstance(endpoint, str) or not endpoint.startswith("https://")):
                raise ValueError("evidence endpoint must use HTTPS")
            session = boto3.session.Session(region_name=config.get("region"))
            client = session.client("s3", endpoint_url=endpoint)
            store = cls(
                config.get("bucket"), config.get("prefix", ""), config.get("retentionDays"), client,
                kms_key_id=config.get("kmsKeyId"),
            )
            store.validate_backend()
            return store
        except ServiceError:
            raise
        except Exception as exc:
            raise ServiceError(503, "EVIDENCE_CONFIGURATION_INVALID", "Immutable evidence configuration is invalid.") from exc

    def _key(self, reference: str) -> str:
        reference = _reference(reference)
        return f"{self.prefix}/{reference}" if self.prefix else reference

    def validate_backend(self) -> None:
        try:
            versioning = self.client.get_bucket_versioning(Bucket=self.bucket)
            locking = self.client.get_object_lock_configuration(Bucket=self.bucket)
            if versioning.get("Status") != "Enabled" or locking.get("ObjectLockConfiguration", {}).get("ObjectLockEnabled") != "Enabled":
                raise ServiceError(503, "EVIDENCE_IMMUTABILITY_INVALID", "Evidence bucket requires versioning and Object Lock before startup.")
        except ServiceError:
            raise
        except Exception as exc:
            raise ServiceError(503, "EVIDENCE_CONFIGURATION_INVALID", "Evidence bucket immutability cannot be verified.") from exc

    def _head(self, key: str) -> dict[str, Any]:
        try:
            value = self.client.head_object(Bucket=self.bucket, Key=key)
        except Exception as exc:
            raise ServiceError(503, "EVIDENCE_UNAVAILABLE", "Immutable evidence metadata is unavailable.", retryable=True) from exc
        if value.get("ObjectLockMode") != "COMPLIANCE" or value.get("ObjectLockRetainUntilDate") is None:
            raise ServiceError(503, "EVIDENCE_IMMUTABILITY_INVALID", "Evidence object lacks verified compliance retention.")
        return value

    def put(self, reference: str, data: bytes) -> str:
        reference = _reference(reference)
        if not isinstance(data, bytes) or len(data) > MAX_EVIDENCE_BYTES:
            raise ServiceError(413, "EVIDENCE_TOO_LARGE", "Evidence exceeds the object limit.")
        key = self._key(reference)
        digest = hashlib.sha256(data).hexdigest()
        try:
            existing = self.client.get_object(Bucket=self.bucket, Key=key)
        except Exception as exc:
            response = getattr(exc, "response", {})
            code = response.get("Error", {}).get("Code") if isinstance(response, dict) else None
            if not isinstance(exc, KeyError) and code not in {"404", "NoSuchKey", "NotFound"}:
                raise ServiceError(503, "EVIDENCE_UNAVAILABLE", "Existing evidence state cannot be determined safely.", retryable=True) from exc
            existing = None
        if existing is not None:
            try:
                raw = existing["Body"].read(MAX_EVIDENCE_BYTES + 1)
                if hashlib.sha256(raw).hexdigest() != digest or existing.get("Metadata", {}).get("sha256") != digest:
                    raise ServiceError(409, "EVIDENCE_NAME_CONFLICT", "An evidence name cannot be reused for different content.")
                self._head(key)
                return f"evidence://{reference}"
            except ServiceError:
                raise
            except Exception as exc:
                raise ServiceError(503, "EVIDENCE_UNAVAILABLE", "Existing immutable evidence cannot be verified.", retryable=True) from exc
        retain_until = datetime.now(timezone.utc) + timedelta(days=self.retention_days)
        parameters = {
            "Bucket": self.bucket, "Key": key, "Body": data,
            "Metadata": {"sha256": digest}, "ObjectLockMode": "COMPLIANCE",
            "ObjectLockRetainUntilDate": retain_until,
        }
        if self.kms_key_id:
            parameters.update({"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": self.kms_key_id})
        try:
            response = self.client.put_object(**parameters)
            if not response.get("VersionId"):
                raise ServiceError(503, "EVIDENCE_IMMUTABILITY_INVALID", "Evidence bucket did not return a required object version.")
            self._head(key)
        except ServiceError:
            raise
        except Exception as exc:
            raise ServiceError(503, "EVIDENCE_PUBLICATION_FAILED", "Immutable evidence publication failed.", retryable=True) from exc
        return f"evidence://{reference}"

    def get(self, reference: str, max_bytes: int = MAX_EVIDENCE_BYTES) -> bytes:
        key = self._key(_reference(reference))
        try:
            response = self.client.get_object(Bucket=self.bucket, Key=key)
            length = response.get("ContentLength")
            if length is not None and length > max_bytes:
                raise ServiceError(413, "EVIDENCE_TOO_LARGE", "Evidence object exceeds the retrieval limit.")
            raw = response["Body"].read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise ServiceError(413, "EVIDENCE_TOO_LARGE", "Evidence object exceeds the retrieval limit.")
            digest = hashlib.sha256(raw).hexdigest()
            if response.get("Metadata", {}).get("sha256") != digest:
                raise ServiceError(503, "EVIDENCE_INTEGRITY_INVALID", "Evidence content does not match its stored digest.")
            self._head(key)
            return raw
        except ServiceError:
            raise
        except Exception as exc:
            raise ServiceError(503, "EVIDENCE_UNAVAILABLE", "Immutable evidence cannot be retrieved and verified.", retryable=True) from exc
