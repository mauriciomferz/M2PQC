from __future__ import annotations

import hashlib
from pathlib import Path
import re
import ssl
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener, HTTPSHandler

from .errors import ServiceError

OCI_REFERENCE = re.compile(
    r"^oci://([A-Za-z0-9.-]+(?::[0-9]{1,5})?)/([a-z0-9]+(?:[._/-][a-z0-9]+)*)@sha256:([a-f0-9]{64})$"
)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class OCIArtifactResolver:
    """Digest-pinned HTTPS OCI blob/provenance resolver with no redirects.

    Registry and repository are server-pinned. A request can select only an exact
    digest inside that repository; it cannot select a registry, tag, or proxy URL.
    """

    def __init__(
        self, registry: str, repository: str, *, ca_file: Path | None = None,
        token_file: Path | None = None, certificate_file: Path | None = None,
        private_key_file: Path | None = None, timeout: float = 10,
    ) -> None:
        sample = f"oci://{registry}/{repository}@sha256:{'0' * 64}"
        match = OCI_REFERENCE.fullmatch(sample)
        if match is None or match.group(1) != registry or match.group(2) != repository:
            raise ServiceError(503, "ARTIFACT_RESOLVER_CONFIGURATION_INVALID", "Pinned OCI registry or repository is invalid.")
        self.registry = registry
        self.repository = repository
        self.token_file = token_file
        try:
            self.context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_file) if ca_file else None)
            self.context.minimum_version = ssl.TLSVersion.TLSv1_3
            if certificate_file or private_key_file:
                if not certificate_file or not private_key_file:
                    raise ValueError("both client certificate and key required")
                self.context.load_cert_chain(str(certificate_file), str(private_key_file))
        except (OSError, ValueError, ssl.SSLError) as exc:
            raise ServiceError(503, "ARTIFACT_RESOLVER_CONFIGURATION_INVALID", "OCI TLS configuration is invalid.") from exc
        self.opener = build_opener(HTTPSHandler(context=self.context), _NoRedirect)
        self.timeout = timeout

    def _reference(self, reference: str) -> tuple[str, str]:
        match = OCI_REFERENCE.fullmatch(reference) if isinstance(reference, str) else None
        if match is None or match.group(1) != self.registry or match.group(2) != self.repository:
            raise ServiceError(422, "ARTIFACT_SOURCE_DENIED", "OCI source must use the pinned registry, repository, and an explicit SHA-256 digest.")
        return match.group(3), f"https://{self.registry}/v2/{self.repository}/blobs/sha256:{match.group(3)}"

    def _token(self) -> str | None:
        if self.token_file is None:
            return None
        try:
            raw = self.token_file.read_bytes()
            if not 1 <= len(raw) <= 8192 or b"\0" in raw:
                raise ValueError("token size")
            token = raw.rstrip(b"\r\n").decode("ascii")
            if not token or any(ord(item) < 33 or ord(item) > 126 for item in token):
                raise ValueError("token characters")
            return token
        except (OSError, ValueError, UnicodeError) as exc:
            raise ServiceError(503, "ARTIFACT_CREDENTIAL_UNAVAILABLE", "Registry credential file is unavailable or invalid.", retryable=True) from exc

    def read(self, reference: str, max_bytes: int) -> bytes:
        expected_digest, url = self._reference(reference)
        headers = {"Accept": "application/octet-stream", "User-Agent": "M2PQC-OCI/1"}
        token = self._token()
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        try:
            with self.opener.open(Request(url, headers=headers), timeout=self.timeout) as response:
                if response.status != 200 or response.geturl() != url:
                    raise ServiceError(422, "ARTIFACT_REDIRECT_DENIED", "Registry redirects are not accepted as pinned artifact content.")
                length = response.headers.get("Content-Length")
                if length is not None and (not length.isdigit() or int(length) > max_bytes):
                    raise ServiceError(413, "ARTIFACT_TOO_LARGE", "Registry content exceeds the policy size limit.")
                raw = response.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise ServiceError(413, "ARTIFACT_TOO_LARGE", "Registry content exceeds the policy size limit.")
            if hashlib.sha256(raw).hexdigest() != expected_digest:
                raise ServiceError(422, "ARTIFACT_DIGEST_MISMATCH", "Registry blob does not match the digest in its immutable reference.")
            return raw
        except ServiceError:
            raise
        except HTTPError as exc:
            exc.close()
            if 300 <= exc.code < 400:
                raise ServiceError(422, "ARTIFACT_REDIRECT_DENIED", "Registry redirects are denied.") from exc
            if exc.code in {401, 403}:
                raise ServiceError(503, "ARTIFACT_ACCESS_DENIED", "Registry rejected the configured workload credential.", retryable=True) from exc
            if exc.code == 404:
                raise ServiceError(422, "ARTIFACT_UNAVAILABLE", "Pinned registry blob was not found.") from exc
            raise ServiceError(503, "ARTIFACT_REGISTRY_UNAVAILABLE", "Registry request failed safely.", retryable=True) from exc
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            raise ServiceError(503, "ARTIFACT_REGISTRY_UNAVAILABLE", "Pinned registry content is temporarily unavailable.", retryable=True) from exc


def _resolve(base: Path, value: Any) -> Path | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise ServiceError(503, "ARTIFACT_RESOLVER_CONFIGURATION_INVALID", "Artifact resolver path configuration is invalid.")
    path = Path(value)
    return path if path.is_absolute() else base / path


def production_artifact_resolver(config: Any, base: Path) -> OCIArtifactResolver:
    if not isinstance(config, dict) or config.get("type") != "oci-digest":
        raise ServiceError(503, "ARTIFACT_RESOLVER_CONFIGURATION_INVALID", "Production requires an explicit OCI digest resolver; local artifact fallback is forbidden.")
    return OCIArtifactResolver(
        config.get("registry"), config.get("repository"), ca_file=_resolve(base, config.get("caFile")),
        token_file=_resolve(base, config.get("tokenFile")), certificate_file=_resolve(base, config.get("certificateFile")),
        private_key_file=_resolve(base, config.get("privateKeyFile")),
    )
