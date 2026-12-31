from __future__ import annotations

import argparse
import base64
import binascii
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import sqlite3
import os
import signal
import threading
from typing import Any
from urllib.parse import parse_qs, urlsplit
import uuid

from .artifacts import LocalArtifactResolver, ProvenanceVerifier
from .audit import AuditPublisher
from .auth import ProductionAuth
from .certificate_service import CertificateService
from .errors import ServiceError
from .evidence import S3ImmutableEvidenceStore
from .hsm import DevelopmentSoftwareHSM
from .models import Identity
from .outbox import OutboxWorker
from .oci_artifacts import production_artifact_resolver
from .migrations import check_postgres_migrations
from .pkcs11_hsm import PKCS11HSM
from .policy import PolicyEngine
from .postgres import PostgresRepository
from .postgres_transparency import PostgresTransparencyLog
from .remote_witness import RemoteWitness
from .remote_verifier import RemoteIndependentVerifier
from .repository import SQLiteRepository
from .service import SigningService
from .softhsm_vault import SoftHSMTokenVault
from .token_service import TokenLifecycleService
from .transparency import MerkleTransparencyLog
from .verification import IndependentVerifier
from .witness import DevelopmentWitness
from .x509_ops import CertificateAuthority, create_development_ca
from cryptography.hazmat.primitives import serialization

REQUEST_ID = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")
ETAG = re.compile(r'^"([0-9]+)"$')


class DevelopmentAuth:
    """Static local identities; never accepted by production startup."""

    def __init__(self) -> None:
        identities = [
            Identity.workload(
                "dev-ci", "demo-tenant", {"development"}, {"demo-project"},
                roles={"signing-requester", "certificate-requester", "token-issuer", "token-verifier"},
            ),
            Identity.human(
                "dev-approver-1", "demo-tenant", {"development"}, {"demo-project"},
                roles={"signing-approver", "certificate-approver", "audit-reader"},
            ),
            Identity.human(
                "dev-approver-2", "demo-tenant", {"development"}, {"demo-project"},
                roles={"signing-approver", "certificate-approver", "audit-reader"},
            ),
            Identity.human(
                "dev-revoker", "demo-tenant", {"development"}, {"demo-project"},
                roles={"certificate-revoker", "audit-reader", "token-revoker", "token-verifier"},
            ),
            Identity.workload(
                "dev-other-ci", "other-tenant", {"development"}, {"demo-project"},
                roles={"token-issuer", "token-verifier", "token-revoker"},
            ),
        ]
        self.by_token = {f"token-{identity.actor_id}": identity for identity in identities}
        self.by_id = {identity.actor_id: identity for identity in identities}

    def authenticate(self, authorization: str | None, mtls_certificate_sha256: str | None = None) -> Identity:
        if not authorization or not authorization.startswith("Bearer "):
            raise ServiceError(401, "AUTHENTICATION_REQUIRED", "A development bearer identity is required.")
        identity = self.by_token.get(authorization.removeprefix("Bearer "))
        if identity is None:
            raise ServiceError(401, "AUTHENTICATION_FAILED", "Development identity is invalid.")
        return identity

    def lookup(self, actor_id: str) -> Identity:
        try:
            return self.by_id[actor_id]
        except KeyError as exc:
            raise ServiceError(503, "IDENTITY_UNAVAILABLE", "Original requester identity is unavailable.") from exc


class Application:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.token_service: TokenLifecycleService | None = None
        self._token_service_lock = threading.Lock()
        self._token_settings: dict[str, Any] | None = None
        self.mode = os.environ.get("M2PQC_DEPLOYMENT_MODE", "development")
        if self.mode == "production":
            auth_config = os.environ.get("M2PQC_AUTH_CONFIG", "")
            if not auth_config:
                raise ServiceError(503, "IDENTITY_NOT_CONFIGURED", "Production requires M2PQC_AUTH_CONFIG.")
            self.auth = ProductionAuth.from_config(Path(auth_config))
            self._initialize_production_runtime()
            return
        elif self.mode == "development":
            self.auth = DevelopmentAuth()
        else:
            raise ServiceError(503, "DEPLOYMENT_MODE_INVALID", "M2PQC_DEPLOYMENT_MODE must be development or production.")
        var = root / "var"
        self.hsm = DevelopmentSoftwareHSM(var / "development-keys")
        self.policy = PolicyEngine(root / "config" / "policy.json")
        self.resolver = LocalArtifactResolver(var / "artifacts")
        provenance = ProvenanceVerifier(self.resolver, {"dev-builder": self.hsm.public_key("dev-builder")})
        verifier = IndependentVerifier(self.hsm.public_key("dev-artifact-signing"), provenance, self.policy)
        database = var / "control-plane.db"
        self.repository = SQLiteRepository(database)
        self.transparency = MerkleTransparencyLog(database, required_witnesses=2)
        self.witnesses = [
            DevelopmentWitness(
                f"development-witness-{index}", var / "witnesses" / f"witness-{index}.json",
                self.hsm.public_key("dev-transparency"),
            )
            for index in (1, 2)
        ]
        self.audit = AuditPublisher(
            self.repository, self.transparency,
            lambda payload: self.hsm.sign("dev-transparency", payload, "Ed25519"), self.witnesses,
        )
        self.service = SigningService(
            self.repository, self.policy, self.hsm, self.resolver, provenance, verifier,
            self.transparency, var / "evidence", self.auth.lookup, self.audit,
        )
        ca_path = var / "authorities" / "development-ca.pem"
        ca_path.parent.mkdir(parents=True, exist_ok=True)
        if ca_path.exists():
            ca_pem = ca_path.read_bytes()
        else:
            ca_pem = create_development_ca(self.hsm, "dev-ca", "M2PQC Development Issuing CA")
            ca_path.write_bytes(ca_pem)
        authority = CertificateAuthority("dev-ca", "Ed25519", ca_pem)
        ca_public = authority.certificate().public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        hsm_public = serialization.load_pem_public_key(self.hsm.public_key("dev-ca")).public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        if ca_public != hsm_public:
            raise ServiceError(503, "ISSUING_CERTIFICATE_INVALID", "Development CA certificate does not match its persisted key.")
        self.certificate_service = CertificateService(
            self.repository, self.policy, self.hsm, {"development-ca": authority}, var / "evidence",
            self.auth.lookup, self.audit,
        )
        self.worker = OutboxWorker(
            self.repository,
            {
                "signing.request.approved": lambda event: self.service.process(event["aggregateId"]),
                "certificate.request.approved": lambda event: self.certificate_service.process(event["aggregateId"]),
                "certificate.revocation.requested": lambda event: self.certificate_service.process_revocation(event["aggregateId"]),
            },
            owner="development-http-worker",
        )

    @staticmethod
    def _production_token_settings(value: Any, base: Path) -> dict[str, Any] | None:
        if value is None:
            return None
        allowed = {
            "provider", "vaultRoot", "issuer", "audience", "defaultLifetimeSeconds",
            "maxLifetimeSeconds", "allowSoftwarePQC",
        }
        if not isinstance(value, dict) or set(value) - allowed:
            raise ServiceError(503, "TOKEN_SERVICE_CONFIGURATION_INVALID", "Production token service configuration is invalid.")
        if value.get("provider") != "softhsm-local" or value.get("allowSoftwarePQC") is not True:
            raise ServiceError(
                503, "TOKEN_SERVICE_CONFIGURATION_INVALID",
                "Production token issuance requires an explicitly approved provider; SoftHSM requires allowSoftwarePQC=true.",
            )
        vault_value = value.get("vaultRoot")
        if not isinstance(vault_value, str) or not vault_value:
            raise ServiceError(503, "TOKEN_SERVICE_CONFIGURATION_INVALID", "A production token vaultRoot is required.")
        vault_root = Path(vault_value)
        if not vault_root.is_absolute():
            vault_root = base / vault_root
        return {
            "vaultRoot": vault_root,
            "issuer": value.get("issuer"),
            "audience": value.get("audience"),
            "defaultLifetimeSeconds": value.get("defaultLifetimeSeconds", 300),
            "maxLifetimeSeconds": value.get("maxLifetimeSeconds", 3600),
        }

    def tokens(self) -> TokenLifecycleService:
        if self.token_service is not None:
            return self.token_service
        with self._token_service_lock:
            if self.token_service is not None:
                return self.token_service
            if self.mode == "production":
                settings = self._token_settings
                if settings is None:
                    raise ServiceError(
                        503, "TOKEN_SERVICE_NOT_CONFIGURED",
                        "The token API is disabled until an approved token provider is configured.",
                    )
            else:
                configured_root = os.environ.get("M2PQC_TOKEN_VAULT_ROOT", "")
                vault_root = Path(configured_root) if configured_root else self.root / "var" / "pqc-token-vault"
                if not vault_root.is_absolute():
                    vault_root = self.root / vault_root
                try:
                    default_lifetime = int(os.environ.get("M2PQC_TOKEN_DEFAULT_LIFETIME", "300"))
                    maximum_lifetime = int(os.environ.get("M2PQC_TOKEN_MAX_LIFETIME", "3600"))
                except ValueError as exc:
                    raise ServiceError(503, "TOKEN_SERVICE_CONFIGURATION_INVALID", "Development token lifetimes are invalid.") from exc
                settings = {
                    "vaultRoot": vault_root,
                    "issuer": os.environ.get("M2PQC_TOKEN_ISSUER", "https://m2pqc.local"),
                    "audience": os.environ.get("M2PQC_TOKEN_AUDIENCE", "m2pqc-applications"),
                    "defaultLifetimeSeconds": default_lifetime,
                    "maxLifetimeSeconds": maximum_lifetime,
                }
            vault_root = settings["vaultRoot"]
            if self.mode == "development" and not vault_root.exists():
                SoftHSMTokenVault.initialize(vault_root)
            vault = SoftHSMTokenVault(vault_root)
            self.token_service = TokenLifecycleService(
                self.repository, vault, issuer=settings["issuer"], audience=settings["audience"],
                default_lifetime_seconds=settings["defaultLifetimeSeconds"],
                max_lifetime_seconds=settings["maxLifetimeSeconds"],
            )
            return self.token_service

    def _initialize_production_runtime(self) -> None:
        runtime_path = os.environ.get("M2PQC_RUNTIME_CONFIG", "")
        hsm_path = os.environ.get("M2PQC_HSM_CONFIG", "")
        dsn = os.environ.get("M2PQC_DATABASE_DSN", "")
        if not runtime_path or not hsm_path or not dsn:
            raise ServiceError(
                503, "PRODUCTION_CONFIGURATION_REQUIRED",
                "Production requires runtime, HSM, and PostgreSQL configuration.",
            )
        try:
            raw = Path(runtime_path).read_bytes()
            if len(raw) > 262_144:
                raise ValueError("runtime configuration too large")
            config = json.loads(raw.decode("utf-8"))
            if not isinstance(config, dict):
                raise ValueError("runtime configuration object required")
        except (OSError, ValueError, UnicodeError, json.JSONDecodeError) as exc:
            raise ServiceError(503, "PRODUCTION_CONFIGURATION_INVALID", "Production runtime configuration is invalid.") from exc
        base = Path(runtime_path).resolve().parent
        self._token_settings = self._production_token_settings(config.get("tokenService"), base)

        def path_value(name: str) -> Path:
            value = config.get(name)
            if not isinstance(value, str) or not value:
                raise ServiceError(503, "PRODUCTION_CONFIGURATION_INVALID", f"Production runtime {name} is required.")
            path = Path(value)
            return path if path.is_absolute() else base / path

        self.hsm = PKCS11HSM.from_config(Path(hsm_path))
        check_postgres_migrations(dsn)
        self.repository = PostgresRepository(dsn)
        policy_security = config.get("policySecurity")
        if not isinstance(policy_security, dict):
            raise ServiceError(503, "POLICY_SIGNATURE_CONFIGURATION_INVALID", "Production signed-policy configuration is required.")
        required_policy_signatures = policy_security.get("requiredSignatures")
        signer_values = policy_security.get("trustedSigners")
        signature_value = policy_security.get("signatureFile")
        if (
            isinstance(required_policy_signatures, bool) or not isinstance(required_policy_signatures, int)
            or required_policy_signatures < 2 or not isinstance(signer_values, dict)
            or len(signer_values) < required_policy_signatures or not isinstance(signature_value, str) or not signature_value
        ):
            raise ServiceError(503, "POLICY_SIGNATURE_CONFIGURATION_INVALID", "Production policy requires at least two distinct authorized signatures.")
        policy_signers: dict[str, bytes] = {}
        for signer_id, value in signer_values.items():
            if not isinstance(signer_id, str) or not isinstance(value, dict):
                raise ServiceError(503, "POLICY_SIGNATURE_CONFIGURATION_INVALID", "Policy signer configuration is invalid.")
            signer_path = Path(value.get("publicKeyFile", ""))
            if not signer_path.is_absolute():
                signer_path = base / signer_path
            try:
                signer_raw = signer_path.read_bytes()
                import hashlib
                if len(signer_raw) > 65_536 or hashlib.sha256(signer_raw).hexdigest() != value.get("publicKeySha256"):
                    raise ValueError("policy signer key pin mismatch")
            except (OSError, ValueError) as exc:
                raise ServiceError(503, "POLICY_SIGNATURE_CONFIGURATION_INVALID", "A policy signer public key is invalid.") from exc
            policy_signers[signer_id] = signer_raw
        signature_path = Path(signature_value)
        if not signature_path.is_absolute():
            signature_path = base / signature_path
        self.policy = PolicyEngine(
            self.root / "config" / "policy.json", signature_path=signature_path,
            signer_public_keys=policy_signers, required_signatures=required_policy_signatures,
        )
        profiles = self.policy._policy.get("algorithmProfiles", {})
        if len(profiles) != 1:
            raise ServiceError(503, "PRODUCTION_PROFILE_SCOPE_INVALID", "The initial production runtime requires exactly one signing profile.")
        profile = next(iter(profiles.values()))
        artifact_key = config.get("artifactKeyId")
        if profile.get("developmentOnly") or profile.get("keyId") != artifact_key:
            raise ServiceError(503, "PRODUCTION_PROFILE_SCOPE_INVALID", "Production policy contains development or unbound signing keys.")
        self.resolver = production_artifact_resolver(config.get("artifactResolver"), base)
        builders = config.get("trustedBuilders")
        if not isinstance(builders, dict) or not builders:
            raise ServiceError(503, "PRODUCTION_CONFIGURATION_INVALID", "At least one pinned provenance builder is required.")
        builder_keys = {}
        for builder, value in builders.items():
            if not isinstance(builder, str) or not isinstance(value, dict):
                raise ServiceError(503, "PRODUCTION_CONFIGURATION_INVALID", "Provenance builder configuration is invalid.")
            key_path = Path(value.get("publicKeyFile", ""))
            if not key_path.is_absolute():
                key_path = base / key_path
            try:
                key_raw = key_path.read_bytes()
                import hashlib
                if len(key_raw) > 65_536 or hashlib.sha256(key_raw).hexdigest() != value.get("publicKeySha256"):
                    raise ValueError("builder key pin mismatch")
            except (OSError, ValueError) as exc:
                raise ServiceError(503, "PRODUCTION_CONFIGURATION_INVALID", "A provenance builder public key is invalid.") from exc
            builder_keys[builder] = key_raw
        provenance = ProvenanceVerifier(self.resolver, builder_keys)
        verifier_config = config.get("verifier")
        if not isinstance(verifier_config, dict):
            raise ServiceError(503, "VERIFIER_CONFIGURATION_INVALID", "Production requires a separately deployed independent verifier.")

        def verifier_path(name: str) -> Path:
            item = Path(verifier_config.get(name, ""))
            return item if item.is_absolute() else base / item

        verifier = RemoteIndependentVerifier(
            verifier_config.get("verifierId", ""), verifier_config.get("url", ""),
            verifier_path("caFile"), verifier_path("certificateFile"), verifier_path("privateKeyFile"),
        )

        log_id = config.get("logId")
        threshold = config.get("requiredWitnesses")
        if not isinstance(log_id, str) or not log_id or isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 2:
            raise ServiceError(503, "WITNESS_CONFIGURATION_INVALID", "Production requires a log identity and witness threshold of at least two.")
        self.transparency = PostgresTransparencyLog(dsn, log_id, threshold)
        witness_values = config.get("witnesses")
        if not isinstance(witness_values, list) or len(witness_values) < threshold:
            raise ServiceError(503, "WITNESS_CONFIGURATION_INVALID", "Configured remote witnesses cannot reach the required quorum.")
        self.witnesses = []
        for value in witness_values:
            if not isinstance(value, dict):
                raise ServiceError(503, "WITNESS_CONFIGURATION_INVALID", "Remote witness configuration is invalid.")
            def witness_path(name: str) -> Path:
                item = Path(value.get(name, ""))
                return item if item.is_absolute() else base / item
            self.witnesses.append(RemoteWitness(
                value.get("witnessId", ""), value.get("url", ""), witness_path("publicKeyFile"),
                witness_path("caFile"), witness_path("certificateFile"), witness_path("privateKeyFile"),
            ))
        transparency_key = config.get("transparencyKeyId")
        transparency_mechanism = config.get("transparencyMechanism")
        receipt_key = config.get("receiptKeyId")
        receipt_mechanism = config.get("receiptMechanism")
        if not all(isinstance(item, str) and item for item in (transparency_key, transparency_mechanism, receipt_key, receipt_mechanism)):
            raise ServiceError(503, "PRODUCTION_CONFIGURATION_INVALID", "Transparency and receipt key profiles are required.")
        if receipt_mechanism not in {"Ed25519", "RSA-SHA256", "ECDSA-SHA256"}:
            raise ServiceError(503, "PRODUCTION_CONFIGURATION_INVALID", "Receipt verification profile is not implemented.")
        self.audit = AuditPublisher(
            self.repository, self.transparency,
            lambda payload: self.hsm.sign(transparency_key, payload, transparency_mechanism), self.witnesses,
        )
        evidence = S3ImmutableEvidenceStore.from_config(config.get("evidenceStore"))
        self.service = SigningService(
            self.repository, self.policy, self.hsm, self.resolver, provenance, verifier,
            self.transparency, evidence, self.auth.lookup, self.audit,
            receipt_key_id=receipt_key, receipt_mechanism=receipt_mechanism, development_mode=False,
        )
        certificate_profiles = self.policy._policy.get("certificateProfiles")
        authority_values = config.get("certificateAuthorities")
        if not isinstance(certificate_profiles, dict) or not certificate_profiles or not isinstance(authority_values, dict):
            raise ServiceError(503, "CERTIFICATE_AUTHORITY_NOT_CONFIGURED", "Production requires signed certificate profiles and pinned issuing authorities.")
        authorities: dict[str, CertificateAuthority] = {}
        for authority_id, value in authority_values.items():
            if not isinstance(authority_id, str) or not isinstance(value, dict):
                raise ServiceError(503, "CERTIFICATE_AUTHORITY_NOT_CONFIGURED", "Certificate authority configuration is invalid.")
            certificate_path = Path(value.get("certificateFile", ""))
            if not certificate_path.is_absolute():
                certificate_path = base / certificate_path
            try:
                certificate_raw = certificate_path.read_bytes()
                import hashlib
                if len(certificate_raw) > 262_144 or hashlib.sha256(certificate_raw).hexdigest() != value.get("certificateSha256"):
                    raise ValueError("issuing certificate pin mismatch")
            except (OSError, ValueError) as exc:
                raise ServiceError(503, "ISSUING_CERTIFICATE_INVALID", "A pinned issuing certificate is invalid.") from exc
            key_id = value.get("keyId")
            mechanism = value.get("mechanism")
            if not isinstance(key_id, str) or not key_id or not isinstance(mechanism, str) or not mechanism:
                raise ServiceError(503, "CERTIFICATE_AUTHORITY_NOT_CONFIGURED", "Issuing key and mechanism must be explicitly configured.")
            authority = CertificateAuthority(key_id, mechanism, certificate_raw)
            ca_public = authority.certificate().public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            hsm_public = serialization.load_pem_public_key(self.hsm.public_key(key_id)).public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            if ca_public != hsm_public:
                raise ServiceError(503, "ISSUING_CERTIFICATE_INVALID", "Issuing certificate does not match the configured HSM public key.")
            authorities[authority_id] = authority
        for profile in certificate_profiles.values():
            if not isinstance(profile, dict) or profile.get("developmentOnly") or profile.get("authorityId") not in authorities:
                raise ServiceError(503, "PRODUCTION_PROFILE_SCOPE_INVALID", "Production certificate profiles must use configured non-development authorities.")
        self.certificate_service = CertificateService(
            self.repository, self.policy, self.hsm, authorities, evidence, self.auth.lookup, self.audit,
            development_mode=False,
        )
        self.worker = OutboxWorker(
            self.repository,
            {
                "signing.request.approved": lambda event: self.service.process(event["aggregateId"]),
                "certificate.request.approved": lambda event: self.certificate_service.process(event["aggregateId"]),
                "certificate.revocation.requested": lambda event: self.certificate_service.process_revocation(event["aggregateId"]),
            },
        )

    def run_worker(self, stop: threading.Event, poll_interval: float = 0.5) -> None:
        """Run durable signing and audit recovery outside the HTTP request path."""
        while not stop.is_set():
            results = self.worker.run_once(limit=10)
            published = self.audit.publish_all()
            if not results and not published:
                stop.wait(poll_interval)


class Handler(BaseHTTPRequestHandler):
    server_version = "M2PQC-Control-Plane"
    sys_version = ""

    @property
    def app(self) -> Application:
        return self.server.app  # type: ignore[attr-defined]

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def log_message(self, format: str, *args: Any) -> None:
        # Never log request targets: query strings and paths may contain sensitive data.
        print(f"m2pqc-http {self.address_string()} protocol event")

    def log_request(self, code: Any = "-", size: Any = "-") -> None:
        print(f"m2pqc-http {self.address_string()} {self.command} status={code}")

    def _handle(self, method: str) -> None:
        supplied_request_id = self.headers.get("X-Request-Id", "")
        request_id = supplied_request_id if REQUEST_ID.fullmatch(supplied_request_id) else f"req_{uuid.uuid4().hex}"
        parsed_url = urlsplit(self.path)
        path = parsed_url.path
        query = parse_qs(parsed_url.query, keep_blank_values=False)
        identity: Identity | None = None
        try:
            if method == "GET" and path == "/health/live":
                self._send(200, {"status": "pass", "checks": [{"name": "process", "status": "pass"}]}, request_id)
                return
            if method == "GET" and path == "/health/ready":
                self._readiness(request_id)
                return
            identity = self.app.auth.authenticate(
                self.headers.get("Authorization"), self.headers.get("X-Verified-Client-Cert-SHA256"),
            )
            if method == "POST" and path == "/v1/pqc-tokens":
                issued, version = self.app.tokens().issue(identity, self._json_body())
                self._send(201, issued, request_id, version)
                return
            if method == "POST" and path == "/v1/pqc-tokens/verify":
                verified, version = self.app.tokens().verify(identity, self._json_body())
                self._send(200, verified, request_id, version)
                return
            if method == "POST" and path == "/v1/pqc-tokens/introspect":
                introspected, version = self.app.tokens().introspect(identity, self._json_body())
                self._send(200, introspected, request_id, version)
                return
            match = re.fullmatch(r"/v1/pqc-tokens/([A-Za-z0-9_-]+)/revocation", path)
            if method == "POST" and match:
                revoked, version = self.app.tokens().revoke(
                    identity, match.group(1), self._json_body(), expected_version=self._if_match(),
                )
                self._send(200, revoked, request_id, version)
                return
            if method == "POST" and path == "/v1/signing-requests":
                body = self._json_body()
                request = self.app.service.create(identity, body, self._idempotency_key())
                self._send(202, request.to_dict(), request_id, request.version)
                return
            match = re.fullmatch(r"/v1/signing-requests/([A-Za-z0-9_-]+)", path)
            if method == "GET" and match:
                request = self.app.service.get(identity, match.group(1))
                self._send(200, request.to_dict(), request_id, request.version)
                return
            match = re.fullmatch(r"/v1/signing-requests/([A-Za-z0-9_-]+)/approvals", path)
            if method == "POST" and match:
                request = self.app.service.decide(
                    identity, match.group(1), self._json_body(), self._idempotency_key(), self._if_match()
                )
                if request.state == "approved" and self.app.mode == "development":
                    self.app.worker.run_once(limit=10)
                    request = self.app.service.get(identity, request.id)
                self._send(200, request.to_dict(), request_id, request.version)
                return
            match = re.fullmatch(r"/v1/signing-requests/([A-Za-z0-9_-]+)/cancellation", path)
            if method == "POST" and match:
                request = self.app.service.cancel(
                    identity, match.group(1), self._json_body(), self._idempotency_key(), self._if_match()
                )
                self._send(200, request.to_dict(), request_id, request.version)
                return
            match = re.fullmatch(r"/v1/signing-requests/([A-Za-z0-9_-]+)/receipt", path)
            if method == "GET" and match:
                self._send(200, self.app.service.receipt(identity, match.group(1)), request_id)
                return
            if method == "POST" and path == "/v1/certificate-requests":
                request = self.app.certificate_service.create(identity, self._json_body(), self._idempotency_key())
                self._send(202, request.to_dict(), request_id, request.version)
                return
            match = re.fullmatch(r"/v1/certificates/([A-Za-z0-9_-]+)", path)
            if method == "GET" and match:
                request = self.app.certificate_service.get(identity, match.group(1))
                self._send(200, request.to_dict(), request_id, request.version)
                return
            match = re.fullmatch(r"/v1/certificates/([A-Za-z0-9_-]+)/approvals", path)
            if method == "POST" and match:
                request = self.app.certificate_service.decide(
                    identity, match.group(1), self._json_body(), self._idempotency_key(), self._if_match(),
                )
                if request.state == "approved" and self.app.mode == "development":
                    self.app.worker.run_once(limit=10)
                    request = self.app.certificate_service.get(identity, request.id)
                self._send(200, request.to_dict(), request_id, request.version)
                return
            match = re.fullmatch(r"/v1/certificates/([A-Za-z0-9_-]+)/renewal", path)
            if method == "POST" and match:
                request = self.app.certificate_service.renew(
                    identity, match.group(1), self._json_body(), self._idempotency_key(), self._if_match(),
                )
                self._send(202, request.to_dict(), request_id, request.version)
                return
            match = re.fullmatch(r"/v1/certificates/([A-Za-z0-9_-]+)/revocation", path)
            if method == "POST" and match:
                request = self.app.certificate_service.revoke(
                    identity, match.group(1), self._json_body(), self._idempotency_key(), self._if_match(),
                )
                if self.app.mode == "development":
                    self.app.worker.run_once(limit=10)
                    request = self.app.certificate_service.get(identity, request.id)
                self._send(202, request.to_dict(), request_id, request.version)
                return
            match = re.fullmatch(r"/v1/certificates/([A-Za-z0-9_-]+)/bundle", path)
            if method == "GET" and match:
                bundle = self.app.certificate_service.bundle(identity, match.group(1))
                raw = (bundle["certificatePem"] + bundle["chainPem"]).encode("ascii")
                self._send_raw(200, raw, "application/pem-certificate-chain", request_id)
                return
            match = re.fullmatch(r"/v1/certificate-authorities/([A-Za-z0-9_-]+)/crl", path)
            if method == "GET" and match:
                self._send(200, self.app.certificate_service.current_crl(identity, match.group(1)), request_id)
                return
            if method == "GET" and path == "/v1/audit/events":
                limit = self._query_int(query, "limit", 50, 1, 200)
                offset = self._decode_cursor(self._query_one(query, "cursor"))
                events = self.app.service.audit_events(
                    identity, limit=limit, offset=offset,
                    event_type=self._query_one(query, "eventType"),
                    outcome=self._query_one(query, "outcome"),
                    resource_id=self._query_one(query, "resourceId"),
                )
                response: dict[str, Any] = {"events": events}
                if len(events) == limit:
                    response["nextCursor"] = base64.urlsafe_b64encode(str(offset + limit).encode()).decode()
                self._send(200, response, request_id)
                return
            if method == "GET" and path == "/v1/transparency/checkpoints/latest":
                self._send(200, self.app.service.latest_checkpoint(identity), request_id)
                return
            match = re.fullmatch(r"/v1/transparency/checkpoints/([A-Za-z0-9._:-]+)", path)
            if method == "GET" and match:
                self._send(200, self.app.service.checkpoint(identity, match.group(1)), request_id)
                return
            if method == "GET" and path == "/v1/transparency/consistency-proofs":
                from_checkpoint_id = self._query_one(query, "fromCheckpointId", required=True)
                to_checkpoint_id = self._query_one(query, "toCheckpointId", required=True)
                self._send(
                    200, self.app.service.consistency_proof(identity, from_checkpoint_id, to_checkpoint_id), request_id,
                )
                return
            if method == "GET" and path == "/v1/transparency/inclusion-proofs":
                leaf_hash = self._query_one(query, "leafHash", required=True)
                checkpoint_id = self._query_one(query, "checkpointId", required=True)
                if not re.fullmatch(r"[a-f0-9]{64}", leaf_hash):
                    raise ServiceError(400, "INVALID_DIGEST", "leafHash must be a SHA-256 hexadecimal digest.")
                self._send(200, self.app.service.inclusion_proof(identity, leaf_hash, checkpoint_id), request_id)
                return
            raise ServiceError(404, "ROUTE_NOT_FOUND", "API route was not found.")
        except ServiceError as exc:
            self._record_security_outcome(identity, exc, request_id, method, path)
            self._send(exc.status, exc.problem(request_id, path), request_id)
        except Exception:
            error = ServiceError(500, "INTERNAL_ERROR", "The request could not be completed safely.")
            self._record_security_outcome(identity, error, request_id, method, path)
            self._send(500, error.problem(request_id, path), request_id)

    def _record_security_outcome(
        self, identity: Identity | None, error: ServiceError,
        correlation_id: str, method: str, path: str,
    ) -> None:
        match = re.search(r"/v1/(?:signing-requests|certificates|pqc-tokens)/([A-Za-z0-9_-]+)(?:/|$)", path)
        resource_id = match.group(1) if match else None
        resource_type = "pqc-token" if path.startswith("/v1/pqc-tokens/") else "signing-request"
        route = re.sub(r"/v1/signing-requests/[A-Za-z0-9_-]+", "/v1/signing-requests/{id}", path)
        route = re.sub(r"/v1/certificates/[A-Za-z0-9_-]+", "/v1/certificates/{id}", route)
        route = re.sub(r"/v1/pqc-tokens/[A-Za-z0-9_-]+", "/v1/pqc-tokens/{id}", route)
        route = re.sub(r"/v1/certificate-authorities/[A-Za-z0-9_-]+", "/v1/certificate-authorities/{id}", route)
        route = re.sub(r"/v1/transparency/checkpoints/[A-Za-z0-9._:-]+", "/v1/transparency/checkpoints/{id}", route)
        action = "security.access.denied" if 400 <= error.status < 500 else "security.request.failed"
        outcome = "denied" if action == "security.access.denied" else "failed"
        try:
            self.app.repository.enqueue_security_audit(
                identity, action, outcome, error.code, correlation_id, method, route, resource_id,
                resource_type,
            )
            self.app.audit.publish_all()
        except Exception:
            # The original safe response is authoritative. The durable queue is
            # recovered by a later publisher run; never expose audit internals.
            pass

    def _json_body(self) -> dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ServiceError(400, "INVALID_CONTENT_LENGTH", "Content-Length is invalid.") from exc
        if length <= 0 or length > 1024 * 1024:
            raise ServiceError(413 if length > 1024 * 1024 else 400, "REQUEST_BODY_LIMIT", "JSON body is empty or exceeds the local limit.")
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip() != "application/json":
            raise ServiceError(400, "JSON_CONTENT_TYPE_REQUIRED", "Content-Type must be application/json.")
        try:
            value = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ServiceError(400, "INVALID_JSON", "Request body must be valid JSON.") from exc
        if not isinstance(value, dict):
            raise ServiceError(400, "INVALID_REQUEST", "JSON body must be an object.")
        return value

    def _idempotency_key(self) -> str:
        key = self.headers.get("Idempotency-Key", "")
        if not re.fullmatch(r"[A-Za-z0-9._:-]{16,128}", key):
            raise ServiceError(400, "IDEMPOTENCY_KEY_REQUIRED", "A valid Idempotency-Key header is required.")
        return key

    def _if_match(self) -> int:
        match = ETAG.fullmatch(self.headers.get("If-Match", ""))
        if not match:
            raise ServiceError(400, "IF_MATCH_REQUIRED", "If-Match must contain the current quoted numeric version.")
        return int(match.group(1))

    @staticmethod
    def _query_one(query: dict[str, list[str]], name: str, required: bool = False) -> str | None:
        values = query.get(name, [])
        if len(values) > 1:
            raise ServiceError(400, "INVALID_QUERY", f"Query parameter {name} must appear once.")
        if not values:
            if required:
                raise ServiceError(400, "MISSING_QUERY", f"Query parameter {name} is required.")
            return None
        value = values[0]
        if len(value) > 2048:
            raise ServiceError(400, "INVALID_QUERY", f"Query parameter {name} is too long.")
        return value

    @classmethod
    def _query_int(
        cls, query: dict[str, list[str]], name: str, default: int, minimum: int, maximum: int,
    ) -> int:
        value = cls._query_one(query, name)
        if value is None:
            return default
        try:
            parsed = int(value)
        except ValueError as exc:
            raise ServiceError(400, "INVALID_QUERY", f"Query parameter {name} must be an integer.") from exc
        if not minimum <= parsed <= maximum:
            raise ServiceError(400, "INVALID_QUERY", f"Query parameter {name} is outside its allowed range.")
        return parsed

    @staticmethod
    def _decode_cursor(cursor: str | None) -> int:
        if cursor is None:
            return 0
        try:
            value = int(base64.urlsafe_b64decode(cursor.encode()).decode())
            if value < 0 or value > 10_000_000:
                raise ValueError("out of range")
            return value
        except (ValueError, UnicodeDecodeError, binascii.Error) as exc:
            raise ServiceError(400, "INVALID_CURSOR", "Audit pagination cursor is invalid.") from exc

    def _readiness(self, request_id: str) -> None:
        checks = [{"name": "process", "status": "pass"}]
        try:
            self.app.policy.reload()
            checks.append({"name": "policy", "status": "pass"})
        except ServiceError:
            checks.append({"name": "policy", "status": "fail"})
        checks.append({"name": "hsm", "status": "pass" if self.app.hsm.ready() else "fail"})
        try:
            with self.app.repository.connect() as connection:
                connection.execute("SELECT 1").fetchone()
            checks.append({"name": "database", "status": "pass"})
        except (sqlite3.Error, ServiceError):
            checks.append({"name": "database", "status": "fail"})
        passed = all(check["status"] == "pass" for check in checks)
        self._send(200 if passed else 503, {"status": "pass" if passed else "fail", "checks": checks}, request_id)

    def _send(self, status: int, value: dict[str, Any], request_id: str, version: int | None = None) -> None:
        data = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self._send_raw(
            status, data, "application/problem+json" if status >= 400 else "application/json",
            request_id, version,
        )

    def _send_raw(
        self, status: int, data: bytes, content_type: str, request_id: str, version: int | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Request-Id", request_id)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if version is not None:
            self.send_header("ETag", f'"{version}"')
        self.end_headers()
        self.wfile.write(data)


class DevelopmentServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, address: tuple[str, int], app: Application) -> None:
        self.app = app
        super().__init__(address, Handler)


def create_server(root: Path, port: int = 8080, host: str | None = None) -> DevelopmentServer:
    bind_host = host or os.environ.get("M2PQC_BIND_HOST", "127.0.0.1")
    return DevelopmentServer((bind_host, port), Application(root))


def main() -> None:
    parser = argparse.ArgumentParser(description="M2PQC signing control plane")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--host", default=None, help="Bind host; defaults to M2PQC_BIND_HOST or loopback")
    parser.add_argument("--worker", action="store_true", help="Run the durable outbox/audit worker instead of HTTP")
    arguments = parser.parse_args()
    if os.environ.get("M2PQC_DEPLOYMENT_MODE", "development") == "development":
        print("WARNING: development Ed25519/software keys/static identities; not PQC, HSM, or production.")
    if arguments.worker:
        stop = threading.Event()

        def request_stop(signum: int, frame: Any) -> None:
            stop.set()

        signal.signal(signal.SIGTERM, request_stop)
        signal.signal(signal.SIGINT, request_stop)
        application = Application(arguments.root)
        print("Starting durable signing/audit worker; uncertain HSM outcomes are never automatically retried.")
        try:
            application.run_worker(stop)
        except ServiceError as exc:
            raise SystemExit(f"Worker stopped safely: {exc.code}") from exc
        return
    server = create_server(arguments.root, arguments.port, arguments.host)
    print(f"Listening on http://{arguments.host or os.environ.get('M2PQC_BIND_HOST', '127.0.0.1')}:{arguments.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
