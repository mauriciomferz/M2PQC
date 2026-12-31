from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import threading
from typing import Any, Callable
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from .audit import AuditPublisher
from .certificate_models import CertificateInput, CertificateRequest, format_serial, validate_dns
from .errors import ServiceError
from .evidence import EvidenceStore, LocalEvidenceStore
from .hsm import HSM
from .models import Identity, canonical_json, sha256_digest, utc_now
from .policy import PolicyEngine
from .repository import SQLiteRepository
from .x509_ops import (
    CertificateAuthority, REVOCATION_REASONS, _verify_certificate_signature,
    create_crl, issue_x509,
)


_REASON_NAMES = {
    x509.ReasonFlags.unspecified: "unspecified",
    x509.ReasonFlags.key_compromise: "key-compromise",
    x509.ReasonFlags.ca_compromise: "ca-compromise",
    x509.ReasonFlags.affiliation_changed: "affiliation-changed",
    x509.ReasonFlags.superseded: "superseded",
    x509.ReasonFlags.cessation_of_operation: "cessation-of-operation",
    x509.ReasonFlags.privilege_withdrawn: "privilege-withdrawn",
}


class CertificateService:
    """Policy-bound X.509 enrollment, renewal, and verified CRL publication.

    Subscriber private keys never enter this service. Issuing keys are addressed
    only through server-owned authority profiles and the narrow HSM interface.
    """

    def __init__(
        self,
        repository: SQLiteRepository,
        policy: PolicyEngine,
        hsm: HSM,
        authorities: dict[str, CertificateAuthority],
        evidence: EvidenceStore | Path,
        identity_lookup: Callable[[str], Identity],
        audit: AuditPublisher | None = None,
        *,
        development_mode: bool = True,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.repository = repository
        self.policy = policy
        self.hsm = hsm
        self.authorities = dict(authorities)
        self.evidence = evidence if isinstance(evidence, EvidenceStore) else LocalEvidenceStore(evidence)
        self.evidence_directory = self.evidence.root if isinstance(self.evidence, LocalEvidenceStore) else None
        self.identity_lookup = identity_lookup
        self.audit = audit
        self.development_mode = development_mode
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._publication_locks = {name: threading.Lock() for name in self.authorities}

    def _drain_audit(self) -> None:
        if self.audit is not None:
            self.audit.publish_all()

    def _authority(self, profile: dict[str, Any]) -> CertificateAuthority:
        authority_id = profile.get("authorityId")
        if not isinstance(authority_id, str) or authority_id not in self.authorities:
            raise ServiceError(503, "CERTIFICATE_AUTHORITY_NOT_CONFIGURED", "The signed profile has no pinned issuing authority.")
        return self.authorities[authority_id]

    def _validate_profile(self, request: CertificateInput) -> dict[str, Any]:
        profile = self.policy.certificate_profile(request.algorithm_profile)
        if profile.get("developmentOnly") and request.environment != "development":
            raise ServiceError(403, "DEVELOPMENT_PROFILE_DENIED", "Development certificate cryptography cannot be used outside development.")
        if request.public_key["algorithm"] != profile.get("subscriberAlgorithm"):
            raise ServiceError(422, "SUBSCRIBER_ALGORITHM_DENIED", "Subscriber key does not match the immutable certificate profile.")
        if request.usage not in profile.get("allowedUsages", []):
            raise ServiceError(403, "CERTIFICATE_USAGE_DENIED", "Certificate usage is denied by the signed profile.")
        maximum = profile.get("maxLifetimeSeconds")
        required = profile.get("requiredApprovals")
        freshness = profile.get("crlFreshnessSeconds")
        if (
            isinstance(maximum, bool) or not isinstance(maximum, int) or not 300 <= maximum <= 31_622_400
            or isinstance(required, bool) or not isinstance(required, int) or required < 2
            or isinstance(freshness, bool) or not isinstance(freshness, int) or not 60 <= freshness <= 86_400
        ):
            raise ServiceError(503, "CERTIFICATE_PROFILE_INVALID", "Certificate lifetime, dual-control, or CRL freshness policy is invalid.")
        if request.requested_lifetime_seconds > maximum:
            raise ServiceError(422, "CERTIFICATE_LIFETIME_EXCESS", "Requested certificate lifetime exceeds the signed profile.")
        if profile.get("revocationModes") != ["crl"]:
            raise ServiceError(503, "CERTIFICATE_PROFILE_INVALID", "This runtime requires an explicit CRL revocation mode.")
        if not isinstance(profile.get("renewalRequiresNewKey", True), bool) or not isinstance(profile.get("allowWildcards", False), bool):
            raise ServiceError(503, "CERTIFICATE_PROFILE_INVALID", "Certificate renewal or wildcard policy is invalid.")
        suffixes = profile.get("allowedDnsSuffixes", [])
        if not isinstance(suffixes, list) or len(suffixes) > 100 or any(not isinstance(item, str) for item in suffixes):
            raise ServiceError(503, "CERTIFICATE_PROFILE_INVALID", "Certificate DNS suffix policy is invalid.")
        for suffix in suffixes:
            validate_dns(suffix, allow_wildcard=False)
        allow_wildcards = profile.get("allowWildcards", False)
        for name in request.subject.get("dnsNames", []):
            if "*" in name and not allow_wildcards:
                raise ServiceError(403, "WILDCARD_IDENTITY_DENIED", "Wildcard identities are denied by the signed profile.")
            base = name[2:] if name.startswith("*.") else name
            if not any(base == suffix or base.endswith("." + suffix) for suffix in suffixes):
                raise ServiceError(403, "DNS_IDENTITY_DENIED", "A requested DNS identity is outside the signed namespace policy.")
        if request.usage == "server-authentication" and request.subject.get("commonName"):
            common_name = request.subject["commonName"]
            validate_dns(common_name, allow_wildcard=allow_wildcards)
            if common_name not in request.subject.get("dnsNames", []):
                raise ServiceError(422, "COMMON_NAME_SAN_MISMATCH", "Server common name must also appear as an authorized DNS SAN.")
        self._authority(profile)
        return profile

    def _new_request(
        self, identity: Identity, request_input: CertificateInput, idempotency_key: str,
        *, predecessor: CertificateRequest | None = None,
    ) -> CertificateRequest:
        self.policy.authorize_certificate_create(identity, request_input)
        self._validate_profile(request_input)
        request_input.verify_pop()
        timestamp = utc_now()
        request = CertificateRequest(
            id=f"crt_{uuid.uuid4().hex}", version=1, request_hash=request_input.request_hash(),
            requester_id=identity.actor_id, tenant_id=identity.tenant_id, input=request_input,
            state="pending-approval", policy_bundle_hash=self.policy.bundle_hash, approval_count=0,
            created_at=timestamp, updated_at=timestamp,
            predecessor_id=predecessor.id if predecessor is not None else None,
        )
        created = self.repository.certificate_create(request, identity, idempotency_key, request.request_hash)
        self._drain_audit()
        return created

    def create(self, identity: Identity, body: dict[str, Any], idempotency_key: str) -> CertificateRequest:
        if not isinstance(body, dict) or set(body) - {
            "environment", "project", "usage", "algorithmProfile", "subject", "publicKey",
            "requestedLifetimeSeconds", "externalReferences",
        }:
            raise ServiceError(400, "INVALID_REQUEST", "Certificate request contains unsupported fields.")
        return self._new_request(identity, CertificateInput.from_dict(body), idempotency_key)

    def get(self, identity: Identity, request_id: str) -> CertificateRequest:
        return self.repository.certificate_get(request_id, identity)

    def decide(
        self, identity: Identity, request_id: str, body: dict[str, Any], idempotency_key: str,
        if_match_version: int,
    ) -> CertificateRequest:
        request = self.repository.certificate_get(request_id, identity)
        self.policy.assert_unchanged(request.policy_bundle_hash)
        profile = self._validate_profile(request.input)
        if not isinstance(body, dict) or set(body) != {"expectedRequestHash", "expectedVersion", "decision", "reason"}:
            raise ServiceError(400, "INVALID_DECISION", "Certificate decision fields are invalid.")
        expected_hash = body["expectedRequestHash"]
        expected_version = body["expectedVersion"]
        if expected_version != if_match_version:
            raise ServiceError(400, "VERSION_BINDING_MISMATCH", "expectedVersion and If-Match must identify the same version.")
        decision_hash = hashlib.sha256(canonical_json({
            "requestId": request_id, "expectedRequestHash": expected_hash,
            "expectedVersion": expected_version, "decision": body["decision"], "reason": body["reason"],
        })).hexdigest()
        decided = self.repository.certificate_decide(
            request_id, identity, expected_hash, expected_version, body["decision"], body["reason"],
            profile["requiredApprovals"], False, idempotency_key, decision_hash,
        )
        self._drain_audit()
        return decided

    def renew(
        self, identity: Identity, request_id: str, body: dict[str, Any], idempotency_key: str,
        if_match_version: int,
    ) -> CertificateRequest:
        predecessor = self.repository.certificate_get(request_id, identity)
        if identity.kind != "workload" or identity.actor_id != predecessor.requester_id:
            raise ServiceError(403, "ORIGINAL_REQUESTER_REQUIRED", "Only the original workload can renew its certificate.")
        if predecessor.state != "issued" or predecessor.version != if_match_version:
            raise ServiceError(409 if predecessor.state != "issued" else 412,
                               "INVALID_STATE" if predecessor.state != "issued" else "VERSION_CONFLICT",
                               "Renewal requires an issued predecessor at the expected version.")
        if not isinstance(body, dict) or set(body) - {"publicKey", "expectedRequestHash", "requestedLifetimeSeconds"}:
            raise ServiceError(400, "INVALID_REQUEST", "Renewal contains unsupported fields.")
        if "publicKey" not in body or "expectedRequestHash" not in body:
            raise ServiceError(400, "MISSING_FIELD", "Renewal requires publicKey and expectedRequestHash.")
        if body["expectedRequestHash"] != predecessor.request_hash:
            raise ServiceError(409, "REQUEST_HASH_MISMATCH", "Renewal does not match the predecessor request.")
        self.policy.assert_unchanged(predecessor.policy_bundle_hash)
        profile = self._validate_profile(predecessor.input)
        value = predecessor.input.canonical_dict()
        value["publicKey"] = body["publicKey"]
        if "requestedLifetimeSeconds" in body:
            value["requestedLifetimeSeconds"] = body["requestedLifetimeSeconds"]
        request_input = CertificateInput.from_dict(value)
        self._validate_profile(request_input)
        if (
            profile.get("renewalRequiresNewKey", True)
            and request_input.public_key["subjectPublicKeyInfo"] == predecessor.input.public_key["subjectPublicKeyInfo"]
        ):
            raise ServiceError(422, "RENEWAL_NEW_KEY_REQUIRED", "Renewal requires a new subscriber key and proof of possession.")
        return self._new_request(identity, request_input, idempotency_key, predecessor=predecessor)

    @staticmethod
    def _atomic_write(path: Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        except Exception:
            try:
                temporary.unlink()
            except OSError:
                pass
            raise

    def _certificate_paths(self, request_id: str) -> tuple[Path, Path]:
        return self.evidence_directory / f"{request_id}.certificate.pem", self.evidence_directory / f"{request_id}.chain.pem"

    def _verify_issued_certificate(self, request: CertificateRequest, certificate: x509.Certificate) -> None:
        try:
            # Reparse the actual DER output and verify every caller-controlled field.
            reparsed = x509.load_der_x509_certificate(certificate.public_bytes(serialization.Encoding.DER))
            profile = self._validate_profile(request.input)
            authority = self._authority(profile)
            _verify_certificate_signature(reparsed, authority.certificate().public_key())
            spki = base64.b64decode(request.input.public_key["subjectPublicKeyInfo"], validate=True)
            if reparsed.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != spki:
                raise ValueError("subject key mismatch")
            expected_names = {
                "dns": set(request.input.subject.get("dnsNames", [])),
                "ip": set(request.input.subject.get("ipAddresses", [])),
                "uri": set(request.input.subject.get("uris", [])),
                "email": set(request.input.subject.get("rfc822Names", [])),
            }
            import ipaddress
            try:
                san = reparsed.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                actual_names = {
                    "dns": set(san.get_values_for_type(x509.DNSName)),
                    "ip": {str(item) for item in san.get_values_for_type(x509.IPAddress)},
                    "uri": set(san.get_values_for_type(x509.UniformResourceIdentifier)),
                    "email": set(san.get_values_for_type(x509.RFC822Name)),
                }
            except x509.ExtensionNotFound:
                actual_names = {"dns": set(), "ip": set(), "uri": set(), "email": set()}
            if actual_names != expected_names:
                raise ValueError("subject alternative names mismatch")
            if reparsed.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise ValueError("end entity marked as CA")
        except ServiceError:
            raise
        except Exception as exc:
            raise ServiceError(503, "CERTIFICATE_OUTPUT_INVALID", "Issued certificate failed independent content verification.", retryable=False) from exc

    def process(self, request_id: str) -> CertificateRequest:
        request = self.repository.certificate_get_for_workflow(request_id)
        if request.state in {"issued", "revoked", "rejected", "cancelled", "expired", "failed"}:
            self._drain_audit()
            return request
        requester = self.identity_lookup(request.requester_id)
        try:
            if request.state != "approved":
                raise ServiceError(409, "INVALID_STATE", "Only an approved certificate request can be issued.")
            self.policy.assert_unchanged(request.policy_bundle_hash)
            self.policy.authorize_certificate_create(requester, request.input)
            profile = self._validate_profile(request.input)
            request.input.verify_pop()
            request = self.repository.certificate_transition(request_id, requester, request.version, "queued")
            request = self.repository.certificate_transition(request_id, requester, request.version, "issuing")
            now = self.clock().astimezone(timezone.utc)
            certificate = issue_x509(
                self._authority(profile), self.hsm, subject=request.input.subject, usage=request.input.usage,
                subject_public_key_info=base64.b64decode(request.input.public_key["subjectPublicKeyInfo"], validate=True),
                not_before=now - timedelta(seconds=30), not_after=now + timedelta(seconds=request.input.requested_lifetime_seconds),
                serial=x509.random_serial_number(),
            )
            self._verify_issued_certificate(request, certificate)
            certificate_pem = certificate.public_bytes(serialization.Encoding.PEM)
            chain_pem = self._authority(profile).certificate_pem
            certificate_ref_name = f"{request.id}.certificate.pem"
            chain_ref_name = f"{request.id}.chain.pem"
            self.evidence.put(certificate_ref_name, certificate_pem)
            self.evidence.put(chain_ref_name, chain_pem)
            stored_certificate = self.evidence.get(certificate_ref_name, 65_536)
            if x509.load_pem_x509_certificate(stored_certificate).fingerprint(hashes.SHA256()) != certificate.fingerprint(hashes.SHA256()):
                raise ServiceError(503, "CERTIFICATE_STORAGE_INVALID", "Stored certificate differs from verified output.", retryable=False)
            if self.audit is None:
                raise ServiceError(503, "AUDIT_PIPELINE_REQUIRED", "Witnessed certificate evidence is required before issuance completes.")
            audit_id = self.repository.enqueue_certificate_audit(
                request, "certificate.issuance.verified", {"type": "service", "id": "certificate-workflow"},
                details={
                    "serialNumber": format_serial(certificate.serial_number),
                    "certificateSha256": hashlib.sha256(certificate_pem).hexdigest(),
                    "chainSha256": hashlib.sha256(chain_pem).hexdigest(),
                    "proofOfPossessionVerified": True,
                },
            )
            self.audit.publish_until(audit_id)
            request = self.repository.certificate_issued(
                request_id, requester, request.version, serial_number=format_serial(certificate.serial_number),
                not_before=certificate.not_valid_before_utc.isoformat().replace("+00:00", "Z"),
                not_after=certificate.not_valid_after_utc.isoformat().replace("+00:00", "Z"),
                certificate_ref=f"certificate://{request.id}/certificate", chain_ref=f"certificate://{request.id}/chain",
            )
            self._drain_audit()
            return request
        except ServiceError as exc:
            failed = self.repository.certificate_fail(request_id, requester, exc.code)
            try:
                self._drain_audit()
            except ServiceError:
                pass
            return failed
        except Exception:
            failed = self.repository.certificate_fail(request_id, requester, "CERTIFICATE_WORKFLOW_FAILURE")
            try:
                self._drain_audit()
            except ServiceError:
                pass
            return failed

    def bundle(self, identity: Identity, request_id: str) -> dict[str, str]:
        request = self.repository.certificate_get(request_id, identity)
        if request.state not in {"issued", "revoked"} or not request.certificate_ref or not request.chain_ref:
            raise ServiceError(409, "CERTIFICATE_NOT_READY", "Certificate bundle requires completed issuance.")
        try:
            certificate_raw = self.evidence.get(f"{request.id}.certificate.pem", 65_536)
            chain_raw = self.evidence.get(f"{request.id}.chain.pem", 262_144)
            if len(certificate_raw) > 65_536 or len(chain_raw) > 262_144:
                raise ValueError("bundle size")
            certificate = x509.load_pem_x509_certificate(certificate_raw)
            chain = x509.load_pem_x509_certificate(chain_raw)
            if format_serial(certificate.serial_number) != request.serial_number:
                raise ValueError("stored serial mismatch")
            _verify_certificate_signature(certificate, chain.public_key())
            return {
                "certificatePem": certificate_raw.decode("ascii"),
                "chainPem": chain_raw.decode("ascii"),
                "format": "pem-certificate-chain",
            }
        except (OSError, ValueError, UnicodeError) as exc:
            raise ServiceError(503, "CERTIFICATE_BUNDLE_INVALID", "Stored certificate bundle cannot be verified.", retryable=True) from exc

    def revoke(
        self, identity: Identity, request_id: str, body: dict[str, Any], idempotency_key: str,
        if_match_version: int,
    ) -> CertificateRequest:
        request = self.repository.certificate_get(request_id, identity)
        if not isinstance(body, dict) or set(body) != {"reason", "detail"}:
            raise ServiceError(400, "REVOCATION_REQUEST_INVALID", "Revocation requires exactly reason and detail.")
        self.policy.assert_unchanged(request.policy_bundle_hash)
        profile = self._validate_profile(request.input)
        authority_id = profile["authorityId"]
        if body["reason"] not in REVOCATION_REASONS:
            raise ServiceError(400, "REVOCATION_REQUEST_INVALID", "Revocation reason is invalid.")
        revocation_hash = hashlib.sha256(canonical_json({
            "requestId": request_id, "expectedRequestHash": request.request_hash,
            "expectedVersion": if_match_version, "reason": body["reason"], "detail": body["detail"],
        })).hexdigest()
        revoked = self.repository.certificate_request_revocation(
            request_id, identity, request.request_hash, if_match_version, body["reason"], body["detail"],
            authority_id, idempotency_key, revocation_hash,
        )
        self._drain_audit()
        return revoked

    def _next_crl_number(self, authority_id: str) -> int:
        return self.repository.certificate_reserve_crl_number(authority_id)

    def _publish_crl(self, authority_id: str, crl: x509.CertificateRevocationList, number: int) -> str:
        der_ref = f"authority-{authority_id}.crl-{number}.der"
        metadata_ref = f"authority-{authority_id}.crl-{number}.json"
        raw = crl.public_bytes(serialization.Encoding.DER)
        digest = hashlib.sha256(raw).hexdigest()
        next_update = crl.next_update_utc.isoformat().replace("+00:00", "Z")
        metadata = {
            "authorityId": authority_id, "crlNumber": number,
            "thisUpdate": crl.last_update_utc.isoformat().replace("+00:00", "Z"),
            "nextUpdate": next_update, "sha256": digest,
        }
        self.evidence.put(der_ref, raw)
        self.evidence.put(metadata_ref, canonical_json(metadata))
        self.repository.certificate_record_crl(authority_id, number, der_ref, metadata_ref, digest, next_update)
        return der_ref

    def process_revocation(self, request_id: str) -> CertificateRequest:
        request = self.repository.certificate_get_for_workflow(request_id)
        if request.state == "revoked":
            self._drain_audit()
            return request
        if not request.revocation or request.revocation.get("state") != "publishing":
            raise ServiceError(409, "REVOCATION_STATE_CONFLICT", "Certificate is not awaiting CRL publication.")
        try:
            self.policy.assert_unchanged(request.policy_bundle_hash)
            profile = self._validate_profile(request.input)
            authority_id = profile["authorityId"]
            authority = self._authority(profile)
            with self._publication_locks[authority_id]:
                now = self.clock().astimezone(timezone.utc)
                number = self._next_crl_number(authority_id)
                crl = create_crl(
                    authority, self.hsm, self.repository.certificate_revocations(authority_id),
                    this_update=now, next_update=now + timedelta(seconds=profile["crlFreshnessSeconds"]), crl_number=number,
                )
                entry = next((item for item in crl if format_serial(item.serial_number) == request.serial_number), None)
                if entry is None:
                    raise ServiceError(503, "CRL_ENTRY_MISSING", "Generated CRL omits the requested certificate.", retryable=False)
                reason = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason
                if _REASON_NAMES.get(reason) != request.revocation["reason"]:
                    raise ServiceError(503, "CRL_REASON_MISMATCH", "Generated CRL has the wrong revocation reason.", retryable=False)
                der_ref = self._publish_crl(authority_id, crl, number)
                # Verify the immutable bytes that relying parties will actually retrieve.
                published = x509.load_der_x509_crl(self.evidence.get(der_ref, 1_048_576))
                if not published.is_signature_valid(authority.certificate().public_key()):
                    raise ServiceError(503, "CRL_SIGNATURE_INVALID", "Published CRL signature is invalid.", retryable=False)
            completed = self.repository.certificate_complete_revocation(request.id, request.version)
            self._drain_audit()
            return completed
        except ServiceError as exc:
            if exc.retryable:
                raise
            failed = self.repository.certificate_fail_revocation(request.id, request.version, exc.code)
            try:
                self._drain_audit()
            except ServiceError:
                pass
            return failed
        except (OSError, ValueError) as exc:
            raise ServiceError(503, "CRL_PUBLICATION_UNAVAILABLE", "Verified CRL publication is temporarily unavailable.", retryable=True) from exc
        except Exception as exc:
            failed = self.repository.certificate_fail_revocation(request.id, request.version, "REVOCATION_RECONCILIATION_REQUIRED")
            try:
                self._drain_audit()
            except ServiceError:
                pass
            return failed

    def current_crl(self, identity: Identity, authority_id: str) -> dict[str, Any]:
        if not identity.roles.intersection({"certificate-requester", "certificate-approver", "certificate-revoker", "audit-reader"}):
            raise ServiceError(403, "CERTIFICATE_READER_ROLE_REQUIRED", "CRL retrieval requires an authorized certificate or audit role.")
        if authority_id not in self.authorities:
            raise ServiceError(404, "RESOURCE_NOT_FOUND", "Certificate authority was not found.")
        try:
            publication = self.repository.certificate_latest_crl(authority_id)
            raw = self.evidence.get(publication["derRef"], 1_048_576)
            metadata = json.loads(self.evidence.get(publication["metadataRef"], 65_536).decode("utf-8"))
            digest = hashlib.sha256(raw).hexdigest()
            if (
                digest != metadata["sha256"] or digest != publication["sha256"]
                or metadata["crlNumber"] != publication["crlNumber"]
            ):
                raise ValueError("CRL digest")
            crl = x509.load_der_x509_crl(raw)
            if not crl.is_signature_valid(self.authorities[authority_id].certificate().public_key()):
                raise ValueError("CRL signature")
            if crl.next_update_utc <= self.clock().astimezone(timezone.utc):
                raise ServiceError(503, "CRL_STALE", "The current CRL has expired and must not be served as fresh.", retryable=True)
            return {**metadata, "encoding": "base64-der", "crl": base64.b64encode(raw).decode("ascii")}
        except ServiceError:
            raise
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            raise ServiceError(503, "CRL_UNAVAILABLE", "A verified current CRL is unavailable.", retryable=True) from exc
