from __future__ import annotations

from datetime import datetime, timedelta, timezone
import base64
import json
from pathlib import Path
import tempfile
import uuid
from typing import Any

from m2pqc.artifacts import PROVENANCE_DOMAIN, LocalArtifactResolver, ProvenanceVerifier
from m2pqc.certificate_models import CertificateInput
from m2pqc.audit import AuditPublisher
from m2pqc.hsm import DevelopmentSoftwareHSM
from m2pqc.models import Identity, canonical_json, sha256_digest
from m2pqc.policy import PolicyEngine
from m2pqc.repository import SQLiteRepository
from m2pqc.service import SigningService
from m2pqc.transparency import MerkleTransparencyLog
from m2pqc.verification import IndependentVerifier
from m2pqc.witness import DevelopmentWitness
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

TEST_TEMP_ROOT = Path(__file__).resolve().parents[1] / "var" / "test-tmp"
TEST_TEMP_ROOT.mkdir(parents=True, exist_ok=True)


def future(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def policy_document() -> dict[str, Any]:
    return {
        "schemaVersion": 1,
        "bundleVersion": "test-v1",
        "algorithmProfiles": {
            "dev-ed25519": {
                "developmentOnly": True,
                "mechanism": "Ed25519",
                "signatureFormat": "raw",
                "keyId": "dev-artifact-signing",
            }
        },
        "certificateProfiles": {
            "dev-server-ed25519": {
                "developmentOnly": True,
                "authorityId": "development-ca",
                "subscriberAlgorithm": "Ed25519",
                "allowedUsages": ["server-authentication", "client-authentication", "machine-identity"],
                "allowedDnsSuffixes": ["example.test"],
                "allowWildcards": False,
                "maxLifetimeSeconds": 86400,
                "renewalRequiresNewKey": True,
                "revocationModes": ["crl"],
                "requiredApprovals": 2,
                "crlFreshnessSeconds": 3600,
            }
        },
        "environments": {
            "development": {
                "allowedProjects": ["demo-project"],
                "allowedPurposes": ["code", "firmware", "container", "release-metadata"],
                "allowedRepositories": ["https://git.example.invalid/demo-project"],
                "trustedBuilders": ["dev-builder"],
                "requiredApprovals": 2,
                "allowSelfApproval": False,
                "maxArtifactBytes": 1024 * 1024,
                "maxRequestLifetimeSeconds": 3600,
            }
        },
    }


def write_provenance(hsm: DevelopmentSoftwareHSM, root: Path, artifact_digest: dict[str, str], name: str = "provenance.json") -> dict[str, Any]:
    statement = {
        "builder": "dev-builder",
        "project": "demo-project",
        "repository": "https://git.example.invalid/demo-project",
        "sourceRevision": "a" * 40,
        "buildDefinition": "test-build-v1",
        "artifactDigest": artifact_digest,
        "expiresAt": future(1800),
    }
    envelope = {
        "statement": statement,
        "signature": __import__("base64").b64encode(
            hsm.sign("dev-builder", PROVENANCE_DOMAIN + canonical_json(statement), "Ed25519")
        ).decode("ascii"),
    }
    raw = canonical_json(envelope)
    (root / name).write_bytes(raw)
    return {"format": "in-toto", "uri": f"local://{name}", "digest": sha256_digest(raw)}


def signing_body(root: Path, hsm: DevelopmentSoftwareHSM, artifact: bytes = b"test-firmware-image-v1") -> dict[str, Any]:
    (root / "artifact.bin").write_bytes(artifact)
    digest = sha256_digest(artifact)
    return {
        "environment": "development",
        "project": "demo-project",
        "purpose": "firmware",
        "algorithmProfile": "dev-ed25519",
        "signatureFormat": "raw",
        "artifact": {
            "digest": digest,
            "sizeBytes": len(artifact),
            "mediaType": "application/octet-stream",
            "sourceRef": "local://artifact.bin",
        },
        "provenance": write_provenance(hsm, root, digest),
        "expiresAt": future(900),
        "metadata": {"test": "true"},
    }


def certificate_body(private_key=None, **changes):
    private_key = private_key or ed25519.Ed25519PrivateKey.generate()
    body = {
        "environment": "development", "project": "demo-project", "usage": "server-authentication",
        "algorithmProfile": "dev-server-ed25519",
        "subject": {"commonName": "service.example.test", "dnsNames": ["service.example.test"]},
        "publicKey": {
            "algorithm": "Ed25519",
            "subjectPublicKeyInfo": base64.b64encode(private_key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo,
            )).decode("ascii"),
            "proofOfPossession": {"type": "detailed-profile-pop", "value": "eA=="},
        },
        "requestedLifetimeSeconds": 3600,
        "externalReferences": ["change-request:test"],
    }
    body.update(changes)
    unsigned = CertificateInput.from_dict(body)
    body["publicKey"]["proofOfPossession"]["value"] = base64.b64encode(
        private_key.sign(unsigned.pop_message())
    ).decode("ascii")
    return body, private_key


class Harness:
    def __init__(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="m2pqc-test-", dir=TEST_TEMP_ROOT)
        self.root = Path(self.temporary.name)
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        self.policy_path = self.root / "policy.json"
        self.policy_path.write_text(json.dumps(policy_document()), encoding="utf-8")
        self.hsm = DevelopmentSoftwareHSM(self.root / "keys")
        self.policy = PolicyEngine(self.policy_path)
        self.resolver = LocalArtifactResolver(self.artifacts)
        self.provenance = ProvenanceVerifier(self.resolver, {"dev-builder": self.hsm.public_key("dev-builder")})
        self.verifier = IndependentVerifier(self.hsm.public_key("dev-artifact-signing"), self.provenance, self.policy)
        database = self.root / "control-plane.db"
        self.repository = SQLiteRepository(database)
        self.transparency = MerkleTransparencyLog(database, "test-log", required_witnesses=2)
        self.witnesses = [
            DevelopmentWitness(
                f"test-witness-{index}", self.root / "witnesses" / f"witness-{index}.json",
                self.hsm.public_key("dev-transparency"),
            )
            for index in (1, 2)
        ]
        self.audit = AuditPublisher(
            self.repository, self.transparency,
            lambda payload: self.hsm.sign("dev-transparency", payload, "Ed25519"),
            self.witnesses,
        )
        self.requester = Identity.workload("ci-1", "tenant-1", {"development"}, {"demo-project"})
        self.approver1 = Identity.human("human-1", "tenant-1", {"development"}, {"demo-project"})
        self.approver2 = Identity.human("human-2", "tenant-1", {"development"}, {"demo-project"})
        self.identities = {item.actor_id: item for item in (self.requester, self.approver1, self.approver2)}
        self.service = SigningService(
            self.repository, self.policy, self.hsm, self.resolver, self.provenance,
            self.verifier, self.transparency, self.root / "evidence", self.identities.__getitem__, self.audit,
        )
        self.counter = 0

    def close(self) -> None:
        self.temporary.cleanup()

    def restarted_service(self) -> SigningService:
        """Reopen persisted state and keys without retaining workflow objects."""
        hsm = DevelopmentSoftwareHSM(self.root / "keys")
        policy = PolicyEngine(self.policy_path)
        resolver = LocalArtifactResolver(self.artifacts)
        provenance = ProvenanceVerifier(resolver, {"dev-builder": hsm.public_key("dev-builder")})
        verifier = IndependentVerifier(hsm.public_key("dev-artifact-signing"), provenance, policy)
        repository = SQLiteRepository(self.root / "control-plane.db")
        transparency = MerkleTransparencyLog(self.root / "control-plane.db", "test-log", required_witnesses=2)
        witnesses = [
            DevelopmentWitness(
                f"test-witness-{index}", self.root / "witnesses" / f"witness-{index}.json",
                hsm.public_key("dev-transparency"),
            )
            for index in (1, 2)
        ]
        audit = AuditPublisher(
            repository, transparency,
            lambda payload: hsm.sign("dev-transparency", payload, "Ed25519"), witnesses,
        )
        return SigningService(
            repository, policy, hsm, resolver, provenance, verifier,
            transparency, self.root / "evidence", self.identities.__getitem__, audit,
        )

    def key(self, prefix: str = "test") -> str:
        self.counter += 1
        return f"{prefix}-{self.counter}-{uuid.uuid4().hex}"

    def body(self) -> dict[str, Any]:
        return signing_body(self.artifacts, self.hsm)

    def create(self, body: dict[str, Any] | None = None):
        return self.service.create(self.requester, body or self.body(), self.key("create"))

    def decide(self, approver: Identity, request, decision: str = "approve"):
        body = {
            "expectedRequestHash": request.request_hash,
            "expectedVersion": request.version,
            "decision": decision,
            "reason": "tested exact request",
        }
        return self.service.decide(approver, request.id, body, self.key("decision"), request.version)

    def approve(self, request):
        request = self.decide(self.approver1, request)
        return self.decide(self.approver2, request)

    def completed(self):
        request = self.approve(self.create())
        request = self.service.process(request.id)
        assert request.state == "completed", request.failure_code
        return request
